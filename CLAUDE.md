# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

An NGINX dynamic module (`ngx_http_ip_acl_module.c`, plus the tree unit
`ngx_http_ip_acl_store.{c,h}`) that checks
requests against one or more named IP lists, usable per server/location as a
blacklist (`deny`) or whitelist (`allow`). List membership is managed at
runtime over a Unix socket and shared across all worker processes via an
nginx shared-memory zone.

## Build & run

No linter is set up. The list tree has unit tests (`make test`: builds the `test` Dockerfile stage, then runs that
image so the test report is printed); everything else is verified by a manual build +
smoke test over the socket (see "Building with Docker" below).

### Native build

```sh
# Download NGINX source matching your installed nginx binary version.
nginx -v   # e.g. nginx/1.25.3
wget https://nginx.org/download/nginx-1.25.3.tar.gz
tar xf nginx-1.25.3.tar.gz
cd nginx-1.25.3

# Configure with --with-compat and point at the repo root (config + .c live there).
./configure --with-compat --add-dynamic-module=/path/to/nginx-ip-acl
make modules

# Output:
ls objs/ngx_http_ip_acl_module.so

# Install and load it (top level of nginx.conf):
cp objs/ngx_http_ip_acl_module.so /etc/nginx/modules/
#   load_module modules/ngx_http_ip_acl_module.so;
```

### Docker build

```sh
docker buildx build --no-cache --progress=plain -t nginx-ip_acl-c .
docker run --rm -p 8000:8000 --name nginx-ip_acl-c nginx-ip_acl-c

docker exec nginx-ip_acl-c sh -c "printf '+blacklist,172.17.0.1\n' | nc -U /var/run/nginx_ip_acl/ip_acl.sock"
docker exec nginx-ip_acl-c sh -c "printf 'list blacklist\n' | nc -U /var/run/nginx_ip_acl/ip_acl.sock"

curl -v --interface 192.168.1.100 http://127.0.0.1:8000/   # blacklisted IP -> 429
curl -v http://127.0.0.1:8000/                              # non-listed IP -> 200/404
```

To pull just the compiled `.so` onto the host without running a container,
build the dedicated `export` stage (`FROM scratch`) with BuildKit's local
output:

```sh
docker build --target export --output type=local,dest=. .
# -> ./ngx_http_ip_acl_module.so
```

The Dockerfile runs `dos2unix` on the copied module files before
`./configure` — the module is edited on Windows (CRLF), but the shell needs
LF to source the `config` file.

## Architecture

Everything lives in `ngx_http_ip_acl_module.c`. Key pieces, in the order
you'll need them to trace a request or a socket command:

- **Directives** (all `NGX_HTTP_MAIN_CONF`):
  - `ip_acl_socket <path>;` — creates an nginx-managed Unix domain socket
    listener (`ngx_create_listening`) for runtime control.
  - `ip_acl_list <name> [<persist_file>];` — declares one named list; repeat
    for as many lists as needed (up to `BANIP_MAX_LISTS`, 32). The shared-
    memory zone (`ip_acl_shm_<crc>`, see "Reload" below) is created in `ngx_http_ip_acl_postconfiguration`,
    once every `ip_acl_list` directive has been parsed, sized
    `BANIP_SHM_SIZE_BASE + nlists * BANIP_SHM_SIZE_PER_LIST`.
  - `ip_acl_use <name> deny [<status>] | allow;` — server/location directive
    (repeatable) that wires a declared list into that block's access check
    as a blacklist (`deny`, 429 by default) or whitelist (`allow`, 403).
    `deny <status>;` (e.g. `deny 444;`) overrides the status returned for
    that rule's match instead of the 429 default — `<status>` is validated
    at config time (numeric, ≤ 999) by `ngx_http_ip_acl_use`; `allow` never
    takes a status argument. Stored per-location (`NGX_HTTP_LOC_CONF`) and
    inherited down from `http`/`server` when a location sets none of its
    own, same pattern as `ngx_http_access_module`'s `allow`/`deny`.

- **Shared state** (`ngx_http_ip_acl_shm_t`): a fixed array of per-list
  `ngx_http_ip_acl_list_shm_t` (own atomic spinlock, count, red-black tree and
  name), all allocated from the zone's nginx slab pool
  (`ngx_slab_alloc`/`ngx_slab_free`) so every worker process sees the same
  trees. Each list's reads/writes go through its own
  `ngx_http_ip_acl_lock`/`ngx_unlock`, so independent lists never contend.

- **Store unit** (`ngx_http_ip_acl_store.{c,h}`): the node/list types and all
  rbtree logic (`hash_ip`, `list_init`, `lookup`, `insert`, `evict`). It has no
  globals: node memory goes through `IP_ACL_NODE_ALLOC/FREE(pool, ...)` (slab
  pool in the module; `tests/test_store.c` builds with `-DIP_ACL_STORE_TEST`
  and supplies malloc-based hooks) and `now` is a parameter.
  Locking stays with the caller. `tests/test_store.c` brute-forces real CRC32
  collisions between IP strings and checks lookup/evict across them under
  shuffled insert/delete orders (rotation-relocated siblings).

- **Entry nodes** (`ngx_http_ip_acl_node_t`): rbtree node + IP text + length +
  `expires` (a `time_t`), one per list's tree. The rbtree key is
  `ngx_crc32_long` of the IP string; `ngx_http_ip_acl_lookup` walks by key and
  breaks hash collisions by scanning the matched key's left subtree for an
  exact string match.

- **Expiry**: entries auto-expire 1 hour after being added (`BANIP_TTL_SEC`).
  Re-sending `+<list>,<ip>` for an IP already in the list refreshes its
  expiry rather than erroring. There's no background sweep —
  `ngx_http_ip_acl_lookup` evicts an expired node the instant it's matched
  (via `ngx_http_ip_acl_evict`), and `list <name>` evicts expired nodes as it
  walks the tree instead of returning them. When a `+` can't allocate a node,
  it sweeps expired entries out of every list (`ngx_http_ip_acl_expire`) and
  retries once before answering `ERR no memory`.

- **Access control**: `ngx_http_ip_acl_handler`, registered in
  `ngx_http_ip_acl_postconfiguration` at `NGX_HTTP_ACCESS_PHASE`, reads the
  matched location's `ip_acl_use` rules and compares `r->connection->addr_text`
  (plain byte-exact string match, so it handles IPv4 and IPv6 uniformly)
  against each rule's list. Any `deny`-list match returns that rule's
  `deny_status` (429 unless overridden via `deny <status>;`) immediately;
  otherwise, if at least one `allow`-list is configured, the client must
  match at least one of them or the request gets `NGX_HTTP_FORBIDDEN` (403).
  Note that `ACCESS_PHASE` runs after `REWRITE_PHASE`, so a location whose
  response comes from a bare `return` directive never reaches this handler
  at all (same as core `allow`/`deny`) — `ip_acl_use` only has an effect on
  locations whose content is produced by phases at or after `ACCESS_PHASE`
  (e.g. `root`, `proxy_pass`).

- **Socket protocol** (`ngx_http_ip_acl_handle_command`): line-based, a
  connection may carry a burst of several commands each answered in turn,
  wired into nginx's own event loop via `client->read->handler` /
  `client->write->handler` (not a separate thread):
  - `+<list>,<ip>` — add (or refresh TTL if already present)
  - `-<list>,<ip>` — remove
  - `list <list>` — dump that list's current entries, one IP per line

  `<list>` must be a name declared with `ip_acl_list`; unknown list names get
  `ERR unknown list`. A trailing fragment without `\n` only runs at EOF (or
  when it fills the buffer) — on `NGX_AGAIN` the handler waits for the rest,
  up to `IP_ACL_CLIENT_TIMEOUT_MS`, so a burst split across writes can't act
  on a truncated IP. Once a read ends on a line boundary the replies are sent
  and the connection is closed.

- **Socket permissions**: nginx creates Unix listeners 0666;
  `ngx_http_ip_acl_init_module` (runs in the master after the listening
  sockets are opened) chmods the control socket to 0660. The socket lives in
  `/var/run/nginx_ip_acl/` (`root:ipctl`, 2750): the setgid bit hands
  the socket the `ipctl` group, so its members can use it without
  root. nginx does not create that directory: the runtime Dockerfile stage
  does, and on Debian `contrib/debian/install.sh` installs a systemd-tmpfiles
  entry for it (and for `/var/lib/nginx_ip_acl`), since `/run` is a tmpfs.

- **Debian install** (`contrib/debian/install.sh`, run as root): builds the
  module against the installed nginx's version (`--so PATH` to skip),
  installs it via `/etc/nginx/modules-enabled`, creates the group and the
  tmpfiles entry. It doesn't edit `nginx.conf`. Verified by running it in a
  `debian:bookworm` container with the distro nginx and `systemd` installed.

- **Reload**: the zone name is `ip_acl_shm_<crc32 of the list names in
  order>`, so renaming/reordering lists gets a fresh zone (reloaded from the
  persist files) rather than reusing one whose list indexes no longer match
  the rules. The periodic save runs in the worker with `ngx_worker == 0`
  (not `ngx_process_slot`, which isn't 0 for any new worker after a reload).

## Docker image structure

Three-stage `Dockerfile`:

1. **`builder`** (`nginx:1.26-bookworm`) — parses the base image's `nginx -v`
   to download the matching nginx source, then configures with
   `--with-compat --add-dynamic-module=/module` and `make modules` so the
   resulting `.so` is ABI-compatible with the runtime image's prebuilt nginx
   binary.
2. **`export`** (`FROM scratch`) — holds nothing but the compiled `.so`, for
   extracting the build artifact to the host (see above).
3. **default runtime** (`nginx:1.26-bookworm`) — copies the `.so` into
   `/etc/nginx/modules/` and `nginx.conf` into place, and creates the
   `ipctl` group, the socket directory `/var/run/nginx_ip_acl`
   (`root:ipctl`, 2750) and the persist-file directory
   `/var/lib/nginx_ip_acl` (owned by `nginx`, since a worker writes the
   files); this is the stage built
   by a plain `docker build -t ... .`.

`nginx.conf` loads the module, wires `ip_acl_socket /var/run/nginx_ip_acl/ip_acl.sock;` at the
`http {}` level, declares a `blacklist` and a `whitelist` list, and applies
them (`deny`/`allow`) to a `server {}` listening on port 8000.



# CLAUDE.md

Behavioral guidelines to reduce common LLM coding mistakes. Merge with project-specific instructions as needed.

**Tradeoff:** These guidelines bias toward caution over speed. For trivial tasks, use judgment.

## 1. Think Before Coding

**Don't assume. Don't hide confusion. Surface tradeoffs.**

Before implementing:
- State your assumptions explicitly. If uncertain, ask.
- If multiple interpretations exist, present them - don't pick silently.
- If a simpler approach exists, say so. Push back when warranted.
- If something is unclear, stop. Name what's confusing. Ask.

## 2. Simplicity First

**Minimum code that solves the problem. Nothing speculative.**

- No features beyond what was asked.
- No abstractions for single-use code.
- No "flexibility" or "configurability" that wasn't requested.
- No error handling for impossible scenarios.
- If you write 200 lines and it could be 50, rewrite it.

Ask yourself: "Would a senior engineer say this is overcomplicated?" If yes, simplify.

## 3. Surgical Changes

**Touch only what you must. Clean up only your own mess.**

When editing existing code:
- Don't "improve" adjacent code, comments, or formatting.
- Don't refactor things that aren't broken.
- Match existing style, even if you'd do it differently.
- If you notice unrelated dead code, mention it - don't delete it.

When your changes create orphans:
- Remove imports/variables/functions that YOUR changes made unused.
- Don't remove pre-existing dead code unless asked.

The test: Every changed line should trace directly to the user's request.

## 4. Goal-Driven Execution

**Define success criteria. Loop until verified.**

Transform tasks into verifiable goals:
- "Add validation" → "Write tests for invalid inputs, then make them pass"
- "Fix the bug" → "Write a test that reproduces it, then make it pass"
- "Refactor X" → "Ensure tests pass before and after"

For multi-step tasks, state a brief plan:
```
1. [Step] → verify: [check]
2. [Step] → verify: [check]
3. [Step] → verify: [check]
```

Strong success criteria let you loop independently. Weak criteria ("make it work") require constant clarification.

---

**These guidelines are working if:** fewer unnecessary changes in diffs, fewer rewrites due to overcomplication, and clarifying questions come before implementation rather than after mistakes.

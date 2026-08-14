# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

An NGINX dynamic module (single C file, `ngx_http_banip_module.c`) that returns
HTTP 403 to requests from banned IPs. Bans are managed at runtime over a Unix
socket and shared across all worker processes via an nginx shared-memory zone.

There is no static `ban_ip` config directive despite what the file's top
comment says — only the dynamic, socket-driven path (`ban_ip_socket`) is
actually implemented. Don't trust that comment block; the code below it is the
source of truth.

## Build & run

No test suite or linter is set up; verification is a manual build + smoke
test over the socket (see "Building with Docker" below).

### Native build

```sh
# Download NGINX source matching your installed nginx binary version.
nginx -v   # e.g. nginx/1.25.3
wget https://nginx.org/download/nginx-1.25.3.tar.gz
tar xf nginx-1.25.3.tar.gz
cd nginx-1.25.3

# Configure with --with-compat and point at the repo root (config + .c live there).
./configure --with-compat --add-dynamic-module=/path/to/nginx-banip
make modules

# Output:
ls objs/ngx_http_banip_module.so

# Install and load it (top level of nginx.conf):
cp objs/ngx_http_banip_module.so /etc/nginx/modules/
#   load_module modules/ngx_http_banip_module.so;
```

### Docker build

```sh
docker buildx build --no-cache --progress=plain -t nginx-banip-c .
docker run --rm -p 8000:8000 --name nginx-banip-c nginx-banip-c

docker exec nginx-banip-c sh -c "printf '+172.17.0.1\n' | nc -U /tmp/banip.sock"
docker exec nginx-banip-c sh -c "printf 'list\n' | nc -U /tmp/banip.sock"

curl -v --interface 192.168.1.100 http://127.0.0.1:8000/   # banned IP -> 403
curl -v http://127.0.0.1:8000/                              # non-banned -> 200/404
```

To pull just the compiled `.so` onto the host without running a container,
build the dedicated `export` stage (`FROM scratch`) with BuildKit's local
output:

```sh
docker build --target export --output type=local,dest=. .
# -> ./ngx_http_banip_module.so
```

The Dockerfile runs `dos2unix` on the copied module files before
`./configure` — the module is edited on Windows (CRLF), but the shell needs
LF to source the `config` file.

## Architecture

Everything lives in `ngx_http_banip_module.c`. Key pieces, in the order
you'll need them to trace a request or a socket command:

- **Directive**: `ban_ip_socket <path>;` — `NGX_HTTP_MAIN_CONF`-only. Creates
  an nginx-managed Unix domain socket listener (`ngx_create_listening`) and a
  shared-memory zone (`banip_shm`, 128 KiB) sized to hold the slab allocator's
  metadata plus every dynamic ban node.

- **Shared state** (`ngx_http_banip_shm_t`): an atomic spinlock, a count, and
  a red-black tree, all allocated from the zone's nginx slab pool
  (`ngx_slab_alloc`/`ngx_slab_free`) so every worker process sees the same
  tree. All reads/writes to it go through `ngx_http_banip_lock`/`ngx_unlock`.

- **Ban nodes** (`ngx_http_banip_node_t`): rbtree node + IP text + length +
  `expires` (a `time_t`). The rbtree key is `ngx_crc32_long` of the IP
  string; `ngx_http_banip_lookup` walks by key and breaks hash collisions by
  scanning the matched key's left subtree for an exact string match.

- **Expiry**: bans auto-expire 1 hour after being set (`BANIP_TTL_SEC`).
  Re-sending `+<ip>` for an already-banned IP refreshes its expiry rather
  than erroring. There's no background sweep — `ngx_http_banip_lookup`
  evicts an expired node the instant it's matched (via
  `ngx_http_banip_evict`), and the `list` command evicts expired nodes as it
  walks the tree instead of returning them.

- **Access control**: `ngx_http_banip_handler`, registered in
  `ngx_http_banip_postconfiguration` at `NGX_HTTP_ACCESS_PHASE`, compares
  `r->connection->addr_text` (plain byte-exact string match, so it handles
  IPv4 and IPv6 uniformly) against the shared tree and returns
  `NGX_HTTP_FORBIDDEN` on a match.

- **Socket protocol** (`ngx_http_banip_handle_command`): line-based, one
  command per connection, wired into nginx's own event loop via
  `client->read->handler` / `client->write->handler` (not a separate
  thread):
  - `+<ip>` — ban (or refresh TTL if already banned)
  - `-<ip>` — unban
  - `list` — dump all current bans, one IP per line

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
   `/etc/nginx/modules/` and `nginx.conf` into place; this is the stage built
   by a plain `docker build -t ... .`.

`nginx.conf` loads the module and wires `ban_ip_socket /tmp/banip.sock;` at
the `http {}` level, listening on port 8000.

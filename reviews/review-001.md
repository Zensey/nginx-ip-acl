# Review 001 — ngx_http_ip_acl_module

- **Reviewed:** state at commit `3e7600c` ("add a unit test of store")
- **Scope:** `ngx_http_ip_acl_module.c`, `ngx_http_ip_acl_store.{c,h}`,
  `tests/test_store.c`, `config`, `nginx.conf`, `Dockerfile`, `Makefile`
- **Method:** reading the code. Fixes were then checked with the unit tests
  (`make test`) and by hand over the control socket, in the Docker image and in
  a clean `debian:bookworm` container.

## Summary

| #  | Finding | Severity | Status |
|----|---------|----------|--------|
| 1  | Persisting stops after `nginx -s reload` | Bug | Fixed in `f4ae16a` |
| 2  | After a reload, rules can point at another list | Bug | Fixed in `f4ae16a` |
| 3  | A command cut short is run as if complete | Bug | Fixed in `f4ae16a` |
| 4  | Expired entries are never freed unless looked up | Bug | Fixed in `f4ae16a` |
| 5  | Any local user can use the control socket | Security | Fixed in `f4ae16a`, extended later |
| 6  | IP strings are not normalized | Minor | Open |
| 7  | `deny <status>` accepts invalid codes | Minor | Open |
| 8  | `fclose()` result not checked when persisting | Minor | Open |
| 9  | Raw spinlock has no recovery if a worker dies | Minor | Open |
| 10 | No timeout on control connections | Minor | Fixed in `f4ae16a` (as part of #3) |
| 11 | Static `ngx_http_ip_acl_mcf` can dangle | Minor | Open |
| 12 | Persist directory missing in the Docker image | Minor | Fixed (not yet committed) |
| 13 | Socket in `/tmp`, open for a moment at startup | Minor | Fixed (not yet committed) |
| 14 | Persist files under Debian's `/var/lib/nginx` | Minor | Fixed (not yet committed) |

Checked and found correct: see [What was checked and is fine](#what-was-checked-and-is-fine).

---

## Bugs

### 1. Persisting stops after `nginx -s reload`

**Where:** `ngx_http_ip_acl_init_process`, `ngx_http_ip_acl_exit_process`.

The periodic save (and the final save on exit) ran only in the process with
`ngx_process_slot == 0`. `ngx_process_slot` is the index in nginx's process
table, not the worker's number. On a reload the new workers are started while
the old ones still hold their slots, so the new workers get slots `n..2n-1` and
none of them gets slot 0. The save timer is never armed. On the next reload
slot 0 is free again, so saving worked only every other reload.

**Fix:** use `ngx_worker == 0`, the worker's number.

**Verified:** after a reload, an IP added afterwards appeared in the persist
file within a minute.

### 2. After a reload, rules can point at another list

**Where:** `ngx_http_ip_acl_init_zone`, `ngx_http_ip_acl_postconfiguration`.

On a reload, nginx hands back a shared-memory zone with the same name and size
as it is (`data != NULL`), with the old lists in it. The lists' names and order
come from the old configuration, but each rule's `list_index` is computed from
the new one. Since the zone size depends only on the number of lists, swapping
or renaming two `ip_acl_list` directives kept the old zone. `ip_acl_use
whitelist allow` then checked the tree that used to be the blacklist.

**Fix:** the zone name includes a CRC32 of the list names in order
(`ip_acl_shm_<crc>`). A renamed or reordered list gets a new zone, filled from
the persist files.

**Trade-off:** when the set of lists changes, lists without a persist file
start empty, and lists with one go back to their last save (up to 60 s old).
That was already the case when the number of lists changed.

**Verified:** swapped the two `ip_acl_list` lines, reloaded: each list kept
its own entries, `/admin/` returned 403, a blacklisted IP got 429.

### 3. A command cut short is run as if complete

**Where:** `ngx_http_ip_acl_client_handler`.

Text left over without a trailing `\n` was run as a command as soon as
`recv()` returned `NGX_AGAIN`, and the connection was closed. A client that
sends a burst in several `write()`s could have `+blacklist,10.0.0.123` arrive
as `+blacklist,10.0.0.1` + `23\n`. The wrong IP got blocked and the rest of the
burst was lost.

**Fix:** a trailing fragment without `\n` runs only at EOF (`recv() == 0`) or
when it fills the buffer. On `NGX_AGAIN` the handler waits for the rest, with a
timeout (`IP_ACL_CLIENT_TIMEOUT_MS`, 5 s). On a `recv()` error the connection
is closed without running the fragment.

**Behaviour change:** a client that sends a command without `\n` and does not
close its side (e.g. `printf 'list x' | nc -U ...` without `-N`) now gets no
reply and is dropped after 5 s. Commands ending in `\n`, as in the Makefile
and the docs, work as before.

**Verified:** sent `+blacklist,10.0.0.1`, waited 1 s, sent `23\n`: the list
contains `10.0.0.123`.

### 4. Expired entries are never freed unless looked up

**Where:** `ngx_http_ip_acl_lookup` (store), the `+` handler.

Expired entries were removed only when the same IP was looked up again, or by
`list <name>`. An IP that was blocked once and never came back kept its slab
memory forever. Each list has a budget of about 1000 entries (128 KB per list,
one 128-byte slab slot per node), and all lists share one pool. Under steady
use, `+` could fail with `ERR no memory` while almost no entry was live.

**Fix:** new store function `ngx_http_ip_acl_expire()`, which removes every
expired entry in a list. When `+` fails to allocate a node, it sweeps all
lists and retries once before answering `ERR no memory`.

**Verified:** unit test `test_expire_sweep`. The full path (zone full → sweep
→ retry) was not reproduced end to end: it needs either an hour of TTL or a
filled zone.

### 5. Any local user can use the control socket

**Where:** `ngx_http_ip_acl_set_socket`; deployment.

nginx creates Unix-socket listeners with mode `0666`, and the example put the
socket in `/tmp`. Any local user could add itself to a whitelist or clear the
blacklist.

**Fix, in steps:**
1. `ngx_http_ip_acl_init_module` (runs in the master after the listening
   sockets are opened) changes the socket's mode — first to `0600`, now
   `0660`.
2. The socket was moved to `/var/run/nginx_ip_acl/ip_acl.sock`. The directory
   is `root:ipctl`, mode `2750`. Because of the setgid bit, the socket
   created in it gets the `ipctl` group, so members of that group can use it
   without root. The module does not need to know the group name.
3. `contrib/debian/install.sh` creates the group and the directory (through
   systemd-tmpfiles, since `/run` is a tmpfs). The Docker image does the same.

**Verified:** in the image and on Debian, a member of `ipctl` can add and list
entries; any other user, and the nginx worker user, get `Permission denied`.

---

## Minor issues

### 6. IP strings are not normalized — open

**Where:** the `+`/`-` handler.

Any string up to 45 characters is accepted as an IP. An IPv6 address not
written the way nginx writes `addr_text` (`2001:DB8::1`, leading zeros,
`::ffff:1.2.3.4`) is added with `OK` but never matches a request. Suggested
fix: parse with `ngx_inet_addr` / `ngx_inet6_addr` and store the canonical
text (or the binary address).

### 7. `deny <status>` accepts invalid codes — open

**Where:** `ngx_http_ip_acl_use`.

Anything from 0 to 999 is accepted. `deny 0` equals `NGX_OK`, so the request is
let through. Codes 1–299 lead to undefined behaviour in
`ngx_http_finalize_request`. Suggested fix: allow only 300–599 (444, nginx's "close the connection",
falls in that range).

### 8. `fclose()` result not checked when persisting — open

**Where:** `ngx_http_ip_acl_persist_save_list`.

With buffered I/O, an out-of-space error often shows up only at `fclose()`.
The result is ignored, so a truncated `.tmp` file can be renamed over a good
one. Suggested fix: check `fclose()` (and ideally `fsync()` before `rename()`).

### 9. Raw spinlock has no recovery if a worker dies — open

**Where:** `ngx_http_ip_acl_lock` (`ngx_spinlock`).

If a worker dies while holding a list's lock (OOM kill, crash), every other
worker spins on that lock forever. nginx's `ngx_shmtx` (e.g. the slab pool's
`shpool->mutex`) is force-unlocked when the holding process dies. Suggested
fix: use an `ngx_shmtx_t` per list, or the slab pool mutex.

### 10. No timeout on control connections — fixed with #3

A client that connected and sent nothing held the connection forever. The
read timeout added for #3 also covers idle connections.

### 11. Static `ngx_http_ip_acl_mcf` can dangle — open

**Where:** `ngx_http_ip_acl_persist_save`, `ngx_http_ip_acl_init_zone`.

The main config pointer is cached in a static variable during
postconfiguration. If a reload fails, the master's copy points into the failed
cycle's freed pool. A worker started later (e.g. to replace a crashed one)
inherits that pointer, and `persist_save` reads freed memory. Suggested fix:
get the config from the cycle (`ngx_http_cycle_get_module_main_conf`) where a
cycle is available, and keep the static pointer only for `init_zone`.

### 12. Persist directory missing in the Docker image — fixed

`nginx.conf` persisted to `/var/lib/nginx/...`, which does not exist in the
`nginx:1.26-bookworm` image, so every save failed with `ENOENT`. The image now
creates `/var/lib/nginx_ip_acl`, owned by `nginx` (the worker writes the
files), mode `0700`.

### 13. Socket in `/tmp`, open for a moment at startup — fixed

Even with the `chmod` from #5, the socket existed with mode `0666` between
`bind()` and `init_module`. Since the socket now lives in a directory that
only root and `ipctl` can enter, that window no longer matters.

### 14. Persist files under Debian's `/var/lib/nginx` — fixed

On Debian, `/var/lib/nginx` belongs to the nginx package (temporary files),
so the install script should not change its owner. Persist files moved to
their own directory, `/var/lib/nginx_ip_acl`, in the image too.

---

## Found while testing the fixes

- **`install.sh --so` with the installed file as source** failed:
  `install` refuses to copy a file onto itself, and `set -e` stopped the
  script halfway. Fixed: the copy is skipped when source and target are the
  same file.
- **`install.sh` executable bit:** the repo is edited on Windows, so the file
  had no `+x`. It was added to the index with `git add --chmod=+x`.
  `.gitattributes` forces LF for `*.sh` (`core.autocrlf=true` would otherwise
  check it out with CRLF, and bash would fail).
- **`make test`** used to run the tests during `docker build`, so the report
  was buried in the build log. The `test` stage now only compiles, and
  `make test` runs the image so the report is printed (`2c75aa7`).

---

## What was checked and is fine

- **Lookup with CRC32 collisions:** the lower-bound descent followed by an
  in-order walk while the key matches finds every node with that key, also
  after rotations move them around. Covered by the collision stress tests.
- **Removing nodes while walking** (`list <name>`, `ngx_http_ip_acl_expire`):
  the next node is fetched before the current one is removed, and stays valid.
- **Buffer sizes:** the command buffer, the `list` reply (`count *
  IP_ACL_ENTRY_LEN`, under one lock hold) and the persist snapshot.
- **Replies to a burst:** `ngx_http_ip_acl_set_response` appends rather than
  replaces, and the write handler resumes partial sends.
- **Locking:** each list's lock is held only around tree access; file I/O in
  persisting happens after the lock is released.

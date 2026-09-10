# nginx-banip

NGINX dynamic module that
ban specific IP addresses, returning **HTTP 403 Forbidden** to any request from a
banned IP.

---

### Dynamic bans from a Unix socket

The module supports a runtime socket controller:

```nginx
http {
    ban_ip_socket /tmp/banip.sock;

    server {
        listen 8000;
        location / {
            root /usr/share/nginx/html;
        }
    }
}
```

Commands sent over the socket are line-based:

```sh
echo '+1.2.3.4' | nc -U /tmp/banip.sock
# OK
echo 'list' | nc -U /tmp/banip.sock
# 1.2.3.4
echo '-1.2.3.4' | nc -U /tmp/banip.sock
# OK
```

Dynamic bans auto-expire **1 hour** after they're set. Re-sending `+<ip>` for an
already-banned IP refreshes its expiry back to a full hour. There's no
background sweep — expired entries are evicted lazily, the moment they're next
checked (an incoming request, a `list`, or another `+`/`-` on that IP), but
they stop blocking requests immediately once expired regardless.


---

### How it works

The C module follows the standard NGINX module pattern:

- **`ngx_http_banip_loc_conf_t`** — per-location config holding an `ngx_array_t` of `ngx_str_t` banned addresses.
- **`ngx_http_banip_set`** — directive callback; copies the raw IP string into the pool array.
- **`ngx_http_banip_merge_loc_conf`** — prepends parent bans to child block bans so inheritance works across `http {}` → `server {}` → `location {}`.
- **`ngx_http_banip_handler`** — registered at `NGX_HTTP_ACCESS_PHASE`; compares `r->connection->addr_text` against each entry and returns `NGX_HTTP_FORBIDDEN` (403) on a match.

Comparison is a plain byte-exact string match on the text representation, which
handles both IPv4 (`"1.2.3.4"`) and IPv6 (`"::1"`, `"2001:db8::1"`) transparently.

### Building (native)

```sh
# 1. Download NGINX source matching your installed nginx binary version.
nginx -v   # e.g. nginx/1.25.3
wget https://nginx.org/download/nginx-1.25.3.tar.gz
tar xf nginx-1.25.3.tar.gz
cd nginx-1.25.3

# 2. Configure with --with-compat and point at the module directory.
./configure --with-compat --add-dynamic-module=/path/to/nginx-banip/c
make modules

# 3. The .so is at:
ls objs/ngx_http_banip_module.so

# 4. Copy to NGINX modules dir and load it.
cp objs/ngx_http_banip_module.so /etc/nginx/modules/
# In nginx.conf (top level):
#   load_module modules/ngx_http_banip_module.so;
```

### Building with Docker

```sh
docker buildx build -t nginx-banip-c .
docker buildx build --no-cache --progress=plain -t nginx-banip-c .
docker run --rm -p 8000:8000 --name nginx-banip-c nginx-banip-c

# build only
docker buildx build --no-cache --progress=plain -t nginx-banip-c .
docker create --name nginx-banip-c-extract nginx-banip-c
docker cp nginx-banip-c-extract:/etc/nginx/modules/ngx_http_banip_module.so .
docker rm nginx-banip-c-extract
```

### Copy module to host
```sh
docker cp nginx-banip-c:/etc/nginx/modules/ngx_http_banip_module.so .
```

### Testing
```sh
docker exec nginx-banip-c sh -c "echo '+172.17.0.1\n' | nc -U /tmp/banip.sock"
docker exec nginx-banip-c sh -c "echo 'list\n' | nc -U /tmp/banip.sock"
```

To copy just the built `.so` out to the host (no running container needed):

```sh
docker build --target export --output type=local,dest=. .
# -> ./ngx_http_banip_module.so
```

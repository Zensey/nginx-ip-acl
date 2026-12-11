# nginx-ip-acl

NGINX dynamic module that checks requests against one or more named IP lists,
usable per server/location as a blacklist (**HTTP 429**) or a whitelist
(**HTTP 403**).

---

### Named lists, managed at runtime over a Unix socket

```nginx
http {
    ip_acl_socket /var/run/nginx_ip_acl/ip_acl.sock;

    ip_acl_list blacklist;
    ip_acl_list whitelist;

    server {
        listen 8000;

        ip_acl_use blacklist deny;    # 429 if the client IP is in "blacklist"

        location / {
            root /usr/share/nginx/html;
        }

        location /admin/ {
            # A location's own ip_acl_use rules replace its parent's rather
            # than merging with them (same as core allow/deny) — repeat the
            # blacklist here too since we want both to apply.
            ip_acl_use blacklist deny;
            ip_acl_use whitelist allow;   # 403 unless the client IP is in "whitelist"
            root /usr/share/nginx/html;
        }

        location /quiet/ {
            # deny <status>; overrides the default 429 for this rule —
            # 444 is nginx's own "close the connection, no response" code.
            ip_acl_use blacklist deny 444;
            root /usr/share/nginx/html;
        }
    }
}
```

`ip_acl_use` is repeatable within a server/location block; any `deny`-list
match blocks the request, and if at least one `allow`-list is configured the
client must match at least one of them. A location with no `ip_acl_use` of
its own inherits its server's rules.

`ip_acl_use` only takes effect on locations whose response is produced at or
after the access phase (e.g. `root`, `proxy_pass`). A location that responds
via a bare `return` directive is handled during the earlier rewrite phase and
never reaches `ip_acl_use` at all — same as it would bypass core `allow`/`deny`.

Commands sent over the socket are line-based and address a list by name:

```sh
echo '+blacklist,1.2.3.4' | nc -U /var/run/nginx_ip_acl/ip_acl.sock
# OK
echo 'list blacklist' | nc -U /var/run/nginx_ip_acl/ip_acl.sock
# 1.2.3.4
echo '-blacklist,1.2.3.4' | nc -U /var/run/nginx_ip_acl/ip_acl.sock
# OK
```

Dynamic entries auto-expire **1 hour** after they're added. Re-sending
`+<list>,<ip>` for an IP already in the list refreshes its expiry back to a
full hour. There's no background sweep — expired entries are evicted lazily,
the moment they're next checked (an incoming request, a `list <name>`, or
another `+`/`-` on that IP), but they stop blocking requests immediately once
expired regardless. If a `+` finds the shared memory full, expired entries are
swept out of every list and the add is retried before `ERR no memory` is
returned.

Each command must end with a newline. A line cut short is not run until the
rest of it (or EOF) arrives; a connection that stays idle or mid-line for 5
seconds is dropped.

### Socket access and directories

The control socket is created with mode `0660`. Its owner is the user nginx
was started as (normally root); its group is the group of its directory,
`/var/run/nginx_ip_acl`, which is owned by `root:ipctl` with mode
`2750` (the setgid bit passes the group on to the socket). So root and members
of the `ipctl` group can manage the lists, and nobody else can:

```sh
usermod -aG ipctl <user>    # takes effect at the user's next login
```

nginx does not create the socket's directory, and the persist files need a
directory the worker user can write to (`/var/lib/nginx_ip_acl`). The Docker
image creates both. On a host, `/var/run` is a tmpfs, so the socket directory
has to be recreated on every boot. On Debian, the install script below sets
all of this up.

### Installing on Debian

`contrib/debian/install.sh` installs the module next to Debian's own `nginx`
package:

```sh
sudo ./contrib/debian/install.sh                 # builds the module for the installed nginx
sudo ./contrib/debian/install.sh --so ./ngx_http_ip_acl_module.so   # or installs a ready one
```

It:
- builds the module against the source of the installed nginx version;
- installs it into nginx's modules path and enables it through
  `/etc/nginx/modules-enabled`;
- creates the `ipctl` group;
- installs `/etc/tmpfiles.d/nginx_ip_acl.conf`, which creates both
  directories now and on every boot:

```
d /run/nginx_ip_acl      2750 root     ipctl -
d /var/lib/nginx_ip_acl  0700 www-data www-data     -
```

It does not edit `nginx.conf`: it prints the directives to add, then you run
`nginx -t && systemctl restart nginx`. The worker user is read from the nginx
config; override it with `NGINX_USER=...`. Run the script again after an nginx
upgrade: a module only loads into the exact nginx version it was built for.


---

### How it works

The C module follows the standard NGINX module pattern:

- **`ngx_http_ip_acl_shm_t`** — shared-memory state: an array of named lists, each with its own spinlock, count and red-black tree of IPs, shared across all worker processes.
- **`ngx_http_ip_acl_loc_conf_t`** — per-location config holding an `ngx_array_t` of `ip_acl_use` rules (which list, allow/deny, and the deny status), inherited from the parent block when a location sets none of its own.
- **`ngx_http_ip_acl_handler`** — registered at `NGX_HTTP_ACCESS_PHASE`; compares `r->connection->addr_text` against each rule's list and returns that rule's status (429 by default, or whatever `deny <status>;` set) on a deny-list match, or `NGX_HTTP_FORBIDDEN` (403) if allow-lists are configured and none of them match.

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
./configure --with-compat --add-dynamic-module=/path/to/nginx-banip
make modules

# 3. The .so is at:
ls objs/ngx_http_ip_acl_module.so

# 4. Copy to NGINX modules dir and load it.
cp objs/ngx_http_ip_acl_module.so /etc/nginx/modules/
# In nginx.conf (top level):
#   load_module modules/ngx_http_ip_acl_module.so;
```

### Building with Docker

```sh
docker buildx build -t nginx-ip-acl-c .
docker buildx build --no-cache --progress=plain -t nginx-ip-acl-c .
docker run --rm -p 8000:8000 --name nginx-ip-acl-c nginx-ip-acl-c

# build only
docker buildx build --no-cache --progress=plain -t nginx-ip-acl-c .
docker create --name nginx-ip-acl-c-extract nginx-ip-acl-c
docker cp nginx-ip-acl-c-extract:/etc/nginx/modules/ngx_http_ip_acl_module.so .
docker rm nginx-ip-acl-c-extract
```

### Copy module to host
```sh
docker cp nginx-ip-acl-c:/etc/nginx/modules/ngx_http_ip_acl_module.so .
```

### Testing
```sh
docker exec nginx-ip-acl-c sh -c "echo '+blacklist,172.17.0.1\n' | nc -U /var/run/nginx_ip_acl/ip_acl.sock"
docker exec nginx-ip-acl-c sh -c "echo 'list blacklist\n' | nc -U /var/run/nginx_ip_acl/ip_acl.sock"
```

To copy just the built `.so` out to the host (no running container needed):

```sh
docker build --target export --output type=local,dest=. .
# -> ./ngx_http_ip_acl_module.so
```

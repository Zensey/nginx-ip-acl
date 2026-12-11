#!/bin/bash
#
# Installs ngx_http_ip_acl_module on Debian (or a derivative) next to the
# distribution's nginx package, and sets up what the module needs around it:
#
#   - builds the module against the source of the installed nginx version
#     (or takes a ready .so with --so PATH);
#   - installs it into nginx's modules path and, where the Debian layout is
#     in use, enables it through /etc/nginx/modules-enabled;
#   - creates the "ipctl" group — its members may use the control
#     socket without root;
#   - installs /etc/tmpfiles.d/nginx_ip_acl.conf, which creates on every boot:
#       /run/nginx_ip_acl       2750 root:ipctl  (control socket; the
#                                setgid bit hands the group to the socket)
#       /var/lib/nginx_ip_acl   0700 <worker user>      (persist files)
#
# nginx.conf itself is not edited: the directives to add are printed at the
# end. Safe to run again (e.g. after an nginx upgrade, to rebuild).
#
# Usage: sudo ./contrib/debian/install.sh [--so PATH]
# The worker user is taken from nginx's configuration; override it with
# NGINX_USER=<user>.

set -euo pipefail

GROUP=ipctl
SOCK_DIR=/run/nginx_ip_acl
DATA_DIR=/var/lib/nginx_ip_acl
TMPFILES_CONF=/etc/tmpfiles.d/nginx_ip_acl.conf
MODULE=ngx_http_ip_acl_module.so

REPO_DIR=$(cd "$(dirname "$0")/../.." && pwd)

die() { echo "error: $*" >&2; exit 1; }
log() { echo "==> $*"; }

so_path=
case "${1:-}" in
    --so)  so_path=${2:?--so needs a path}; [ -f "$so_path" ] || die "no such file: $so_path" ;;
    "")    ;;
    *)     die "usage: $0 [--so PATH]" ;;
esac

[ "$(id -u)" -eq 0 ] || die "must be run as root"
command -v nginx >/dev/null || die "nginx is not installed (apt-get install nginx)"

nginx_v=$(nginx -V 2>&1)
version=$(sed -n 's#^nginx version: nginx/\([0-9.]*\).*#\1#p' <<<"$nginx_v")
[ -n "$version" ] || die "can't tell the nginx version from 'nginx -V'"

modules_path=$(grep -o -- '--modules-path=[^ ]*' <<<"$nginx_v" | cut -d= -f2 || true)
modules_path=${modules_path:-/usr/lib/nginx/modules}

# The worker user: the "user" directive if the config sets one, else the
# compiled-in default, else Debian's.
if [ -z "${NGINX_USER:-}" ]; then
    NGINX_USER=$(nginx -T 2>/dev/null \
                 | sed -n 's/^[[:space:]]*user[[:space:]]\+\([^[:space:];]\+\).*/\1/p' \
                 | head -n 1 || true)
fi
if [ -z "${NGINX_USER:-}" ]; then
    NGINX_USER=$(grep -o -- '--user=[^ ]*' <<<"$nginx_v" | cut -d= -f2 || true)
fi
NGINX_USER=${NGINX_USER:-www-data}
id "$NGINX_USER" >/dev/null 2>&1 || die "worker user \"$NGINX_USER\" doesn't exist (set NGINX_USER)"
NGINX_GROUP=$(id -gn "$NGINX_USER")

log "nginx $version, modules in $modules_path, workers run as $NGINX_USER"

# ── module ───────────────────────────────────────────────────────────────────

if [ -z "$so_path" ]; then
    # A dynamic module only loads into the exact nginx version it was built
    # for, and only if that binary was configured --with-compat.
    grep -q -- '--with-compat' <<<"$nginx_v" \
        || die "this nginx wasn't built with --with-compat; it can't load a separately built module"

    log "installing build dependencies"
    apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
        build-essential libpcre2-dev libssl-dev zlib1g-dev wget ca-certificates >/dev/null

    build_dir=$(mktemp -d)
    trap 'rm -rf "$build_dir"' EXIT

    log "building the module against nginx-$version"
    wget -q -O "$build_dir/nginx.tar.gz" "https://nginx.org/download/nginx-$version.tar.gz"
    tar -C "$build_dir" -xzf "$build_dir/nginx.tar.gz"
    (
        cd "$build_dir/nginx-$version"
        ./configure --with-compat --add-dynamic-module="$REPO_DIR" >"$build_dir/configure.log" 2>&1 \
            || { tail -n 20 "$build_dir/configure.log"; exit 1; }
        make modules >"$build_dir/make.log" 2>&1 \
            || { tail -n 20 "$build_dir/make.log"; exit 1; }
    ) || die "build failed"
    so_path="$build_dir/nginx-$version/objs/$MODULE"
fi

log "installing $modules_path/$MODULE"
install -d "$modules_path"
if ! [ "$so_path" -ef "$modules_path/$MODULE" ]; then
    install -m 0644 "$so_path" "$modules_path/$MODULE"
fi

if [ -d /etc/nginx/modules-available ] && [ -d /etc/nginx/modules-enabled ]; then
    echo "load_module $modules_path/$MODULE;" >/etc/nginx/modules-available/mod-http-ip-acl.conf
    ln -sf /etc/nginx/modules-available/mod-http-ip-acl.conf \
           /etc/nginx/modules-enabled/50-mod-http-ip-acl.conf
    log "enabled in /etc/nginx/modules-enabled/50-mod-http-ip-acl.conf"
    load_hint=
else
    load_hint="  # at the top level of nginx.conf:
  load_module $modules_path/$MODULE;
"
fi

# ── group and directories ────────────────────────────────────────────────────

if ! getent group "$GROUP" >/dev/null; then
    groupadd --system "$GROUP"
    log "created group $GROUP"
fi

cat >"$TMPFILES_CONF" <<EOF
# ngx_http_ip_acl_module — installed by contrib/debian/install.sh
# Control socket: members of $GROUP may use it (setgid passes the group on).
d $SOCK_DIR  2750 root $GROUP -
# Persist files, written by an nginx worker.
d $DATA_DIR  0700 $NGINX_USER $NGINX_GROUP -
EOF
log "wrote $TMPFILES_CONF"

if command -v systemd-tmpfiles >/dev/null; then
    systemd-tmpfiles --create "$TMPFILES_CONF"
else
    # No systemd: create them now; recreating $SOCK_DIR at boot is up to you.
    install -d -o root -g "$GROUP" -m 2750 "$SOCK_DIR"
    install -d -o "$NGINX_USER" -g "$NGINX_GROUP" -m 0700 "$DATA_DIR"
    echo "warning: systemd-tmpfiles not found; $SOCK_DIR won't be recreated after a reboot" >&2
fi
log "created $SOCK_DIR and $DATA_DIR"

# ── what's left to do by hand ────────────────────────────────────────────────

cat <<EOF

Done. Next:

1. Configure the module in /etc/nginx/nginx.conf (the http-level directives
   can also go in a file under /etc/nginx/conf.d/):

${load_hint}  http {
      ip_acl_socket /var/run/nginx_ip_acl/ip_acl.sock;
      ip_acl_list   blacklist $DATA_DIR/blacklist;
      ...
      server {
          ip_acl_use blacklist deny;
      }
  }

2. Let users manage the lists without root (takes effect at their next login):

  usermod -aG $GROUP <user>

3. Check the config and restart nginx (a restart, not a reload, is needed to
   pick up a new or rebuilt module):

  nginx -t && systemctl restart nginx

Then, e.g.:  printf 'list blacklist\n' | nc -U /var/run/nginx_ip_acl/ip_acl.sock
EOF

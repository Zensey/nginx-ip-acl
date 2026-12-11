# ── build stage ──────────────────────────────────────────────────────────────
# Docker Hub does not publish a `nginx:1.26-trixie` image. Use the current
# official 1.26 Debian-based tag instead; it is the supported runtime for this
# dynamic module build.
FROM nginx:1.26-bookworm AS builder

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    libpcre2-dev \
    libssl-dev \
    zlib1g-dev \
    wget \
    dos2unix \
    && rm -rf /var/lib/apt/lists/*

# Download the exact source version that matches the runtime nginx image.
RUN NGX_VERSION=$(nginx -v 2>&1 | grep -oE '[0-9]+\.[0-9]+\.[0-9]+') \
    && wget -q https://nginx.org/download/nginx-${NGX_VERSION}.tar.gz \
    && tar xf nginx-${NGX_VERSION}.tar.gz \
    && mv nginx-${NGX_VERSION} /nginx-src

COPY ./config /module/
COPY ./ngx_http_ip_acl_module.c ./ngx_http_ip_acl_store.c ./ngx_http_ip_acl_store.h /module/

# Strip Windows CR from all module files so the shell can source `config`.
RUN find /module -type f | xargs dos2unix

# Configure with --with-compat so the .so is ABI-compatible with the
# pre-built nginx binary in the runtime image.
RUN cd /nginx-src \
    && ./configure \
        --with-compat \
        --with-cc-opt="-g0" \
        --add-dynamic-module=/module \
    && make modules \
    && ls -la objs/*.so

# ── export stage ─────────────────────────────────────────────────────────────
# Lets the built .so be pulled out to the host without starting a container:
#   docker build --target export --output type=local,dest=. .
FROM scratch AS export
COPY --from=builder /nginx-src/objs/ngx_http_ip_acl_module.so /ngx_http_ip_acl_module.so

# ── test stage ───────────────────────────────────────────────────────────────
# Unit tests for the list tree (ngx_http_ip_acl_store.c), compiled against the
# nginx headers/objects configured in the builder stage. Building the stage
# only compiles them; running the image executes them and prints the report
# (exit status non-zero if a test fails) — see `make test`:
#   docker build --target test -t nginx-ipacl-c-test . && docker run --rm nginx-ipacl-c-test
FROM builder AS test
COPY ./tests /tests
RUN find /tests -type f | xargs dos2unix
RUN cd /nginx-src     && gcc -g -O1 -DIP_ACL_STORE_TEST -Wall -Wextra -Wno-unused-parameter         -I src/core -I src/event -I src/event/modules -I src/os/unix         -I objs -I /module         -o /tests/test_store         /tests/test_store.c /module/ngx_http_ip_acl_store.c         src/core/ngx_rbtree.c src/core/ngx_crc32.c
CMD ["/tests/test_store"]

# ── runtime stage ─────────────────────────────────────────────────────────────
FROM nginx:1.26-bookworm

RUN apt-get update && apt-get install netcat-openbsd

COPY --from=builder /nginx-src/objs/ngx_http_ip_acl_module.so \
                    /etc/nginx/modules/ngx_http_ip_acl_module.so

COPY nginx.conf /etc/nginx/nginx.conf

# Directory for the control socket (ip_acl_socket in nginx.conf); nginx won't
# create it. Only root and the ipctl group can reach the socket, and
# the setgid bit gives the socket that group (see contrib/debian/install.sh).
RUN groupadd --system ipctl \
    && install -d -o root -g ipctl -m 2750 /var/run/nginx_ip_acl

# Directory for the lists' persist files (ip_acl_list in nginx.conf). They are
# written by a worker process (user nginx), via a ".tmp" file renamed into
# place, so the worker needs write access to the directory itself.
RUN install -d -o nginx -g nginx -m 0700 /var/lib/nginx_ip_acl

EXPOSE 8000
CMD ["nginx", "-g", "daemon off;"]

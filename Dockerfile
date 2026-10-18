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
COPY ./ngx_http_ip_acl_module.c /module/

# Strip Windows CR from all module files so the shell can source `config`.
RUN find /module -type f | xargs dos2unix

# Configure with --with-compat so the .so is ABI-compatible with the
# pre-built nginx binary in the runtime image.
RUN cd /nginx-src \
    && ./configure \
        --with-compat \
        --add-dynamic-module=/module \
    && make modules \
    && ls -la objs/*.so

# ── export stage ─────────────────────────────────────────────────────────────
# Lets the built .so be pulled out to the host without starting a container:
#   docker build --target export --output type=local,dest=. .
FROM scratch AS export
COPY --from=builder /nginx-src/objs/ngx_http_ip_acl_module.so /ngx_http_ip_acl_module.so

# ── runtime stage ─────────────────────────────────────────────────────────────
FROM nginx:1.26-bookworm

RUN apt-get update && apt-get install netcat-openbsd

COPY --from=builder /nginx-src/objs/ngx_http_ip_acl_module.so \
                    /etc/nginx/modules/ngx_http_ip_acl_module.so

COPY nginx.conf /etc/nginx/nginx.conf

EXPOSE 8000
CMD ["nginx", "-g", "daemon off;"]

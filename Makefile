IMAGE      := nginx-ipacl-c
CONTAINER  := nginx-ipacl-c
PORT       := 8000
SOCK       := /var/run/nginx_ip_acl/ip_acl.sock

.PHONY: test build build-nocache run stop logs shell smoke export clean rebuild

## Run the unit tests (list tree + CRC32 collision cases) in the builder image:
## build the test binary quietly, then run it so its report is what you see.
test:
	docker buildx build -q --target test -t $(IMAGE)-test .
	docker run --rm -t $(IMAGE)-test

## Build the Docker image (cached).
build:
	docker buildx build --progress=plain -t $(IMAGE) .

build-so:
	docker buildx build --no-cache --progress=plain -t nginx-ipacl-c .
	docker create --name nginx-ipacl-c-extract nginx-ipacl-c
	docker cp nginx-ipacl-c-extract:/etc/nginx/modules/ngx_http_ip_acl_module.so .
	docker rm nginx-ipacl-c-extract

## Build the Docker image from scratch, no layer cache.
build-nocache:
	docker buildx build --no-cache --progress=plain -t $(IMAGE) .

## Run the image, publishing the HTTP port. Foreground; Ctrl-C to stop.
run: stop
	docker run --rm -p $(PORT):$(PORT) --name $(CONTAINER) $(IMAGE)

## Stop and remove a running container, if any.
stop:
	-docker rm -f $(CONTAINER) >/dev/null 2>&1

## Tail the running container's nginx logs.
logs:
	docker logs -f $(CONTAINER)

## Open a shell in the running container.
shell:
	docker exec -it $(CONTAINER) sh

## Exercise the module over the control socket + HTTP against a running container.
smoke:
	docker exec $(CONTAINER) sh -c "printf '+blacklist,172.17.0.1\n' | nc -U $(SOCK)"
	docker exec $(CONTAINER) sh -c "printf 'list blacklist\n' | nc -U $(SOCK)"
	curl -sv --interface 192.168.1.100 http://127.0.0.1:$(PORT)/ || true
	curl -sv http://127.0.0.1:$(PORT)/ || true

## Extract just the compiled .so to the repo root, without keeping a container around.
export:
	docker build --target export --output type=local,dest=. .

## Remove the built image, any stopped container, and the extracted .so.
clean: stop
	-docker rmi $(IMAGE) $(IMAGE)-test >/dev/null 2>&1
	-rm -f ngx_http_ip_acl_module.so

## build-nocache + export in one shot.
rebuild: build-nocache export

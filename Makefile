.RECIPEPREFIX = >
CC ?= cc
CFLAGS ?= -O2 -Wall -Wextra -std=gnu11 -Isrc -Ithird_party/kcp
KCP = third_party/kcp/ikcp.c
.PHONY: all fetch selftest integration clean
all: embengdns-vaydns-server embengdns-vaydns-client
fetch:
> sh scripts/fetch-kcp.sh
third_party/kcp/ikcp.c:
> sh scripts/fetch-kcp.sh
embengdns-vaydns-server: src/server.c src/vaydns.c src/vaydns.h third_party/kcp/ikcp.c
> $(CC) $(CFLAGS) -o $@ src/server.c src/vaydns.c $(KCP)
embengdns-vaydns-client: src/client.c src/vaydns.c src/vaydns.h third_party/kcp/ikcp.c
> $(CC) $(CFLAGS) -o $@ src/client.c src/vaydns.c $(KCP)
selftest: src/selftest.c src/vaydns.c src/vaydns.h
> $(CC) $(CFLAGS) -o $@ src/selftest.c src/vaydns.c
> ./selftest
integration: all
> sh scripts/integration.sh
clean:
> rm -f embengdns-vaydns-server embengdns-vaydns-client selftest

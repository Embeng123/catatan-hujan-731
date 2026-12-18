.RECIPEPREFIX = >
CC ?= cc
CFLAGS ?= -O2 -Wall -Wextra -std=gnu11 -Isrc -Ithird_party/kcp
KCP = third_party/kcp/ikcp.c
.PHONY: all fetch selftest integration clean
all: catatan-hujan-server catatan-hujan-client
fetch:
> sh scripts/fetch-kcp.sh
third_party/kcp/ikcp.c:
> sh scripts/fetch-kcp.sh
catatan-hujan-server: src/server.c src/vaydns.c src/vaydns.h third_party/kcp/ikcp.c
> $(CC) $(CFLAGS) -o $@ src/server.c src/vaydns.c $(KCP)
catatan-hujan-client: src/client.c src/vaydns.c src/vaydns.h third_party/kcp/ikcp.c
> $(CC) $(CFLAGS) -o $@ src/client.c src/vaydns.c $(KCP)
selftest: src/selftest.c src/vaydns.c src/vaydns.h
> $(CC) $(CFLAGS) -o $@ src/selftest.c src/vaydns.c
> ./selftest
integration: all
> sh scripts/integration.sh
clean:
> rm -f catatan-hujan-server catatan-hujan-client selftest

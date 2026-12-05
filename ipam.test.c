/*
 * Copyright (c) 2026 Pantacor Ltd.
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <arpa/inet.h>

#include "ipam.h"

// Always evaluated, also with -DNDEBUG: the code under test runs inside it
#define CHECK(expr)                                                            \
	do {                                                                   \
		if (!(expr)) {                                                 \
			fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, \
				__LINE__, #expr);                              \
			exit(1);                                               \
		}                                                              \
	} while (0)

// ipam.c logs through __log; print instead of linking the logger
void __log(char *module, int level, const char *fmt, ...)
{
	va_list args;

	(void)level;
	va_start(args, fmt);
	printf("[%s] ", module);
	vprintf(fmt, args);
	printf("\n");
	va_end(args);
}

static uint32_t ip_of(const char *s)
{
	struct in_addr addr;

	CHECK(inet_pton(AF_INET, s, &addr) == 1);
	return addr.s_addr;
}

static int lease_count(struct pv_ip_pool *pool)
{
	struct pv_ip_lease *lease;
	int n = 0;

	dl_list_for_each(lease, &pool->leases, struct pv_ip_lease, list)
	{
		n++;
	}
	return n;
}

// A container restarts on its own static lease; others cannot take it
static void test_reserve_reuse(struct pv_ip_pool *pool)
{
	struct pv_ip_lease *lease;
	bool acquired = false;

	// first start of a container with a static IP takes the lease
	CHECK(pv_ipam_reserve("testpool", "app", "10.77.0.10/24", &acquired) ==
	      0);
	CHECK(acquired);
	CHECK(lease_count(pool) == 1);

	// a later start of the same container (after a stop, from STAGED or
	// on auto-recovery) reuses its lease instead of failing, and says so:
	// a failed restart must not release a lease it did not acquire
	CHECK(pv_ipam_reserve("testpool", "app", "10.77.0.10/24", &acquired) ==
	      0);
	CHECK(!acquired);
	CHECK(lease_count(pool) == 1);
	lease = pv_ipam_get_lease("testpool", "app");
	CHECK(lease && lease->ip == ip_of("10.77.0.10"));

	// another container cannot take an IP that is leased
	CHECK(pv_ipam_reserve("testpool", "other", "10.77.0.10/24",
			      &acquired) == -1);
	CHECK(lease_count(pool) == 1);
	CHECK(!pv_ipam_get_lease("testpool", "other"));

	// one lease per container per pool: a different IP is refused
	CHECK(pv_ipam_reserve("testpool", "app", "10.77.0.11/24", &acquired) ==
	      -1);
	CHECK(lease_count(pool) == 1);
	lease = pv_ipam_get_lease("testpool", "app");
	CHECK(lease && lease->ip == ip_of("10.77.0.10"));
}

// A backend reservation belongs to no container, even one named like it
static void test_backend_lease(struct pv_ip_pool *pool)
{
	bool acquired = false;

	CHECK(pv_ipam_reserve_static(ip_of("10.77.0.20"), "bk") == 0);
	CHECK(lease_count(pool) == 2);

	// container "bk" holds no lease, so only the backend kind refuses it
	CHECK(pv_ipam_reserve("testpool", "bk", "10.77.0.20/24", &acquired) ==
	      -1);
	CHECK(!pv_ipam_get_lease("testpool", "bk"));
	CHECK(lease_count(pool) == 2);

	// releasing container "bk" leaves the backend lease in place
	pv_ipam_release("testpool", "bk");
	CHECK(lease_count(pool) == 2);
	CHECK(pv_ipam_reserve("testpool", "other", "10.77.0.20/24",
			      &acquired) == -1);

	// a dynamic allocation skips it, and is reused on a later start
	char *dyn = pv_ipam_allocate("testpool", "dyn", &acquired);
	CHECK(dyn && acquired);
	CHECK(strcmp(dyn, "10.77.0.20/24") != 0 &&
	      strcmp(dyn, "10.77.0.10/24") != 0);
	char *again = pv_ipam_allocate("testpool", "dyn", &acquired);
	CHECK(again && !acquired && !strcmp(dyn, again));
	CHECK(lease_count(pool) == 3);
	free(dyn);
	free(again);
	pv_ipam_release("testpool", "dyn");
	CHECK(lease_count(pool) == 2);
}

static void test_bad_input(void)
{
	bool acquired = false;

	// the gateway, addresses outside the subnet and bad input still fail
	CHECK(pv_ipam_reserve("testpool", "app", "10.77.0.1/24", &acquired) ==
	      -1);
	CHECK(pv_ipam_reserve("testpool", "app", "10.78.0.10/24", &acquired) ==
	      -1);
	CHECK(pv_ipam_reserve("testpool", "app", "not-an-ip", &acquired) == -1);
	CHECK(pv_ipam_reserve("testpool", "app", "10.77.0.100000000/24",
			      &acquired) == -1);
	CHECK(pv_ipam_reserve("nopool", "app", "10.77.0.10/24", &acquired) ==
	      -1);
	CHECK(pv_ipam_reserve("testpool", NULL, "10.77.0.10/24", &acquired) ==
	      -1);
	CHECK(pv_ipam_reserve("testpool", "app", NULL, &acquired) == -1);
	// a prefix other than the pool's, or a malformed one, is refused
	CHECK(pv_ipam_reserve("testpool", "app2", "10.77.0.12/16", &acquired) ==
	      -1);
	CHECK(pv_ipam_reserve("testpool", "app2", "10.77.0.12/", &acquired) ==
	      -1);
	CHECK(pv_ipam_reserve("testpool", "app2", "10.77.0.12/24x",
			      &acquired) == -1);
	CHECK(!pv_ipam_get_lease("testpool", "app2"));
	CHECK(pv_ipam_reserve("testpool", "app", "10.77.0.10/24", NULL) == -1);
	CHECK(!pv_ipam_allocate("testpool", NULL, &acquired));
	CHECK(!pv_ipam_allocate("testpool", "app", NULL));
	CHECK(!pv_ipam_get_lease("testpool", NULL));
}

// Release frees only the container's own lease, never a backend lease
static void test_release(struct pv_ip_pool *pool)
{
	bool acquired = false;

	pv_ipam_release("testpool", "app");
	CHECK(!pv_ipam_get_lease("testpool", "app"));
	CHECK(lease_count(pool) == 1);
	pv_ipam_release("testpool", "app");
	CHECK(lease_count(pool) == 1);

	// once released, another container may take the IP (a bare address
	// takes the pool's prefix)
	CHECK(pv_ipam_reserve("testpool", "other", "10.77.0.10", &acquired) ==
	      0);
	CHECK(acquired);
	CHECK(lease_count(pool) == 2);
}

// The allocator wraps once around the subnet, so an address released below
// its cursor is handed out again instead of the pool reporting exhaustion
static void test_cursor_wraps(void)
{
	static const char *const names[] = { "w0", "w1", "w2", "w3", "w4" };
	bool acquired = false;
	char *ip;

	// 10.99.0.0/29: hosts .1-.6, .1 is the gateway, so .2-.6 are free
	CHECK(pv_ipam_add_pool("wrap", POOL_TYPE_BRIDGE, "pvtbr2",
			       "10.99.0.0/29", "10.99.0.1", false));
	for (int i = 0; i < 5; i++) {
		ip = pv_ipam_allocate("wrap", names[i], &acquired);
		CHECK(ip && acquired);
		free(ip);
	}
	CHECK(!pv_ipam_allocate("wrap", "w5", &acquired));

	pv_ipam_release("wrap", "w1");
	ip = pv_ipam_allocate("wrap", "w5", &acquired);
	CHECK(ip && acquired && !strcmp(ip, "10.99.0.3/29"));
	free(ip);

	// with the cursor mid-subnet (after .3), the search runs to the top,
	// then wraps to the bottom of the subnet
	pv_ipam_release("wrap", "w4");
	pv_ipam_release("wrap", "w0");
	CHECK(pv_ipam_reserve("wrap", "s6", "10.99.0.6/29", &acquired) == 0);
	ip = pv_ipam_allocate("wrap", "w6", &acquired);
	CHECK(ip && acquired && !strcmp(ip, "10.99.0.2/29"));
	free(ip);
}

// No fixed cap: every pool the device declares is kept and found
static void test_many_pools(void)
{
	char name[16], bridge[16], subnet[32], gateway[32];
	struct pv_ip_pool *last = NULL;
	bool acquired = false;
	char *ip;

	for (int i = 0; i < 100; i++) {
		snprintf(name, sizeof(name), "many%d", i);
		snprintf(bridge, sizeof(bridge), "pvm%d", i);
		snprintf(subnet, sizeof(subnet), "10.200.%d.0/24", i);
		snprintf(gateway, sizeof(gateway), "10.200.%d.1", i);
		last = pv_ipam_add_pool(name, POOL_TYPE_BRIDGE, bridge, subnet,
					gateway, false);
		CHECK(last);
	}
	CHECK(pv_ipam_find_pool("many99") == last);
	CHECK(!pv_ipam_add_pool("many99", POOL_TYPE_BRIDGE, "pvx",
				"10.201.0.0/24", "10.201.0.1", false));
	ip = pv_ipam_allocate("many99", "app", &acquired);
	CHECK(ip && acquired && !strcmp(ip, "10.200.99.2/24"));
	free(ip);
	CHECK(pv_ipam_reserve_static(ip_of("10.200.99.9"), "bk") == 0);
	CHECK(pv_ipam_get()->npools >= 100);
}

// Two interfaces of one platform in the same pool are found
static void test_shared_pool(void)
{
	struct pv_platform_network *net =
		pv_platform_network_new(NET_MODE_POOL);
	const char *shared;

	CHECK(net);
	CHECK(pv_platform_network_add_iface(net, "eth0", "testpool"));
	CHECK(pv_platform_network_add_iface(net, "eth1", "wrap"));
	CHECK(pv_platform_network_shared_pool(net, &shared) == 0 && !shared);
	CHECK(pv_platform_network_add_iface(net, "eth2", "testpool"));
	CHECK(pv_platform_network_shared_pool(net, &shared) == 0);
	CHECK(shared && !strcmp(shared, "testpool"));
	CHECK(pv_platform_network_shared_pool(net, NULL) == -1);
	pv_platform_network_free(net);
	CHECK(pv_platform_network_shared_pool(NULL, &shared) == 0 && !shared);
}

static struct pv_platform_network *net_of(int n)
{
	struct pv_platform_network *net =
		pv_platform_network_new(NET_MODE_POOL);
	char name[16];

	CHECK(net);
	for (int i = 0; i < n; i++) {
		snprintf(name, sizeof(name), "eth%d", i);
		CHECK(pv_platform_network_add_iface(net, name, name));
	}
	return net;
}

// Exactly PV_NET_MAX_IFACES interfaces are accepted; one more is an error
static void test_shared_pool_bound(void)
{
	struct pv_platform_network *net = net_of(PV_NET_MAX_IFACES);
	const char *shared = "x";

	CHECK(pv_platform_network_shared_pool(net, &shared) == 0 && !shared);
	pv_platform_network_free(net);

	net = net_of(PV_NET_MAX_IFACES + 1);
	CHECK(pv_platform_network_shared_pool(net, &shared) == -1);
	pv_platform_network_free(net);
}

// The pool's network and broadcast addresses are never leased
static void test_net_bcast(void)
{
	bool acquired = false;

	CHECK(pv_ipam_reserve("testpool", "nb", "10.77.0.0", &acquired) == -1);
	CHECK(pv_ipam_reserve("testpool", "nb", "10.77.0.255/24", &acquired) ==
	      -1);
	CHECK(!pv_ipam_get_lease("testpool", "nb"));
	CHECK(pv_ipam_reserve_static(ip_of("10.77.0.0"), "nb") == -1);
	CHECK(pv_ipam_reserve_static(ip_of("10.77.0.255"), "nb") == -1);
}

// A /30 still refuses its network and broadcast addresses
static void test_net_bcast_30(void)
{
	bool acquired = false;

	CHECK(pv_ipam_add_pool("p30", POOL_TYPE_BRIDGE, "pvtbr30",
			       "10.89.0.0/30", "10.89.0.1", false));
	CHECK(pv_ipam_reserve("p30", "a", "10.89.0.0", &acquired) == -1);
	CHECK(pv_ipam_reserve("p30", "a", "10.89.0.3", &acquired) == -1);
	CHECK(pv_ipam_reserve("p30", "a", "10.89.0.2/30", &acquired) == 0);
	CHECK(acquired);
}

// A /31 (RFC 3021) has no network or broadcast address: the peer of the
// gateway is a host address
static void test_p2p_31(void)
{
	bool acquired = false;
	char *c;

	CHECK(pv_ipam_add_pool("p31", POOL_TYPE_BRIDGE, "pvtbr31",
			       "10.90.0.0/31", "10.90.0.0", false));
	CHECK(pv_ipam_reserve("p31", "b", "10.90.0.0", &acquired) == -1);
	CHECK(pv_ipam_reserve("p31", "a", "10.90.0.1/31", &acquired) == 0);
	CHECK(acquired);
	c = pv_ipam_static_cidr("p31", "a");
	CHECK(c && !strcmp(c, "10.90.0.1/31"));
	free(c);
}

// A dynamic container on a /31 gets the address that isn't the gateway, and
// the pool is then full
static void test_p2p_31_dynamic(void)
{
	bool acquired = false;
	char *ip;

	CHECK(pv_ipam_add_pool("p31d", POOL_TYPE_BRIDGE, "pvtbr31d",
			       "10.92.0.0/31", "10.92.0.0", false));
	ip = pv_ipam_allocate("p31d", "d", &acquired);
	CHECK(ip && !strcmp(ip, "10.92.0.1/31"));
	CHECK(acquired);
	free(ip);
	CHECK(pv_ipam_allocate("p31d", "e", &acquired) == NULL);
}

// A /32 holds one host address. Its gateway is deliberately outside the
// subnet: pv_ipam_add_pool doesn't validate it, and a /32 has no room for one
static void test_host_32(void)
{
	bool acquired = false;

	CHECK(pv_ipam_add_pool("p32", POOL_TYPE_BRIDGE, "pvtbr32",
			       "10.91.0.5/32", "10.91.0.9", false));
	CHECK(pv_ipam_reserve("p32", "a", "10.91.0.5/32", &acquired) == 0);
	CHECK(acquired);
	CHECK(pv_ipam_reserve("p32", "b", "10.91.0.6", &acquired) == -1);

	// dynamic: the one address is handed out, then the pool is full
	char *ip;
	CHECK(pv_ipam_add_pool("p32d", POOL_TYPE_BRIDGE, "pvtbr32d",
			       "10.93.0.7/32", "10.93.0.9", false));
	ip = pv_ipam_allocate("p32d", "d", &acquired);
	CHECK(ip && !strcmp(ip, "10.93.0.7/32"));
	free(ip);
	CHECK(pv_ipam_allocate("p32d", "e", &acquired) == NULL);
}

// The static IP is published from the container's lease, with the pool's
// prefix; without a lease there is nothing to publish
static void test_static_cidr(void)
{
	bool acquired = false;
	char *c;

	CHECK(pv_ipam_reserve("testpool", "sc", "10.77.0.42", &acquired) == 0);
	c = pv_ipam_static_cidr("testpool", "sc");
	CHECK(c && !strcmp(c, "10.77.0.42/24"));
	free(c);
	CHECK(!pv_ipam_static_cidr("testpool", "nolease"));
	CHECK(!pv_ipam_static_cidr("nopool", "sc"));
	CHECK(!pv_ipam_static_cidr(NULL, "sc"));
	CHECK(!pv_ipam_static_cidr("testpool", NULL));
	pv_ipam_release("testpool", "sc");
}

static void test_format(void)
{
	uint32_t subnet, mask;
	char *s;

	CHECK(pv_ipam_parse_cidr("128.0.0.0/1", &subnet, &mask) == 0);
	CHECK(mask == htonl(0x80000000u));
	CHECK(pv_ipam_parse_cidr("10.0.0.0/32", &subnet, &mask) == 0);
	CHECK(mask == 0xffffffffu);
	s = pv_ipam_ip_to_str(ip_of("10.77.0.5"));
	CHECK(s && !strcmp(s, "10.77.0.5"));
	free(s);
}

// A lease list longer than the subnet (only a corrupt one can be) stops
// the walk with an error instead of being trusted
static void test_bounded_walk(void)
{
	struct pv_ip_pool *small;
	bool acquired = false;
	char name[16];

	small = pv_ipam_add_pool("small", POOL_TYPE_BRIDGE, "pvtbr1",
				 "10.88.0.0/30", "10.88.0.1", false);
	CHECK(small);
	for (int i = 0; i < 5; i++) {
		struct pv_ip_lease *l = calloc(1, sizeof(*l));
		CHECK(l);
		snprintf(name, sizeof(name), "junk%d", i);
		l->container_name = strdup(name);
		CHECK(l->container_name);
		l->ip = ip_of("10.88.0.3");
		dl_list_init(&l->list);
		dl_list_add_tail(&small->leases, &l->list);
	}

	CHECK(pv_ipam_reserve("small", "app", "10.88.0.2/30", &acquired) == -1);
	CHECK(!pv_ipam_allocate("small", "app", &acquired));
	CHECK(!pv_ipam_get_lease("small", "junk4"));
	CHECK(lease_count(small) == 5);
}

int main(void)
{
	struct pv_ip_pool *pool;

	CHECK(pv_ipam_init() == 0);
	pool = pv_ipam_add_pool("testpool", POOL_TYPE_BRIDGE, "pvtbr0",
				"10.77.0.0/24", "10.77.0.1", false);
	CHECK(pool);

	test_reserve_reuse(pool);
	test_backend_lease(pool);
	test_bad_input();
	test_release(pool);
	test_cursor_wraps();
	test_shared_pool();
	test_shared_pool_bound();
	test_net_bcast();
	test_net_bcast_30();
	test_p2p_31();
	test_p2p_31_dynamic();
	test_host_32();
	test_static_cidr();
	test_format();
	test_bounded_walk();
	test_many_pools();

	pv_ipam_free();
	printf("ipam tests passed\n");
	return 0;
}

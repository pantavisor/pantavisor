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

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>

#include <sys/socket.h>
#include <sys/ioctl.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <linux/if.h>
#include <linux/sockios.h>

#include "ipam.h"
#include "config.h"
#include "utils/str.h"

#define MODULE_NAME "ipam"
#define pv_log(level, msg, ...)                                                \
	vlog(MODULE_NAME, level, "(%s:%d) " msg, __FUNCTION__, __LINE__,       \
	     ##__VA_ARGS__)
#include "log.h"

// Global IPAM state
static struct pv_ipam ipam_state = { .initialized = false };

// What a pool walk looks for: the pool of a name, or the pool whose subnet
// holds an address
struct pool_match {
	const char *name;
	bool by_ip;
	uint32_t ip; // network byte order
};

static bool pool_matches(const struct pv_ip_pool *pool,
			 const struct pool_match *m)
{
	if (m->name)
		return pool->name && !strcmp(pool->name, m->name);
	if (m->by_ip)
		return pv_ipam_ip_in_subnet(m->ip, pool->subnet, pool->mask);
	return false;
}

// Walk at most the npools pools pv_ipam_add_pool registered, following node
// pointers so no entry is ever computed from the list head. Returns the
// first pool matching m, or NULL; a longer list is corrupt and is logged.
static struct pv_ip_pool *find_pool(const struct pool_match *m)
{
	struct dl_list *node = ipam_state.pools.next;
	unsigned int i;

	for (i = 0; i < ipam_state.npools && node && node != &ipam_state.pools;
	     i++) {
		struct pv_ip_pool *pool =
			dl_list_entry(node, struct pv_ip_pool, list);
		if (pool_matches(pool, m))
			return pool;
		node = node->next;
	}

	if (node && node != &ipam_state.pools)
		pv_log(ERROR, "pool list is longer than its %u pools",
		       ipam_state.npools);
	return NULL;
}

int pv_ipam_init(void)
{
	if (ipam_state.initialized)
		return 0;

	dl_list_init(&ipam_state.pools);
	ipam_state.npools = 0;
	ipam_state.initialized = true;

	pv_log(INFO, "IPAM subsystem initialized");
	return 0;
}

void pv_ipam_free(void)
{
	struct pv_ip_pool *pool, *pool_tmp;
	struct pv_ip_lease *lease, *lease_tmp;

	dl_list_for_each_safe(pool, pool_tmp, &ipam_state.pools,
			      struct pv_ip_pool, list)
	{
		dl_list_for_each_safe(lease, lease_tmp, &pool->leases,
				      struct pv_ip_lease, list)
		{
			dl_list_del(&lease->list);
			if (lease->container_name)
				free(lease->container_name);
			free(lease);
		}
		dl_list_del(&pool->list);
		if (pool->name)
			free(pool->name);
		if (pool->bridge)
			free(pool->bridge);
		if (pool->parent)
			free(pool->parent);
		free(pool);
	}

	ipam_state.npools = 0;
	ipam_state.initialized = false;
	pv_log(INFO, "IPAM subsystem freed");
}

struct pv_ipam *pv_ipam_get(void)
{
	return &ipam_state;
}

int pv_ipam_parse_cidr(const char *cidr, uint32_t *subnet, uint32_t *mask)
{
	char *cidr_copy, *slash;
	int prefix_len;
	struct in_addr addr;

	if (!cidr || !subnet || !mask)
		return -1;

	cidr_copy = strdup(cidr);
	if (!cidr_copy)
		return -1;

	slash = strchr(cidr_copy, '/');
	if (!slash) {
		free(cidr_copy);
		return -1;
	}

	*slash = '\0';
	prefix_len = atoi(slash + 1);

	if (prefix_len < 0 || prefix_len > 32) {
		free(cidr_copy);
		return -1;
	}

	if (inet_pton(AF_INET, cidr_copy, &addr) != 1) {
		free(cidr_copy);
		return -1;
	}

	*subnet = addr.s_addr;

	if (prefix_len == 0)
		*mask = 0;
	else
		*mask = htonl(~((1u << (32 - prefix_len)) - 1u));

	free(cidr_copy);
	return 0;
}

char *pv_ipam_ip_to_str(uint32_t ip)
{
	char buf[INET_ADDRSTRLEN];
	struct in_addr addr = { .s_addr = ip };

	if (!inet_ntop(AF_INET, &addr, buf, sizeof(buf)))
		return NULL;
	return strdup(buf);
}

bool pv_ipam_ip_in_subnet(uint32_t ip, uint32_t subnet, uint32_t mask)
{
	return (ip & mask) == (subnet & mask);
}

static void free_pool(struct pv_ip_pool *pool)
{
	free(pool->name);
	free(pool->bridge);
	free(pool->parent);
	free(pool);
}

struct pv_ip_pool *pv_ipam_add_pool(const char *name, pv_pool_type_t type,
				    const char *bridge_or_parent,
				    const char *subnet_cidr,
				    const char *gateway, bool nat)
{
	struct pv_ip_pool *pool;
	uint32_t subnet, mask;
	struct in_addr gw_addr;

	if (!name || !bridge_or_parent || !subnet_cidr || !gateway) {
		pv_log(ERROR, "invalid pool parameters");
		return NULL;
	}

	if (pv_ipam_parse_cidr(subnet_cidr, &subnet, &mask) < 0) {
		pv_log(ERROR, "invalid subnet CIDR: %s", subnet_cidr);
		return NULL;
	}

	if (inet_pton(AF_INET, gateway, &gw_addr) != 1) {
		pv_log(ERROR, "invalid gateway IP: %s", gateway);
		return NULL;
	}

	if (pv_ipam_find_pool(name)) {
		pv_log(WARN, "pool '%s' already exists", name);
		return NULL;
	}

	pool = calloc(1, sizeof(struct pv_ip_pool));
	if (!pool) {
		pv_log(ERROR, "out of memory adding pool '%s'", name);
		return NULL;
	}

	pool->name = strdup(name);
	pool->type = type;
	pool->subnet = subnet;
	pool->mask = mask;
	pool->gateway = gw_addr.s_addr;
	pool->nat = nat;
	pool->bridge_created = false;

	if (type == POOL_TYPE_BRIDGE)
		pool->bridge = strdup(bridge_or_parent);
	else
		pool->parent = strdup(bridge_or_parent);

	if (!pool->name || (!pool->bridge && !pool->parent)) {
		pv_log(ERROR, "out of memory adding pool '%s'", name);
		free_pool(pool);
		return NULL;
	}

	// Start allocating from gateway + 1
	pool->next_ip = ntohl(gw_addr.s_addr) + 1;

	dl_list_init(&pool->leases);
	dl_list_init(&pool->list);
	dl_list_add_tail(&ipam_state.pools, &pool->list);
	ipam_state.npools++;

	pv_log(INFO, "added pool '%s': type=%s, subnet=%s, gateway=%s, nat=%s",
	       name, type == POOL_TYPE_BRIDGE ? "bridge" : "macvlan",
	       subnet_cidr, gateway, nat ? "yes" : "no");

	return pool;
}

struct pv_ip_pool *pv_ipam_find_pool(const char *name)
{
	struct pool_match m = { .name = name };

	if (!name)
		return NULL;

	return find_pool(&m);
}

// What a lease walk looks for: the lease on an address, or the container
// lease of a name (backend leases never match a name)
struct lease_match {
	bool by_ip;
	uint32_t ip; // network byte order
	const char *name;
};

static bool lease_matches(const struct pv_ip_lease *lease,
			  const struct lease_match *m)
{
	if (m->by_ip)
		return lease->ip == m->ip;

	return lease->kind == PV_LEASE_CONTAINER && lease->container_name &&
	       !strcmp(lease->container_name, m->name);
}

// Number of addresses in the pool's subnet: no pool holds more leases, as
// each lease has its own address
static uint64_t pool_lease_bound(const struct pv_ip_pool *pool)
{
	return (uint64_t)(~ntohl(pool->mask)) + 1;
}

// Walk the pool's leases, at most one per address of its subnet. Returns 0
// and sets *found to the matching lease (NULL when none matches), or -1 if
// the list is longer than the subnet, which only a corrupt list can be.
static int find_lease(struct pv_ip_pool *pool, const struct lease_match *m,
		      struct pv_ip_lease **found)
{
	struct pv_ip_lease *lease;
	uint64_t bound = pool_lease_bound(pool);
	uint64_t walked = 0;

	*found = NULL;
	dl_list_for_each(lease, &pool->leases, struct pv_ip_lease, list)
	{
		walked++;
		if (walked > bound) {
			pv_log(ERROR,
			       "pool '%s' holds more leases than its %llu addresses",
			       pool->name, (unsigned long long)bound);
			return -1;
		}
		if (lease_matches(lease, m)) {
			*found = lease;
			return 0;
		}
	}

	return 0;
}

static int find_lease_by_ip(struct pv_ip_pool *pool, uint32_t ip,
			    struct pv_ip_lease **found)
{
	struct lease_match m = { .by_ip = true, .ip = ip };

	return find_lease(pool, &m, found);
}

static int find_lease_by_name(struct pv_ip_pool *pool, const char *name,
			      struct pv_ip_lease **found)
{
	struct lease_match m = { .by_ip = false, .name = name };

	return find_lease(pool, &m, found);
}

// Returns 1 if ip is free in the pool, 0 if it is the gateway or a lease
// holds it, -1 if the lease list is corrupt
static int is_ip_available(struct pv_ip_pool *pool, uint32_t ip)
{
	struct pv_ip_lease *lease;

	if (ip == pool->gateway)
		return 0;

	if (find_lease_by_ip(pool, ip, &lease) < 0)
		return -1;

	return lease ? 0 : 1;
}

// Prefix length of the pool's subnet
static int pool_prefix(const struct pv_ip_pool *pool)
{
	return __builtin_popcount(ntohl(pool->mask));
}

// True if ip is the network or broadcast address of the pool's subnet: no
// lease may hold either. A /31 (RFC 3021) or /32 has neither: every
// address of it is a host address.
static bool is_net_or_bcast(const struct pv_ip_pool *pool, uint32_t ip)
{
	uint32_t host = ip & ~pool->mask;

	if (pool_prefix(pool) > 30)
		return false;
	return host == 0 || host == ~pool->mask;
}

// Add a lease of the given kind on ip to the pool. Returns the lease, or NULL
// (logged) when out of memory.
static struct pv_ip_lease *add_lease(struct pv_ip_pool *pool,
				     pv_lease_kind_t kind, const char *owner,
				     uint32_t ip)
{
	struct pv_ip_lease *lease;

	// every lease has an owner, a known kind and a host address of the
	// pool: the lease bound of find_lease relies on it
	if (!owner ||
	    (kind != PV_LEASE_CONTAINER && kind != PV_LEASE_BACKEND) ||
	    !pv_ipam_ip_in_subnet(ip, pool->subnet, pool->mask) ||
	    is_net_or_bcast(pool, ip) || ip == pool->gateway) {
		pv_log(ERROR, "refusing an invalid lease in pool '%s'",
		       pool->name);
		return NULL;
	}

	lease = calloc(1, sizeof(struct pv_ip_lease));
	if (lease)
		lease->container_name = strdup(owner);
	if (!lease || !lease->container_name) {
		pv_log(ERROR,
		       "out of memory adding a lease for %s in pool '%s'",
		       owner, pool->name);
		free(lease);
		return NULL;
	}

	lease->kind = kind;
	lease->ip = ip;
	lease->in_use = true;
	dl_list_init(&lease->list);
	dl_list_add_tail(&pool->leases, &lease->list);
	return lease;
}

static void del_lease(struct pv_ip_lease *lease)
{
	dl_list_del(&lease->list);
	free(lease->container_name);
	free(lease);
}

// Format ip with the pool's prefix length ("10.0.3.2/24"). Returns a new
// string, or NULL (logged) when out of memory.
static char *lease_to_cidr(const struct pv_ip_pool *pool, uint32_t ip)
{
	char addr_str[INET_ADDRSTRLEN];
	char cidr[INET_ADDRSTRLEN + 4];
	struct in_addr addr = { .s_addr = ip };
	int prefix_len = pool_prefix(pool);
	char *result;

	if (!inet_ntop(AF_INET, &addr, addr_str, sizeof(addr_str)) ||
	    snprintf(cidr, sizeof(cidr), "%s/%d", addr_str, prefix_len) >=
		    (int)sizeof(cidr)) {
		pv_log(ERROR, "could not format a lease of pool '%s'",
		       pool->name);
		return NULL;
	}

	result = strdup(cidr);
	if (!result)
		pv_log(ERROR, "out of memory formatting a lease of pool '%s'",
		       pool->name);
	return result;
}

// First free address of the pool from its allocation cursor, wrapping once
// around the subnet so an address released below the cursor is found: 0 and
// *ip set (network byte order), 1 if the pool is exhausted, -1 on a corrupt
// list
static int next_free_ip(struct pv_ip_pool *pool, uint32_t *ip)
{
	uint32_t network = ntohl(pool->subnet & pool->mask);
	uint32_t broadcast = ntohl(pool->subnet | ~pool->mask);
	uint32_t first = network + 1;
	uint32_t last = broadcast - 1;
	uint32_t cur = pool->next_ip;
	uint64_t hosts;

	// a /31 (RFC 3021) or /32 has no network or broadcast address: every
	// address is a host, the same rule is_net_or_bcast applies to
	// reservations; the gateway is skipped by is_ip_available
	if (pool_prefix(pool) > 30) {
		first = network;
		last = broadcast;
	}

	hosts = (uint64_t)last - first + 1;
	if (cur < first || cur > last)
		cur = first;

	for (uint64_t i = 0; i < hosts; i++) {
		int avail = is_ip_available(pool, htonl(cur));
		if (avail < 0)
			return -1;
		if (avail) {
			*ip = htonl(cur);
			return 0;
		}
		cur = cur == last ? first : cur + 1;
	}

	return 1;
}

char *pv_ipam_allocate(const char *pool_name, const char *container_name,
		       bool *acquired)
{
	struct pv_ip_pool *pool;
	struct pv_ip_lease *lease;
	uint32_t ip_net;
	char *result;
	int ret;

	if (!pool_name || !container_name || !acquired) {
		pv_log(ERROR, "invalid allocate parameters");
		return NULL;
	}

	pool = pv_ipam_find_pool(pool_name);
	if (!pool) {
		pv_log(ERROR, "pool '%s' not found", pool_name);
		return NULL;
	}

	if (find_lease_by_name(pool, container_name, &lease) < 0)
		return NULL;
	if (lease) {
		result = lease_to_cidr(pool, lease->ip);
		pv_log(DEBUG, "reusing existing lease for %s: %s",
		       container_name, result ? result : "<none>");
		*acquired = false;
		return result;
	}

	ret = next_free_ip(pool, &ip_net);
	if (ret > 0)
		pv_log(ERROR, "no available IPs in pool '%s'", pool_name);
	if (ret)
		return NULL;

	lease = add_lease(pool, PV_LEASE_CONTAINER, container_name, ip_net);
	if (!lease)
		return NULL;

	result = lease_to_cidr(pool, ip_net);
	if (!result) {
		del_lease(lease);
		return NULL;
	}

	pool->next_ip = ntohl(ip_net) + 1;
	*acquired = true;
	pv_log(INFO, "allocated %s to %s from pool %s", result, container_name,
	       pool_name);
	return result;
}

// Parse "a.b.c.d" or "a.b.c.d/len" into ip (network byte order) and prefix
// (-1 when there is none). Returns 0, or -1 if it is not an IPv4 address
// with an optional prefix length of 0 to 32.
static int parse_ipv4(const char *ip_cidr, uint32_t *ip, int *prefix)
{
	char buf[INET_ADDRSTRLEN];
	struct in_addr addr;
	size_t len = strcspn(ip_cidr, "/");
	char *end;
	long plen = -1;

	if (len >= sizeof(buf))
		return -1;

	if (ip_cidr[len] == '/') {
		errno = 0;
		plen = strtol(ip_cidr + len + 1, &end, 10);
		if (errno || end == ip_cidr + len + 1 || *end || plen < 0 ||
		    plen > 32)
			return -1;
	}

	memcpy(buf, ip_cidr, len);
	buf[len] = '\0';
	if (inet_pton(AF_INET, buf, &addr) != 1)
		return -1;

	*ip = addr.s_addr;
	*prefix = (int)plen;
	return 0;
}

// Parse ip_cidr as an address of the pool: "a.b.c.d", or "a.b.c.d/len" with
// the pool's prefix length (the container's on-link prefix must be the
// pool's). Returns 0 and sets *ip (network byte order), or -1 (logged).
static int parse_pool_ip(const struct pv_ip_pool *pool, const char *ip_cidr,
			 uint32_t *ip)
{
	int prefix;

	if (parse_ipv4(ip_cidr, ip, &prefix) < 0) {
		pv_log(ERROR, "invalid IP: %s", ip_cidr);
		return -1;
	}

	if (prefix >= 0 && prefix != pool_prefix(pool)) {
		pv_log(ERROR,
		       "IP %s does not have the prefix length of pool '%s'",
		       ip_cidr, pool->name);
		return -1;
	}

	return 0;
}

static void log_ip_holder(const struct pv_ip_pool *pool,
			  const struct pv_ip_lease *holder, const char *ip_cidr)
{
	if (holder->kind == PV_LEASE_BACKEND) {
		pv_log(ERROR,
		       "IP %s in pool '%s' is reserved by the backend config of '%s'",
		       ip_cidr, pool->name, holder->container_name);
		return;
	}

	pv_log(ERROR, "IP %s already in use in pool '%s' by container '%s'",
	       ip_cidr, pool->name, holder->container_name);
}

// Decide whether container_name may take ip in pool. Returns 0 if it already
// holds that lease, 1 if a new lease may be added, -1 if refused (logged).
static int reserve_check(struct pv_ip_pool *pool, const char *container_name,
			 uint32_t ip, const char *ip_cidr)
{
	struct pv_ip_lease *by_ip, *by_name;

	if (ip == pool->gateway) {
		pv_log(ERROR, "IP %s is the gateway of pool '%s'", ip_cidr,
		       pool->name);
		return -1;
	}

	if (is_net_or_bcast(pool, ip)) {
		pv_log(ERROR,
		       "IP %s is the network or broadcast address of pool '%s'",
		       ip_cidr, pool->name);
		return -1;
	}

	if (find_lease_by_ip(pool, ip, &by_ip) < 0 ||
	    find_lease_by_name(pool, container_name, &by_name) < 0)
		return -1;

	// A container lease on this IP held by the same container is the one
	// it took on an earlier start (stop and auto-recovery keep it)
	if (by_ip && by_ip == by_name)
		return 0;

	if (by_ip) {
		log_ip_holder(pool, by_ip, ip_cidr);
		return -1;
	}

	// One lease per container per pool: the MAC and the lease lookups
	// derive from it
	if (by_name) {
		char *held = pv_ipam_ip_to_str(by_name->ip);
		pv_log(ERROR,
		       "container '%s' already holds IP %s in pool '%s', cannot also take %s",
		       container_name, held ? held : "<unknown>", pool->name,
		       ip_cidr);
		free(held);
		return -1;
	}

	return 1;
}

int pv_ipam_reserve(const char *pool_name, const char *container_name,
		    const char *ip_cidr, bool *acquired)
{
	struct pv_ip_pool *pool;
	uint32_t ip;
	int ret;

	if (!pool_name || !container_name || !ip_cidr || !acquired) {
		pv_log(ERROR, "invalid reserve parameters");
		return -1;
	}

	pool = pv_ipam_find_pool(pool_name);
	if (!pool) {
		pv_log(ERROR, "pool '%s' not found", pool_name);
		return -1;
	}

	if (parse_pool_ip(pool, ip_cidr, &ip) < 0)
		return -1;

	if (!pv_ipam_ip_in_subnet(ip, pool->subnet, pool->mask)) {
		pv_log(ERROR, "IP %s not in pool '%s' subnet", ip_cidr,
		       pool_name);
		return -1;
	}

	ret = reserve_check(pool, container_name, ip, ip_cidr);
	if (ret < 0)
		return -1;
	if (ret == 0) {
		pv_log(DEBUG, "reusing lease %s for %s in pool %s", ip_cidr,
		       container_name, pool_name);
		*acquired = false;
		return 0;
	}

	if (!add_lease(pool, PV_LEASE_CONTAINER, container_name, ip))
		return -1;

	*acquired = true;
	pv_log(INFO, "reserved %s for %s in pool %s", ip_cidr, container_name,
	       pool_name);
	return 0;
}

char *pv_ipam_static_cidr(const char *pool_name, const char *container_name)
{
	struct pv_ip_pool *pool;
	struct pv_ip_lease *lease;

	if (!pool_name || !container_name)
		return NULL;

	pool = pv_ipam_find_pool(pool_name);
	if (!pool) {
		pv_log(ERROR, "pool '%s' not found", pool_name);
		return NULL;
	}

	if (find_lease_by_name(pool, container_name, &lease) < 0)
		return NULL;
	if (!lease) {
		pv_log(ERROR, "container '%s' holds no lease in pool '%s'",
		       container_name, pool_name);
		return NULL;
	}

	return lease_to_cidr(pool, lease->ip);
}

// Reserve a static IP in whatever pool's subnet contains it, so
// pv_ipam_allocate's is_ip_available check skips it. Called during setup
// to walk every container's backend-specific static assignments (e.g. LXC
// lxc.net.N.ipv4.address entries). The lease is a backend lease, so no
// container lookup, reuse or release by name ever matches it.
int pv_ipam_reserve_static(uint32_t ip_network_order, const char *source)
{
	struct pool_match m = { .by_ip = true, .ip = ip_network_order };
	struct pv_ip_pool *match;
	struct pv_ip_lease *lease;
	const char *src = source ? source : "<unknown>";
	char *ip_str;

	match = find_pool(&m);

	ip_str = pv_ipam_ip_to_str(ip_network_order);
	if (!match) {
		// The address doesn't belong to any pool — the container is
		// attaching to a bridge/subnet we don't manage, so there's
		// nothing to reserve. Log and move on.
		pv_log(DEBUG,
		       "static IP %s (from %s) is outside any pool subnet — not reserving",
		       ip_str ? ip_str : "?", src);
		free(ip_str);
		return -1;
	}

	if (ip_network_order == match->gateway) {
		pv_log(WARN,
		       "static IP %s (from %s) clashes with pool '%s' gateway — not reserving",
		       ip_str ? ip_str : "?", src, match->name);
		free(ip_str);
		return -1;
	}

	if (is_net_or_bcast(match, ip_network_order)) {
		pv_log(WARN,
		       "static IP %s (from %s) is the network or broadcast address of pool '%s' — not reserving",
		       ip_str ? ip_str : "?", src, match->name);
		free(ip_str);
		return -1;
	}

	if (find_lease_by_ip(match, ip_network_order, &lease) < 0) {
		free(ip_str);
		return -1;
	}

	// If this IP is already leased, skip (duplicate-reserve is fine).
	if (lease) {
		pv_log(DEBUG,
		       "static IP %s (from %s) already reserved in pool '%s' — skip",
		       ip_str ? ip_str : "?", src, match->name);
		free(ip_str);
		return 0;
	}

	lease = add_lease(match, PV_LEASE_BACKEND, src, ip_network_order);
	if (lease)
		pv_log(INFO, "reserved static IP %s (from %s) in pool '%s'",
		       ip_str ? ip_str : "?", src, match->name);
	free(ip_str);
	return lease ? 0 : -1;
}

void pv_ipam_release(const char *pool_name, const char *container_name)
{
	struct pv_ip_pool *pool;
	struct pv_ip_lease *lease;
	char *ip_str;

	if (!container_name)
		return;

	pool = pv_ipam_find_pool(pool_name);
	if (!pool)
		return;

	if (find_lease_by_name(pool, container_name, &lease) < 0 || !lease)
		return;

	ip_str = pv_ipam_ip_to_str(lease->ip);
	pv_log(INFO, "released %s from %s in pool %s", ip_str ? ip_str : "?",
	       container_name, pool_name);
	free(ip_str);
	del_lease(lease);
}

struct pv_ip_lease *pv_ipam_get_lease(const char *pool_name,
				      const char *container_name)
{
	struct pv_ip_pool *pool;
	struct pv_ip_lease *lease;

	if (!container_name)
		return NULL;

	pool = pv_ipam_find_pool(pool_name);
	if (!pool)
		return NULL;

	if (find_lease_by_name(pool, container_name, &lease) < 0)
		return NULL;

	return lease;
}

char *pv_ipam_generate_mac(uint32_t ip_net)
{
	char *mac;
	uint32_t ip;

	if (!ip_net)
		return NULL;

	// Convert from network byte order to host byte order
	ip = ntohl(ip_net);

	// Format: 02:00:XX:XX:XX:XX where XX:XX:XX:XX is the IP address octets
	// 02 = locally administered, unicast
	// Using IP ensures uniqueness within pool (IPs are unique)
	// Example: IP 10.0.5.2 → MAC 02:00:0a:00:05:02
	mac = malloc(18);
	if (!mac)
		return NULL;

	snprintf(mac, 18, "02:00:%02x:%02x:%02x:%02x", (ip >> 24) & 0xff,
		 (ip >> 16) & 0xff, (ip >> 8) & 0xff, ip & 0xff);

	return mac;
}

static int setup_bridge(struct pv_ip_pool *pool)
{
	int fd, sockfd, ret = 0;
	struct ifreq ifr;
	struct sockaddr_in sai;
	char *gateway_str;
	int prefix_len;

	if (!pool || pool->type != POOL_TYPE_BRIDGE || !pool->bridge)
		return -1;

	if (pool->bridge_created)
		return 0;

	fd = socket(AF_LOCAL, SOCK_STREAM, 0);
	if (fd < 0) {
		pv_log(ERROR, "unable to create socket: %s", strerror(errno));
		return -1;
	}

	// Create bridge
	ret = ioctl(fd, SIOCBRADDBR, pool->bridge);
	if (ret < 0 && errno != EEXIST) {
		pv_log(ERROR, "unable to create bridge %s: %s", pool->bridge,
		       strerror(errno));
		close(fd);
		return -1;
	}

	close(fd);

	// Configure bridge IP
	sockfd = socket(AF_INET, SOCK_DGRAM, 0);
	if (sockfd < 0) {
		pv_log(ERROR, "unable to create dgram socket: %s",
		       strerror(errno));
		return -1;
	}

	memset(&ifr, 0, sizeof(ifr));
	strncpy(ifr.ifr_name, pool->bridge, IFNAMSIZ - 1);

	// Set IP address
	memset(&sai, 0, sizeof(sai));
	sai.sin_family = AF_INET;
	sai.sin_addr.s_addr = pool->gateway;
	memcpy(&ifr.ifr_addr, &sai, sizeof(sai));

	ret = ioctl(sockfd, SIOCSIFADDR, &ifr);
	if (ret < 0) {
		gateway_str = pv_ipam_ip_to_str(pool->gateway);
		pv_log(ERROR, "unable to set IP %s on %s: %s",
		       gateway_str ? gateway_str : "?", pool->bridge,
		       strerror(errno));
		free(gateway_str);
		close(sockfd);
		return -1;
	}

	// Set netmask
	memset(&sai, 0, sizeof(sai));
	sai.sin_family = AF_INET;
	sai.sin_addr.s_addr = pool->mask;
	memcpy(&ifr.ifr_addr, &sai, sizeof(sai));

	ret = ioctl(sockfd, SIOCSIFNETMASK, &ifr);
	if (ret < 0) {
		pv_log(ERROR, "unable to set netmask on %s: %s", pool->bridge,
		       strerror(errno));
		close(sockfd);
		return -1;
	}

	// Bring interface up
	ret = ioctl(sockfd, SIOCGIFFLAGS, &ifr);
	if (ret < 0) {
		pv_log(ERROR, "unable to get flags for %s: %s", pool->bridge,
		       strerror(errno));
		close(sockfd);
		return -1;
	}

	ifr.ifr_flags |= IFF_UP | IFF_RUNNING;
	ret = ioctl(sockfd, SIOCSIFFLAGS, &ifr);
	if (ret < 0) {
		pv_log(ERROR, "unable to bring up %s: %s", pool->bridge,
		       strerror(errno));
		close(sockfd);
		return -1;
	}

	close(sockfd);

	pool->bridge_created = true;

	gateway_str = pv_ipam_ip_to_str(pool->gateway);
	prefix_len = pool_prefix(pool);
	pv_log(INFO, "created bridge %s with IP %s/%d", pool->bridge,
	       gateway_str ? gateway_str : "?", prefix_len);
	free(gateway_str);

	return 0;
}

static int setup_nat(struct pv_ip_pool *pool)
{
	char cmd[512];
	char *subnet_str;
	int prefix_len;
	int ret;

	if (!pool || !pool->nat)
		return 0;

	subnet_str = pv_ipam_ip_to_str(pool->subnet);
	if (!subnet_str) {
		pv_log(WARN, "out of memory, cannot setup NAT for pool %s",
		       pool->name);
		return 0;
	}
	prefix_len = pool_prefix(pool);

	// Enable IP forwarding
	ret = system("echo 1 > /proc/sys/net/ipv4/ip_forward");
	if (ret != 0) {
		pv_log(WARN, "failed to enable IP forwarding");
	}

	// Prefer nftables (default on modern distros and kernel-native since
	// 3.13); fall back to iptables if nft is missing or fails (e.g. a BSP
	// with only the legacy tools, or kernel without nf_tables).
	bool have_nft = system("command -v nft >/dev/null 2>&1") == 0;
	bool have_iptables = system("command -v iptables >/dev/null 2>&1") == 0;

	ret = -1;
	if (have_nft) {
		snprintf(
			cmd, sizeof(cmd),
			"nft add table nat 2>/dev/null; "
			"nft add chain nat postrouting { type nat hook postrouting priority 100 \\; } 2>/dev/null; "
			"nft add rule nat postrouting ip saddr %s/%d oifname != \"%s\" masquerade 2>/dev/null",
			subnet_str, prefix_len, pool->bridge);
		ret = system(cmd);
		if (ret == 0) {
			pv_log(INFO, "setup NAT (nftables) for pool %s",
			       pool->name);
		}
	}

	if (ret != 0 && have_iptables) {
		snprintf(
			cmd, sizeof(cmd),
			"iptables -t nat -C POSTROUTING -s %s/%d ! -o %s -j MASQUERADE 2>/dev/null || "
			"iptables -t nat -A POSTROUTING -s %s/%d ! -o %s -j MASQUERADE 2>/dev/null",
			subnet_str, prefix_len, pool->bridge, subnet_str,
			prefix_len, pool->bridge);
		ret = system(cmd);
		if (ret == 0) {
			pv_log(INFO, "setup NAT (iptables) for pool %s",
			       pool->name);
		}
	}

	if (ret != 0) {
		if (!have_nft && !have_iptables) {
			pv_log(WARN,
			       "neither nftables (nft) nor iptables available; cannot setup NAT for pool %s",
			       pool->name);
		} else {
			pv_log(WARN, "failed to setup NAT for pool %s",
			       pool->name);
		}
	}

	free(subnet_str);
	return 0;
}

int pv_ipam_setup_bridges(void)
{
	struct dl_list *node = ipam_state.pools.next;
	int ret = 0;

	for (unsigned int i = 0;
	     i < ipam_state.npools && node && node != &ipam_state.pools; i++) {
		struct pv_ip_pool *pool =
			dl_list_entry(node, struct pv_ip_pool, list);
		node = node->next;
		if (pool->type != POOL_TYPE_BRIDGE)
			continue;
		if (setup_bridge(pool) < 0)
			ret = -1;
		if (pool->nat)
			setup_nat(pool);
	}

	return ret;
}

struct pv_platform_network *pv_platform_network_new(pv_net_mode_t mode)
{
	struct pv_platform_network *net;

	net = calloc(1, sizeof(struct pv_platform_network));
	if (!net)
		return NULL;

	net->mode = mode;
	dl_list_init(&net->interfaces);

	return net;
}

void pv_platform_network_iface_clear(struct pv_platform_network_iface *iface)
{
	if (!iface)
		return;

	free(iface->ipv4_address);
	iface->ipv4_address = NULL;
	free(iface->ipv4_gateway);
	iface->ipv4_gateway = NULL;
	free(iface->bridge);
	iface->bridge = NULL;
	free(iface->mac_address);
	iface->mac_address = NULL;
}

// Count net's interfaces, following node pointers. Returns the count, or -1
// (logged) if the list holds more than PV_NET_MAX_IFACES interfaces.
static int count_ifaces(const struct pv_platform_network *net)
{
	const struct dl_list *head = &net->interfaces;
	const struct dl_list *i = head->next;
	int n = 0;

	while (i && i != head) {
		if (n == PV_NET_MAX_IFACES) {
			pv_log(ERROR, "network has more than %d interfaces",
			       PV_NET_MAX_IFACES);
			return -1;
		}
		n++;
		i = i->next;
	}

	return n;
}

// Pool name of the first interface after node a, at most left interfaces
// on, that is in a's pool, or NULL. left is below PV_NET_MAX_IFACES
// (count_ifaces bounds it); a larger one is logged and reported as shared,
// so the caller refuses the start.
static const char *pool_after(const struct dl_list *head,
			      const struct dl_list *a, int left)
{
	const struct pv_platform_network_iface *ia =
		dl_list_entry(a, struct pv_platform_network_iface, list);
	const struct dl_list *j = a->next;

	if (!ia->pool)
		return NULL;

	// a walk past the end of the list could only follow a corrupt list
	if (left < 0 || left >= PV_NET_MAX_IFACES) {
		pv_log(ERROR, "interface walk of %d is out of bounds", left);
		return ia->pool; // fail safe: refuse the start as if shared
	}

	for (int k = 0; k < left && j && j != head; k++) {
		const struct pv_platform_network_iface *ib = dl_list_entry(
			j, struct pv_platform_network_iface, list);
		if (ib->pool && !strcmp(ia->pool, ib->pool))
			return ia->pool;
		j = j->next;
	}

	return NULL;
}

int pv_platform_network_shared_pool(const struct pv_platform_network *net,
				    const char **shared)
{
	const struct dl_list *head;
	const struct dl_list *i;
	int n;

	if (!shared)
		return -1;
	*shared = NULL;
	if (!net)
		return 0;

	n = count_ifaces(net);
	if (n < 0)
		return -1;

	head = &net->interfaces;
	i = head->next;
	for (int k = 0; k < n; k++) {
		*shared = pool_after(head, i, n - k - 1);
		if (*shared)
			return 0;
		i = i->next;
	}

	return 0;
}

void pv_platform_network_free(struct pv_platform_network *net)
{
	struct pv_platform_network_iface *iface, *tmp;

	if (!net)
		return;

	dl_list_for_each_safe(iface, tmp, &net->interfaces,
			      struct pv_platform_network_iface, list)
	{
		dl_list_del(&iface->list);
		if (iface->name)
			free(iface->name);
		if (iface->pool)
			free(iface->pool);
		if (iface->ipv4_address)
			free(iface->ipv4_address);
		if (iface->ipv4_gateway)
			free(iface->ipv4_gateway);
		if (iface->bridge)
			free(iface->bridge);
		if (iface->veth_host)
			free(iface->veth_host);
		if (iface->mac_address)
			free(iface->mac_address);
		if (iface->static_ip)
			free(iface->static_ip);
		if (iface->static_mac)
			free(iface->static_mac);
		free(iface);
	}

	if (net->hostname)
		free(net->hostname);
	free(net);
}

struct pv_platform_network_iface *
pv_platform_network_add_iface(struct pv_platform_network *net, const char *name,
			      const char *pool)
{
	struct pv_platform_network_iface *iface;

	if (!net || !name || !pool)
		return NULL;

	iface = calloc(1, sizeof(struct pv_platform_network_iface));
	if (!iface)
		return NULL;

	iface->name = strdup(name);
	iface->pool = strdup(pool);
	dl_list_init(&iface->list);
	dl_list_add_tail(&net->interfaces, &iface->list);

	return iface;
}

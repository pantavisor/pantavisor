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

#ifndef PV_IPAM_H
#define PV_IPAM_H

#include <stdint.h>
#include <stdbool.h>
#include <netinet/in.h>

#include "utils/list.h"

// Pool types
typedef enum { POOL_TYPE_BRIDGE, POOL_TYPE_MACVLAN } pv_pool_type_t;

// Who holds a lease: a container that started with a pool interface, or a
// static address found in a container's backend config (e.g. a hard-coded
// lxc.net.N.ipv4.address), held only so the allocator never hands it out
typedef enum { PV_LEASE_CONTAINER, PV_LEASE_BACKEND } pv_lease_kind_t;

// IP lease - tracks allocated IPs
struct pv_ip_lease {
	pv_lease_kind_t kind;
	// Container that holds the lease; for a backend lease, the platform
	// whose config holds the address (never matched as a container)
	char *container_name;
	uint32_t ip; // Network byte order
	bool in_use;
	struct dl_list list; // pv_ip_lease
};

// IP pool - defines a network pool from device.json
struct pv_ip_pool {
	char *name; // Pool name (e.g., "internal")
	pv_pool_type_t type; // bridge or macvlan
	char *bridge; // Bridge interface name (for type=bridge)
	char *parent; // Parent interface (for type=macvlan)
	uint32_t subnet; // Subnet address (network byte order)
	uint32_t mask; // Subnet mask (network byte order)
	uint32_t gateway; // Gateway IP (network byte order)
	bool nat; // Enable NAT
	bool bridge_created; // Bridge already created
	uint32_t next_ip; // Next IP to allocate (host byte order)
	struct dl_list leases; // pv_ip_lease
	struct dl_list list; // pv_ip_pool
};

// Platform network mode
typedef enum {
	NET_MODE_NONE, // No network config (use static lxc.container.conf)
	NET_MODE_HOST, // Host namespace
	NET_MODE_POOL // Pool-based dynamic
} pv_net_mode_t;

// Platform network interface config
struct pv_platform_network_iface {
	char *name; // Container-side interface (e.g., "eth0")
	char *pool; // Pool name from device.json
	// Assigned IP in CIDR notation. Set only by pv_platform_start once this
	// platform holds the lease: pv_platform_free releases by name only when
	// it is set, so a platform that never started never releases the lease
	// of a running platform of the same name
	char *ipv4_address;
	char *ipv4_gateway; // Gateway IP
	char *bridge; // Host bridge name
	char *veth_host; // Host-side veth name
	char *mac_address; // MAC address
	char *static_ip; // Static IP override from run.json (optional)
	char *static_mac; // Static MAC override from run.json (optional)
	// The current start attempt added the lease (it did not reuse one kept
	// from an earlier start): only such a lease is released if it fails
	bool lease_acquired;
	struct dl_list list; // pv_platform_network_iface
};

// Platform network config (from run.json)
struct pv_platform_network {
	pv_net_mode_t mode;
	char *hostname;
	struct dl_list interfaces; // pv_platform_network_iface
};

// Global IPAM state
struct pv_ipam {
	struct dl_list pools; // pv_ip_pool
	unsigned int npools; // pools in the list: bounds every pool walk
	bool initialized;
};

// Initialize IPAM subsystem
int pv_ipam_init(void);

// Cleanup IPAM subsystem
void pv_ipam_free(void);

// Get global IPAM instance
struct pv_ipam *pv_ipam_get(void);

// Add a pool from device.json
struct pv_ip_pool *pv_ipam_add_pool(const char *name, pv_pool_type_t type,
				    const char *bridge_or_parent,
				    const char *subnet_cidr,
				    const char *gateway, bool nat);

// Find a pool by name
struct pv_ip_pool *pv_ipam_find_pool(const char *name);

// Allocate an IP from a pool for a container, or return the lease it already
// holds there. Returns the IP in CIDR notation (e.g., "10.0.3.2/24") or NULL
// on failure; on success *acquired is true if this call added the lease,
// false if it reused one
char *pv_ipam_allocate(const char *pool_name, const char *container_name,
		       bool *acquired);

// Reserve a specific IP in a pool (for static configs). A container holds at
// most one lease per pool. Returns 0 on success, also when container_name
// already holds that IP in the pool; then *acquired is true if this call
// added the lease, false if it reused one. ip_cidr is a bare address
// ("10.0.3.5") or one whose prefix length equals the pool's ("10.0.3.5/24").
// Returns -1 (logged) if the prefix differs, if the IP is not in the pool, is
// the gateway, is the network or broadcast address (prefix 30 or shorter),
// is held by another lease, if container_name already holds another IP in
// the pool, or on allocation failure.
int pv_ipam_reserve(const char *pool_name, const char *container_name,
		    const char *ip_cidr, bool *acquired);

// Format the lease container_name holds in the pool as "<ip>/<pool prefix>",
// the address its backend gets. Call it after a successful pv_ipam_reserve,
// so it can only describe a reserved lease. Returns a new string, or NULL
// (logged) if the pool is unknown, the container holds no lease in it or on
// allocation failure.
char *pv_ipam_static_cidr(const char *pool_name, const char *container_name);

// Release the lease container_name holds in the pool (backend leases are
// never released by name)
void pv_ipam_release(const char *pool_name, const char *container_name);

// Reserve a static IP inside the pool that matches it, without attributing
// ownership to any container. Used to keep IPAM's dynamic allocator from
// handing out an address that some other component (e.g. a container with
// a hard-coded lxc.net.N.ipv4.address) already claims. Returns 0 if the
// IP was successfully reserved (or was already reserved), or -1 if the IP
// is not in any pool's subnet, is a pool gateway, network or broadcast
// address (prefix 30 or shorter), or on allocation failure.
int pv_ipam_reserve_static(uint32_t ip_network_order, const char *source);

// Get the lease a container holds in a pool (backend leases never match)
struct pv_ip_lease *pv_ipam_get_lease(const char *pool_name,
				      const char *container_name);

// Setup bridges for all pools (called during init)
int pv_ipam_setup_bridges(void);

// Generate deterministic MAC address from container name
// Returns MAC in format "02:pv:XX:XX:XX:XX"
char *pv_ipam_generate_mac(uint32_t ip);

// Parse CIDR notation (e.g., "10.0.3.0/24") into subnet and mask
int pv_ipam_parse_cidr(const char *cidr, uint32_t *subnet, uint32_t *mask);

// Format IP address (network byte order) to a new string, or NULL when out
// of memory
char *pv_ipam_ip_to_str(uint32_t ip);

// Check if IP is in subnet
bool pv_ipam_ip_in_subnet(uint32_t ip, uint32_t subnet, uint32_t mask);

// Create platform network config
struct pv_platform_network *pv_platform_network_new(pv_net_mode_t mode);

// Free the values an interface got when its platform started (address,
// gateway, bridge, MAC) and reset them to NULL
void pv_platform_network_iface_clear(struct pv_platform_network_iface *iface);

// Most interfaces a platform network may have: bounds every interface walk
#define PV_NET_MAX_IFACES 64

// Set *shared to the name of a pool that two interfaces of net use, or NULL
// if each interface has a pool of its own. A container holds one lease per
// pool, so such interfaces would share an address and a MAC. Returns 0, or
// -1 (logged) if shared is NULL or net has more than PV_NET_MAX_IFACES
// interfaces.
int pv_platform_network_shared_pool(const struct pv_platform_network *net,
				    const char **shared);

// Free platform network config
void pv_platform_network_free(struct pv_platform_network *net);

// Add interface to platform network
struct pv_platform_network_iface *
pv_platform_network_add_iface(struct pv_platform_network *net, const char *name,
			      const char *pool);

#endif // PV_IPAM_H

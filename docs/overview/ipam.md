---
title: "IPAM"
sidebar_position: 10
description: "Container IP address management: pools, allocation, and network namespace configuration."
---
# IPAM — Container IP Address Management

Pantavisor includes an IP Address Management (IPAM) subsystem that assigns networking resources to [containers](containers.md) at start time. Containers declare a named **pool** in their manifest; pantavisor allocates an IP from that pool, sets up the backing bridge, and wires the interface into the container's network namespace.

## Why IPAM?

Without IPAM, each container's networking had to be hand-configured in its `lxc.container.conf` — bridge name, IP, MAC, gateway, namespace handling, all baked per-revision. That is painful for multi-container setups, fragile across BSPs, and leaks implementation details into application images.

IPAM replaces this with a declarative model:

- The device declares **pools** (subnet + bridge + optional NAT) centrally in `device.json`.
- Each container just says "attach me to pool *internal*" in its `run.json` — by name.
- Pantavisor handles IP allocation, MAC derivation, bridge creation, NAT, and — in a follow-up — cross-pool isolation.

The allocation is keyed by `(pool, container_name)` and persisted in-memory, so a container keeps its IP across stop/start cycles and auto-recovery restarts.

## How It Works

Setup runs once at pantavisor init, per revision:

1. The parser reads `network.pools` from `device.json` and registers each pool in the IPAM registry.
2. `pv_ipam_setup_bridges()` walks the registry, creates each bridge with the configured gateway IP, and — if the pool has `nat: true` — installs a MASQUERADE rule via nftables (iptables fallback).
3. For every container that declares `PV_NETWORK_POOL`, the platform parser stores the pool name on `struct pv_platform_network_iface`. No network work happens yet.

Per-container setup runs at `pv_platform_start`:

1. A backend-plugin hook (see [Pre-start validation](#pre-start-validation)) gets a chance to reject the container if its baked config conflicts with IPAM.
2. The IPAM allocator looks up the pool, picks the next free IP (or reserves a requested static one), and records the lease. A container has one pool interface and holds one lease in its pool.
3. A deterministic MAC is derived from the IP (`02:00:<IP_OCTETS>`), unless a static MAC was provided.
4. The LXC plugin reads the assigned IP/MAC/bridge off the platform's network interface and injects `lxc.net.0.*` into the LXC config at start time. `'net'` is stripped from `lxc.namespace.keep` so the container gets its own netns.

## Pools

A pool is a named L3 segment with a bridge and optional NAT:

```json
{
  "network": {
    "pools": {
      "internal": {
        "type": "bridge",
        "bridge": "pvbr0",
        "subnet": "10.0.5.0/24",
        "gateway": "10.0.5.1",
        "nat": true
      }
    }
  }
}
```

The `nat` flag is independent per pool — you can have one pool that reaches the external network through a MASQUERADE rule, and another that is only routable on its own bridge. Pantavisor installs that rule with nftables when `nft` is present and falls back to `iptables` otherwise: nftables-first because every kernel from 3.13 onward has it natively, and recent distros ship `iptables` as a compat shim over nftables anyway. See [NAT backend](../reference/pantavisor-ipam.md#nat-backend).

Today only `type: "bridge"` is wired up end-to-end. A `macvlan` type is sketched in the schema for future work.

See [Pantavisor IPAM reference](../reference/pantavisor-ipam.md) for the full schema.

## Per-Container Configuration

A container opts into a pool from its `run.json` (typically generated via `args.json` / `PV_NETWORK_POOL`):

```json
{
  "network": {
    "mode": "pool",
    "pool": "internal",
    "hostname": "my-container"
  }
}
```

A container has one pool interface, `eth0`; its static IP and MAC overrides are `network.ip` and `network.mac` — see the reference for exact field names.

## Coexistence with backend-native static IPs

A pool's subnet may overlap with a bridge that is also used by containers with backend-native networking — most commonly, the legacy `lxcbr0` bridge on `10.0.3.0/24` that BSPs ship with. Such containers hard-code their address in `lxc.container.conf` as `lxc.net.0.ipv4.address = <X.Y.Z.W>`, and IPAM must not hand the same address to a pool-using container.

Pantavisor handles this automatically. At startup, right after `pv_ipam_setup_bridges()` runs, a **reservation walk** visits every container and asks the backend plugin to enumerate its hard-coded IPv4 addresses. Each enumerated address that is an eligible host address of a pool (see the [reference](../reference/pantavisor-ipam.md#backend-plugin-hooks) for the exceptions: gateway, network and broadcast) is added to that pool's lease list as a backend reservation (lease kind `PV_LEASE_BACKEND`, named after the container), so `pv_ipam_allocate()`'s `is_ip_available()` check already skips it without any change to the allocator. Addresses outside any pool's subnet are logged at DEBUG and ignored — those containers are managing their own networking on a bridge pantavisor doesn't know about, and that's fine.

The plugin hook is optional — backends that don't provide it simply contribute nothing to the reservation set, and the pool allocates from its host addresses (the subnet without its network and broadcast addresses, except on a /31 or /32 where every address is a host) minus the gateway and any existing leases. Addresses that clash with a pool's gateway are warned about rather than reserved, since the container will likely fail to bring that interface up anyway. See [backend plugin hooks](../reference/pantavisor-ipam.md#backend-plugin-hooks) for the hook signatures and the full disposition table.

## Pre-start validation

A container that opts into an IPAM pool **must not** bake `lxc.net.*` entries into its `lxc.container.conf`. Pantavisor owns the container's network namespace when IPAM is in use and injects its own `lxc.net.0.*` at start time; silently overwriting a user-baked entry would leak orphan attributes (e.g. `lxc.net.0.macvlan.mode` from the previous type), and silently ignores the user's stated intent.

The refusal is enforced through a plugin hook on the container backend (LXC today). If the backend plugin detects a conflict, it returns non-zero, `pv_platform_start` returns `-1`, and the error bubbles up through `pv_state_run` → `_pv_run` into `PV_STATE_ROLLBACK` (in a TESTING update) or `PV_STATE_REBOOT` (steady state) — the same path as an unknown pool reference.

`lxc.namespace.keep = net` (present in pvr's default template) is not treated as a conflict; pantavisor strips `net` from the keep list at runtime when it injects the veth.

Short version: **if a container declares a pool, don't hand-roll `lxc.net.*` in its image. If it hand-rolls `lxc.net.*`, don't declare a pool.**

## Lifecycle

- **Stop / start via the container-control API**: the lease is preserved. The container comes back with the same IP.
- **Auto-recovery restart** (both immediate and delayed): also preserves the IP by reusing the existing lease, dynamic or static.
- **Failed IPAM setup at start** (e.g. a static IP collision): releases only the leases that start attempt took. A container that fails to restart keeps the lease from its earlier start, so no other container gets its address. If IPAM setup succeeds and the backend then fails to start the container, the lease is kept for the next start and released at teardown.
- **Platform teardown** (state transition / reboot / rollback): releases the lease. The new revision's allocation starts clean.
- **Unknown pool reference**: the container is refused at start time; the revision is torn down and rolled back in TESTING.

## Devices that do not use IPAM

If a device's `device.json` has no `network.pools` block and no container declares a `network` block,
IPAM is inert. `pv_ipam_init()` and `pv_ipam_setup_bridges()` still run, but over an empty registry —
no bridges, no netfilter rules, no routes. Every per-container IPAM path in `platforms.c`, `state.c`
and the LXC plugin is guarded on the container actually being in pool mode and is skipped, as is the
plugin's config-validation hook. The only observable effect is two INFO lines at boot.

Both blocks are optional in the schema. See [`device.json` pools](../reference/pantavisor-ipam.md#devicejson--pools)
and [`run.json` per-container network](../reference/pantavisor-ipam.md#runjson--per-container-network).

## Isolation (follow-up)

Today the kernel's default `FORWARD` policy is `ACCEPT`, so containers in different pools can reach each other at L3. That is a gap, tracked as a separate effort that defaults all pools to isolated and expects cross-pool service access to go through the [xconnect service mesh](xconnect.md) rather than flat routing.

## Reference

- [IPAM](../reference/pantavisor-ipam.md) — pool and per-container schemas, lease lifecycle, plugin hooks, NAT backend, error handling
- [State Format](../reference/pantavisor-state-format-v2.md) — where `network` sits in `device.json` and `run.json`

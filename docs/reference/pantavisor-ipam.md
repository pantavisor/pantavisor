---
title: "IPAM"
sidebar_position: 7
description: "IP address management configuration: pools, leases, and per-container networks."
---

# Pantavisor IPAM

**Overview:** [IPAM](../overview/ipam.md) explains why pools exist, how allocation works, and how IPAM
coexists with backend-native static IPs.

Reference for the IP Address Management (IPAM) subsystem: `device.json` pool schema, per-container `run.json` / `args.json` schema, lifecycle behaviors, and backend-plugin hook.

For the narrative overview, see [Technical Overview — IPAM](../overview/ipam.md).

## `device.json` — Pools

Pools are declared under `network.pools`, keyed by pool name:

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
      },
      "lab": {
        "type": "bridge",
        "bridge": "pvbr1",
        "subnet": "10.0.6.0/24",
        "gateway": "10.0.6.1",
        "nat": false
      }
    }
  }
}
```

### Fields

| Field | Type | Required | Description |
|---|---|---|---|
| `type` | string | yes | Pool backend. `"bridge"` is the supported value today; `"macvlan"` is reserved for future use. |
| `bridge` | string | for `type=bridge` | Host-side bridge interface name. Pantavisor creates it if missing and assigns `gateway` to it. |
| `parent` | string | for `type=macvlan` | Parent netdev for macvlan. |
| `subnet` | string | yes | CIDR, e.g. `"10.0.5.0/24"`. |
| `gateway` | string | yes | Host-side bridge IP, within the subnet. Served as the gateway for containers on this pool. |
| `nat` | bool | no (default `false`) | When `true`, installs a MASQUERADE rule so containers in this pool can reach the external network through the host. When `false`, the pool is bridge-local only. |

Pools are validated at parse time and registered in the in-memory IPAM registry; setup runs during `pv_ipam_setup_bridges()` in pantavisor init.

## `run.json` — Per-Container Network

A container declares how it attaches to IPAM under a top-level `network` block:

```json
{
  "network": {
    "mode": "pool",
    "pool": "internal",
    "hostname": "my-container"
  }
}
```

### Fields

| Field | Type | Required | Description |
|---|---|---|---|
| `mode` | string | yes | Networking mode. `"pool"` opts the container into IPAM-managed networking. `"host"` uses the host netns. `"none"` leaves pantavisor out of the network setup entirely. |
| `pool` | string | for `mode=pool` | Name of a pool declared in `device.json`. If the pool does not exist at start time the container is refused. |
| `hostname` | string | no | Value assigned to `lxc.uts.name`; sets the container's hostname. |
| `ip` | string | no | Static IP of the interface (bare address, or CIDR with the pool's prefix length), given to the container as `<ip>/<pool prefix>`. Reserved in the pool; see [Error Handling](#error-handling) for the refusals. |
| `mac` | string | no | Static MAC. Default is deterministic `02:00:<ip_octets>`. |

A container has exactly one pool interface, `eth0`, in the pool named by `pool`.

## `args.json` — PVR Template Variables

When building a container image via `pvr` / Yocto, these arguments are templated into the generated `run.json`:

| Arg | Target run.json field |
|---|---|
| `PV_NETWORK_POOL` | `network.pool` (also sets `network.mode = "pool"`) |
| `PV_NETWORK_HOSTNAME` | `network.hostname` |
| `PV_NETWORK_IP` | `network.ip` |
| `PV_NETWORK_MAC` | `network.mac` |

## Containers with an empty network

A container with `PV_LXC_NETWORK_TYPE` set to `empty` has no network but its own
loopback. Pantavisor brings `lo` up when it starts such a container, so software
in it can use `127.0.0.1` and `::1`. There is nothing to configure. To check:

```sh
pventer -c <container> cat /sys/class/net/lo/flags   # 0x9 = up, 0x8 = down
```

## Lease Lifecycle

Leases are keyed by `(pool_name, container_name)` and held in each pool's in-memory `leases` list.

| Event | Lease behavior |
|---|---|
| First start of a pool-using container | New lease on the first free address from `next_ip`, wrapping once to the bottom of the subnet, or reserved to a static IP. Deterministic MAC derived if none provided. |
| `pvcontrol containers stop` / `start`, start of a `STAGED` container | Lease preserved. The next start reuses the container's lease: `pv_ipam_allocate` finds it by name, `pv_ipam_reserve` accepts a static IP the container already holds. |
| Auto-recovery restart (immediate and delayed) | Same — lease is reused. |
| Platform teardown (state transition, reboot, rollback) | Lease released in `pv_platform_free`, only by a platform that started and took it. |
| IPAM alloc failure mid-start (e.g. static IP collision) | Leases this start attempt took are released. A lease kept from an earlier start is kept, so a failed restart never hands the container's address to another one. |

## Backend plugin hooks

Two optional symbols are `dlsym`'d on the container-backend plugin. A backend that does not provide
them simply contributes nothing.

| Symbol | Called from | Effect |
|--------|-------------|--------|
| `pv_validate_container_config(p, conf_file)` | `pv_platform_start`, before IPAM allocation | Non-zero refuses the start. The LXC plugin uses it to reject a pool-using container whose `lxc.container.conf` bakes `lxc.net.*` entries. `lxc.namespace.keep = net` is not flagged |
| `pv_enumerate_static_ips(p, conf_file, cb, ctx)` | `pv_platforms_reserve_static_ips`, once at startup after `pv_ipam_setup_bridges` | Invokes `cb(ip_in_host_order, ctx)` per hard-coded address found. The LXC plugin greps `lxc.net.N.ipv4.address = X.Y.Z.W[/M]`, ignoring the `auto` and `dhcp` sentinels |

Each enumerated address is routed into `pv_ipam_reserve_static(ip, source)`:

| Address | Disposition |
|---------|-------------|
| Inside a pool's subnet | Leased to that pool as a backend lease (kind `PV_LEASE_BACKEND`, named after its source container), so `is_ip_available()` skips it and no container can claim it by name |
| Outside every pool's subnet | Logged at DEBUG, ignored |
| Equal to a pool's gateway | Logged at WARN, not reserved |
| Equal to a pool's network or broadcast address (prefix 30 or shorter) | Logged at WARN, not reserved |
| Already leased | Skipped |

## NAT backend

NAT is installed per pool with `nat: true`, using the first available backend:

| Order | Condition | Rule installed |
|-------|-----------|----------------|
| 1 | `nft` is on `PATH` | `table ip nat`, `postrouting` chain at `srcnat` priority, one `ip saddr <subnet> oifname != "<bridge>" masquerade` rule per pool |
| 2 | `iptables` is on `PATH` | `iptables -t nat -A POSTROUTING -s <subnet> ! -o <bridge> -j MASQUERADE` |
| 3 | neither | WARN logged; the pool runs without NAT |

Bridge creation itself uses netlink.

## Error Handling

| Condition | Behavior |
|---|---|
| `pool` field references an undefined pool | Refuse at `pv_platform_start`: `refusing to start, triggering rollback if in try-boot`. Bubbles up to rollback/reboot. |
| Baked `lxc.net.*` in a pool-using container | Refuse via the LXC plugin's `validate_config` hook. Bubbles up to rollback/reboot. |
| Static IP outside pool subnet | Refuse at `pv_platform_start`. Bubbles up. |
| Static IP with a prefix length other than the pool's | Refuse at `pv_platform_start`. Bubbles up. |
| Static IP leased to another container | Refuse at `pv_platform_start`. Bubbles up. |
| Static IP reserved by a container's backend config | Refuse at `pv_platform_start`. Bubbles up. |
| Static IP is the pool's gateway | Refuse at `pv_platform_start`. Bubbles up. |
| Static IP is the pool's network or broadcast address (prefix 30 or shorter; a /31 or /32 has neither) | Refuse at `pv_platform_start`. Bubbles up. |
| Container already holds another IP in the pool | Refuse at `pv_platform_start`. Bubbles up. |
| Pool exhausted (no free IPs) | Refuse at `pv_platform_start`. Bubbles up. |
| NAT setup fails | Logged as WARN; the pool is still usable for same-pool traffic. |

**Changed:** A static IP (`network.ip`) whose prefix length differs from the pool's (for example `10.77.0.5/16` in a `/24` pool) used to be passed through as written. Pantavisor now refuses the start (triggering rollback if the revision is in `TESTING`). Use either a bare address (`10.77.0.5`) or the pool's prefix length (`10.77.0.5/24`).

The network model also refuses a container with two interfaces in one pool. This is an internal safeguard: `run.json` declares one interface, so it is not reachable from it.

---
title: "Inter-Container Communication"
sidebar_position: 11
description: "The xconnect service mesh: service discovery and resource mediation between containers."
---
# Inter-Container Communication

Pantavisor includes `pv-xconnect`, a built-in service mesh that manages communication between [containers](containers.md) at runtime. It runs as a managed daemon alongside Pantavisor, active in all [init modes](init-mode.md).

## Why xconnect?

In a Pantavisor system, containers are isolated by design. When one container needs to talk to a service in another — a D-Bus system bus, a REST API, a graphics device — this traditionally required manual socket coordination, custom bind mounts, and trusting each container to self-identify correctly.

`pv-xconnect` replaces this with a **mediation layer**: providers declare what services they expose, consumers declare what they need, and Pantavisor injects the correct virtual resources into the consumer's namespace at runtime. Container identity is resolved by Pantavisor itself, not by the container.

## How It Works

The service mesh operates through a graph of connections maintained by `pv-xconnect`:

1. **Providers** declare services in a `services.json` file in their container manifest.
2. **Consumers** declare requirements in their `run.json`, including service name, type, and where the resource should be injected inside the container.
3. `pv-xconnect` periodically (every 5 s, backing off to 15 s while the graph is unchanged) reads the xconnect-graph from the [control socket](../reference/pantavisor-commands.md#xconnect-graph), resolves provider/consumer pairs, and injects resources into consumer namespaces.

This is entirely declarative: no code changes are needed in containers to expose or consume services.

A consumer can also accept a class of services instead of naming each one. A provider adds
`"class": "app-ui"` to a service in `services.json`, and the consumer adds
`{"class": "app-ui"}` to its optional services. Each service of the class appears in the consumer
at `/run/pv/services/<name>.sock`, so a revision that adds a provider does not restart it.
`pvcontrol graph ls` shows these links with their `class`. See
[linking services by class](../reference/pantavisor-xconnect.md#linking-services-by-class).

Either end of a `rest` or raw link can also be a TCP address, for software that only speaks TCP.
The `target` or `socket` then starts with `tcp:`. A container with no network but its own loopback
can this way serve and use services:

```
 consumer (loopback only)            pv-xconnect             provider (loopback only)
 app -> 127.0.0.1:4000   ======>   listens there,   ======>  127.0.0.1:8000 <- server
                                   connects there
```

```json
{"name": "backend-api", "target": "tcp:127.0.0.1:4000"}
```

See [TCP addresses](../reference/pantavisor-xconnect.md#tcp-addresses).

`pv-xconnect` runs as a managed daemon spawned by Pantavisor init, in every init mode. Its three
jobs are **discovery and reconciliation** — periodically consuming the `xconnect-graph` from the
`pv-ctrl` socket and maintaining the state of active connects; **plumbing** — namespace-aware
helpers that inject virtual resources inside the consumer's namespace; and **security** — being the
single point of truth for role-based access control.

## Supported Service Types

| Type | Description |
|------|-------------|
| `unix`, `raw` | Direct Unix socket proxy (supports FD passing and shared memory), or a TCP byte stream |
| `rest` | HTTP over a Unix socket or TCP, with automatic identity injection (`X-PV-Client`, `X-PV-Role` headers) |
| `dbus` | D-Bus proxy with role-based identity masquerading using provider-side `/etc/passwd` |
| `drm` | DRM/KMS device node injection for display servers |
| `wayland` | Wayland protocol mediation for isolated UI rendering |

## Security Model

Pantavisor acts as the security broker. Containers use logical service names rather than raw socket paths. Access must be explicitly declared in the [revision state JSON](revisions.md). The identity presented to the provider is resolved and injected by `pv-xconnect` from the revision's role configuration, not asserted by the consumer.

## Configuration and Control

The xconnect service mesh can be inspected at runtime through the [/xconnect-graph](../reference/pantavisor-commands.md#xconnect-graph) endpoint of the [Pantavisor control socket](local-control.md). The `pv-xconnect` daemon can be started and stopped via the [/daemons](../reference/pantavisor-commands.md#daemons) endpoint.

### Logging and troubleshooting

`pv-xconnect` logs only state changes by default (`Adding link`, `Link established`, `Re-establishing link`, graph changes). Per-connection lines and every reconcile tick are debug output. Toggle them at runtime, or force an immediate reconcile:

```sh
kill -USR2 $(pidof pv-xconnect)   # toggle debug logging
kill -USR1 $(pidof pv-xconnect)   # reconcile now, reset the backoff
```

To start with debug on, set `PV_XCONNECT_DEBUG=1` in pantavisor's environment (e.g. as a kernel command line parameter, or `docker run -e` for appengine).

## Reference

- [xconnect](../reference/pantavisor-xconnect.md) — `services.json` and `run.json` manifest formats, mediation patterns, the hosted D-Bus system bus
- [xconnect Spec](https://github.com/pantavisor/pantavisor/blob/master/xconnect/XCONNECT.md) — full technical design and plugin architecture
- [Control Socket → /xconnect-graph](../reference/pantavisor-commands.md#xconnect-graph) — inspecting the graph at runtime
- [Configuration](../reference/pantavisor-configuration.md#summary) — `PV_XCONNECT_DBUS_SYSTEMBUS_ENABLED`

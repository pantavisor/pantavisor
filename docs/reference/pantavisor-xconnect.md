---
title: "xconnect"
sidebar_position: 4
description: "Service mesh manifest formats and mediation patterns."
---

# Pantavisor xconnect

**Overview:** [Inter-Container Communication](../overview/xconnect.md) explains what the service mesh
is for, how mediation works, and the security model. This page is the manifest and mediation
reference.

To inspect or manage the mesh at runtime, see
[`/xconnect-graph`](pantavisor-commands.md#xconnect-graph) and
[`/daemons`](pantavisor-commands.md#daemons).

## Service Manifests

### Provider (`services.json`)
A container declares the services it provides in a `services.json` file. This file must use the `#spec` format for identification by Pantavisor's parser.

#### Example `services.json`:
```json
{
  "#spec": "service-manifest-xconnect@1",
  "services": [
    {
      "name": "network-manager",
      "type": "rest",
      "socket": "/run/network-manager/api.sock"
    },
    {
      "name": "system-bus",
      "type": "dbus",
      "socket": "/run/dbus/system_bus_socket"
    }
  ]
}
```

#### Linking services by class

A provider can put a service in a class, and a consumer can accept a class. The
consumer then gets every service of that class, also from providers added later,
without naming any of them. Neither side names the other container.

The provider adds `class` to a service in `services.json`:

```json
{
  "#spec": "service-manifest-xconnect@1",
  "services": [
    {"name": "foo-ui", "type": "rest", "socket": "/run/foo/ui.sock", "class": "app-ui"}
  ]
}
```

The consumer adds an entry with `class` and no `name` to the `optional` services,
in `args.json`:

```json
{
  "PV_SERVICES_OPTIONAL": [
    {"class": "app-ui", "type": "rest", "target": "/run/pv/services/"}
  ]
}
```

`pvr` copies the entry unchanged into `run.json`, under `services.optional`.

| Key of the entry | Meaning |
|------------------|---------|
| `class` | The class to accept |
| `type` | Optional. Only services of this type are linked |
| `role` | Optional. The role of the links, `any` if not given |
| `target` | Optional. Only `/run/pv/services/` is allowed, any other value, a TCP address too, makes Pantavisor ignore the entry and log a warning. The provider of the class may use a [TCP address](#tcp-addresses) |

Each service of the class appears in the consumer at
`/run/pv/services/<service name>.sock`, here `/run/pv/services/foo-ui.sock`. Two
providers of one class give two sockets. `pvcontrol graph ls` shows the class of
such a link:

```json
[{
  "consumer": "frontend",
  "consumer_pid": 1234,
  "provider": "foo",
  "provider_pid": 5678,
  "name": "foo-ui",
  "type": "rest",
  "role": "any",
  "interface": "rest",
  "target": "/run/pv/services/foo-ui.sock",
  "socket": "/run/foo/ui.sock",
  "class": "app-ui"
}]
```

The link is listed while both the provider and the consumer are started. While
the provider is stopped or restarting, `pv-xconnect` removes the socket from the
consumer, and places it again when the provider is back. The consumer is not
restarted:

```sh
pvcontrol containers stop foo    # /run/pv/services/foo-ui.sock leaves frontend
pvcontrol containers start foo   # and comes back
```

**If you write a consumer:** providers choose the class and the file names in
`/run/pv/services`, and any container in the revision can put a service in any
class. Treat every socket placed by class as untrusted, and do not take a file
name as proof of who is behind it. Only a requirement with a `name` pins a name
or a path. A consumer that accepts two classes cannot tell from the file which
class a socket came from.

Cases that give no class link, none of which fails the revision:

| Case | Result |
|------|--------|
| No running provider has a service of the class | No link. It appears when such a provider is added and started |
| A provider accepts the class of its own service | No link to itself |
| The consumer also requires the service name itself, `required` or `optional` | Only the consumer's own link, with its `role` and `target` |
| Another requirement of the consumer uses the same path (`//` and `/./` do not make it a different path) | No link, the consumer's socket stays |
| A requirement of the consumer has `..` in its path | No class link for that consumer |
| Two containers export the same service name | No class link for that name, a warning in the Pantavisor log |
| The service type is not `rest`, `unix`, `dbus` or `wayland`, for example `drm` | No class link, a warning in the Pantavisor log. No device node is made under `/run/pv/services` |
| The service name is not a plain file name: only `A-Z a-z 0-9 . _ -`, not starting with `.`, at most 64 characters | No class link, a warning in the Pantavisor log |
| `class` is empty or not a string | Ignored. A consumer entry without `name` is logged as a warning |
| A provider has more than 32 services that can be linked by class | Only the first 32 in `services.json` get class links, and the Pantavisor log says `'<container>' has more than 32 services with a class: only the first 32 get class links`. Services without a class, or that get no class link for another reason in this table, do not count. Requirements by name are not affected |
| Two entries of one consumer match the same service | One link, with the `role` of the first matching entry: `required` before `optional`, each in file order |

A container that exports a service name another container already exports removes
the class links of both, so it cannot take over the name: if a class link
disappears after an install, look for
`no class links to '<service name>' from '<container>': another container exports it too`
in the Pantavisor log.

Put class entries in `optional`. Under `required` they work the same and never
fail the revision, but a Pantavisor without this feature refuses a revision with
a required entry that has no `name`. Such a Pantavisor ignores a class entry in
`optional` and `class` in `services.json`: the consumer gets no socket and there
is no error.

`class` has no effect on hosted system bus `owns` entries, which have their own
`allow` list.

#### Which changes restart which container

| Change in the new revision | Restarted |
|----------------------------|-----------|
| A new provider of a class | No running container. The provider starts and the consumers get the socket |
| The provider is removed | The provider stops. Consumers keep running and the socket is removed from them |
| The provider's `services.json` is edited, also if only `class` changes | The provider |
| The consumer's `run.json` is edited, also to accept a class | The consumer |

A container with restart policy `system` reboots the device instead, as for any
other change of its manifests.

#### Removed links

`pv-xconnect` removes a link that is no longer in the graph, of either kind, and
deletes its socket from the consumer. It logs `Removing link <consumer>/<name>`.
It deletes only the socket file it placed: a file the consumer put at that path
since then stays. It also stays if the directory holding it is a symbolic link.
Device nodes of `drm` links stay. A [TCP listener](#tcp-addresses) is closed. This happens on the next reconcile, at most 15
seconds later.

#### A path that holds another file

A socket link of any kind replaces only a socket. If the `target` path in the
consumer holds a regular file, a symbolic link or anything else, the link is not
set up and that file stays. `pv-xconnect` retries and logs, from time to time:

```
Failed to add link for foo-ui (attempt 1): the path exists and is not a socket
```

### Consumer (`args.json` / `run.json`)
Containers that consume services define their requirements in `args.json` during creation (e.g., with `pvr app add --arg-json args.json`). These are then rendered into the final `run.json` manifest.

#### Example `run.json` requirement:
```json
{
  "#spec": "service-manifest-run@1",
  "name": "my-app",
  "services": {
    "required": [
      {
        "name": "system-bus",
        "type": "dbus",
        "interface": "org.pantavisor.Example",
        "target": "/run/dbus/system_bus_socket"
      }
    ]
  },
  "type": "lxc"
}
```

- **`interface`**: Protocol-specific identifier (e.g., D-Bus interface name).
- **`target`**: The path where `pv-xconnect` should inject the proxied resource inside the consumer container.

## TCP addresses

Either end of a `rest` or raw (`unix`) link can be a TCP address. It is for
software that only dials or only listens on TCP, also in a container with no
network but its own loopback (`PV_LXC_NETWORK_TYPE=empty`, where Pantavisor
[brings `lo` up](pantavisor-ipam.md#containers-with-an-empty-network)).

There are no new keys. The consumer's `target` or the provider's `socket` starts
with `tcp:`:

| Value | Meaning |
|-------|---------|
| `/run/foo.sock` | A Unix socket path. It starts with `/` |
| `tcp:127.0.0.1:4000`, `tcp:[::1]:4000` | A TCP address: a numeric IPv4 or bracketed IPv6 address and a port from 1 to 65535 in digits. Host names are not looked up, and scope ids (`%eth0`) are not supported |
| Anything else, for example `udp:127.0.0.1:53`, `TCP:127.0.0.1:80` or a relative path | Not known. No link, nothing is created in the consumer, and `pv-xconnect` logs `Refusing link` once |

The two ends are independent: each can be a path or a TCP address. The type of
the link is the provider's: `rest` for HTTP with identity headers, or `raw`
(another spelling of `unix`, shown as `unix` in the graph) to pass bytes on as
they are. Other types take no TCP address. A Pantavisor without TCP addresses
does not know the type `raw`: write `unix` where the revision must work there
too.

`pv-xconnect` listens in the consumer's network namespace and connects in the
provider's, so a provider that serves on `127.0.0.1` needs no network.

### Sealed consumer and sealed provider

The provider's software listens on 127.0.0.1:8000. In its `services.json`:

```json
{
  "#spec": "service-manifest-xconnect@1",
  "services": [{"name": "backend-api", "type": "rest", "socket": "tcp:127.0.0.1:8000"}]
}
```

The consumer's software dials 127.0.0.1:4000. In its `args.json`:

```json
{
  "PV_LXC_NETWORK_TYPE": "empty",
  "PV_SERVICES_REQUIRED": [{"name": "backend-api", "role": "reader", "target": "tcp:127.0.0.1:4000"}]
}
```

The provider sees `X-PV-Client` and `X-PV-Role` on every request. To try it from
the device:

```sh
pvcontrol graph ls                                        # shows the tcp: values
pventer -c <consumer> curl http://127.0.0.1:4000/
```

### HTTP proxy on a Unix socket, offered as 127.0.0.1:3128

```json
{"services": [{"name": "egress-proxy", "type": "rest", "socket": "/run/egress/proxy.sock"}]}
```

```json
{"PV_SERVICES_OPTIONAL": [{"name": "egress-proxy", "target": "tcp:127.0.0.1:3128"}]}
```

The consumer sets `HTTPS_PROXY=http://127.0.0.1:3128`. `CONNECT` goes through,
and the proxy reads the caller from `X-PV-Client` on the `CONNECT` request.

### Raw stream

```json
{"services": [{"name": "events", "type": "raw", "socket": "tcp:127.0.0.1:8001"}]}
```

```json
{"PV_SERVICES_REQUIRED": [{"name": "events", "target": "tcp:127.0.0.1:8001"}]}
```

A raw link carries no caller identity.

### Reverse proxy with upstreams on its own loopback

A reverse proxy with a real network reaches sealed applications through one link
each. Each application:

```json
{"services": [{"name": "foo-ui", "type": "raw", "socket": "tcp:127.0.0.1:8080"}]}
```

The proxy container's `args.json`, with `http://127.0.0.1:9001` and
`http://127.0.0.1:9002` as the servers in the proxy's own configuration:

```json
{"PV_SERVICES_OPTIONAL": [
  {"name": "foo-ui", "target": "tcp:127.0.0.1:9001"},
  {"name": "bar-ui", "target": "tcp:127.0.0.1:9002"}
]}
```

Use `raw` here. A reverse proxy reuses its upstream connections, and on a `rest`
link only the first request of a connection can switch protocols, so a
WebSocket upgrade on a reused connection would be lost.

### Listening address and identity

The consumer chooses its own listening address. On a `rest` link, whoever can
reach the listener is presented to the provider as the consumer: a listener on a
pool address or on `0.0.0.0` lends the consumer's identity to every peer on that
network. `pv-xconnect` logs a line when a `rest` link gets such a target. A
consumer with host network gets its listener on the host.

A provider chooses its own address too. `pv-xconnect` connects to it from the
provider's network namespace, so it reaches what the provider could reach itself.

### When something is not there

| Case | What happens |
|------|--------------|
| The port is taken, or the address is not one of the consumer's | The link is not set up and is tried again every 5 s: `Failed to add link for backend-api (attempt 1): tcp:127.0.0.1:4000 is in use in the consumer` |
| The consumer has not started, or has stopped | No listener. It comes, at most 15 s after the start, when the consumer runs |
| The provider is stopped, restarting or not listening (link by name) | The listener stays. A `rest` link answers `503 Service Unavailable`, a raw link resets the connection |
| The provider restarted | The listener stays, new connections reach the new process |
| The provider's TCP address does not answer | The connection is given up after 10 s |
| A link has 256 connections open | Further ones wait until one ends, and `pv-xconnect` logs `connections open` |
| The link leaves the revision | The listener is closed. Open connections run to their end |

A raw link passes on the end of each direction, with a TCP address or a Unix
socket at either end. When one side stops sending, the other one gets everything
sent before and then sees the end, and can still send its answer. A connection
where one side has ended and nothing moves for 60 seconds is closed. A `rest`
link does not pass the end on: end an answer with `Content-Length` or chunked
encoding.

### A Pantavisor without TCP addresses

It does not refuse the revision. It takes a `tcp:` value for a file path: the
consumer gets no listener on the port, or the connection is closed at once. List
a link under `optional` when the consumer can run without it. Software has to
cope with a refused connection in any case, as this also happens for a few
seconds after each start of the consumer.

## Mediation Patterns

| `type` | What is injected | Notes |
|--------|------------------|-------|
| `unix`, `raw` | A proxied byte stream, a Unix socket or [TCP](#tcp-addresses) at either end | No parsing and no caller identity |
| `rest` | HTTP over a Unix socket or [TCP](#tcp-addresses) at either end | `X-PV-Client` (consumer container) and `X-PV-Role` (requested role) are injected into every request, including each one on a kept-alive connection, replacing any the consumer sent |
| `dbus` | A policy-aware system-bus proxy | Role-based identity masquerading, see below |
| `drm` | A DRM/KMS device node | |
| `wayland` | A mediated Wayland socket | |

### D-Bus identity masquerading

`pv-xconnect` intercepts the D-Bus SASL authentication phase, takes the **Role** from the link,
looks up the corresponding UID in the provider container's `/etc/passwd`, and substitutes it for
the consumer's identity. The provider's standard `dbus-daemon` then enforces its own XML policy
files against that role.

#### Pantavisor-Hosted System Bus

As a lower-friction alternative to the per-provider model above, pantavisor can
host a **single shared system bus** itself, so both D-Bus providers and
consumers become equally cheap single-pid containers — no `dbus-daemon`, policy
XML, `/etc/passwd` or bus container to ship.

It is gated by two independent switches: the `xconnect-dbus-systembus` build
feature and the `xconnect.dbus.systembus.enabled` configuration key (default
`1`). When enabled, pantavisor runs the bus as a managed daemon and registers a
builtin `system-bus` export.

A **name-owning app** declares the well-known name it owns, its owner role and
the caller roles allowed to reach it, in its `services.json`:

```json
{
  "#spec": "service-manifest-xconnect@1",
  "services": [
    {
      "type": "dbus",
      "bus": "system-bus",
      "owns": "org.example.Foo",
      "role": "foo-service",
      "allow": ["operator", "monitor"]
    }
  ]
}
```

Both owners and callers attach to the bus with a normal `system-bus`
requirement entry (under their role), e.g.:

```json
{ "name": "system-bus", "type": "dbus", "role": "operator",
  "target": "/run/dbus/system_bus_socket" }
```

Here `name` is always `system-bus` (it selects the builtin hosted-bus export,
not the app's own name), `role` is the identity this connection authenticates
as, and `target` is the path the bus socket is injected at inside the container.
The requirement carries **no** name/interface of its own — the names an app
*owns* are declared only in `services.json`.

Pantavisor allocates a stable numeric UID per role, generates a default-deny
bus policy from the `owns`/`allow` declarations (no XML authoring), and the
proxy masquerades each connection to its role UID. States that shadow the
builtin `system-bus` export or double-own a well-known name are rejected at
validation.

##### Roles

Roles are **free-form strings you choose** — there is no fixed set and nothing
to pre-register. The first time a role name appears (in an `owns` entry's
`role`, in an `allow` list, or in a requirement's `role`) pantavisor assigns it
the next free UID and persists the mapping, so the same role keeps the same UID
across reboots and revisions. To introduce a new role you simply use its name;
to authorise it against a name you add it to that name's `allow` list.

##### Names vs. interfaces

`owns` is a D-Bus **well-known bus name** (a connection-owned destination such
as `org.freedesktop.Avahi`), **not** a D-Bus interface. A single owned name
typically exposes many interfaces on many object paths — for example
`org.freedesktop.Avahi` serves `org.freedesktop.Avahi.Server`,
`.ServiceBrowser`, `.ServiceResolver`, `.EntryGroup` and more — but the daemon
owns only the one bus name. The generated policy authorises by **destination**
(`send_destination`), so owning a name covers *all* of its interfaces and object
paths at once; there is no per-interface or per-method granularity. Declare one
`owns` per bus name the app actually acquires, not one per interface.

##### Multiple names and roles

A single app may own several distinct well-known names. Each name is a separate
object in the `services` array with its **own** owner `role` and its **own**
`allow` list, so different names can expose different permission sets:

```json
{
  "#spec": "service-manifest-xconnect@1",
  "services": [
    {
      "type": "dbus",
      "bus": "system-bus",
      "owns": "org.example.Telemetry",
      "role": "telemetry-service",
      "allow": ["operator", "monitor"]
    },
    {
      "type": "dbus",
      "bus": "system-bus",
      "owns": "org.example.Provisioning",
      "role": "provisioning-service",
      "allow": ["operator"]
    }
  ]
}
```

Each `owns` entry produces an independent default-deny policy block. A name has
exactly one owner `role`; the same name cannot be owned twice (across the whole
state), but its `allow` list may name as many caller roles as needed.

##### Multi-identity consumers

A container that must reach the bus as more than one identity (for example, to
talk to `foo-service` as `operator` *and* to `foo-admin` as itself) declares
several requirement entries, each with a distinct `role` **and** a distinct
`target` so the injected sockets do not collide:

```json
{
  "PV_SERVICES_REQUIRED": [
    { "name": "system-bus", "type": "dbus", "role": "operator",
      "target": "/run/dbus/system_bus_socket" },
    { "name": "system-bus", "type": "dbus", "role": "foo-admin",
      "target": "/run/dbus/admin_bus_socket" }
  ]
}
```

Each entry yields its own socket masqueraded to that role's UID; the app picks
which one to dial per connection.

The full design lives in
[xconnect/XCONNECT.md](https://github.com/pantavisor/pantavisor/blob/master/xconnect/XCONNECT.md).

### DRM / Graphics
- **Master Role**: Injects `/dev/dri/cardX` for display servers (KMS access).
- **Render Role**: Injects `/dev/dri/renderDX` for accelerated applications.

### Wayland
Mediates the Wayland protocol for isolated UI rendering, allowing a containerized compositor to serve multiple isolated clients.

## Tools

Inspect and drive the mesh with [`pvcontrol`](../tools/pvcontrol.md#xconnect-graph) or, where a full
`curl` is unavailable, [`pvcurl`](../tools/pantavisor-tools.md#pvcurl).

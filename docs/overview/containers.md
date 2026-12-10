---
title: "Containers"
sidebar_position: 4
description: "Container runtime: storage, networking, groups, roles, status, auto-recovery, lifecycle control."
---
# Containers

Pantavisor implements a lightweight container run-time with the help of Linux Containers (LXC). Each container, in its minimal form, is then comprised of a rootfs that will be run isolated in its own name-space and an LXC configuration file. All these, as well as more advanced configuration, are included in the [state JSON](../reference/pantavisor-state-format-v2.md#7-container-containerrunjson).

## Storage

### Rootfs

The most basic storage unit of any container is always the rootfs. 

### Volumes

In addition to the rootfs, a container may define more auxiliary [storage volumes](../reference/pantavisor-state-format-v2.md#storage-object). Pantavisor gives flexibility to configure the persistence of changes and encryption. 

There a three types of persistence options:

* permanent: changes are stored in a single writable location.
* revision: changes are stored in a writable location pegged to the revision.
* boot: a pure tmpfs storage that will throw away changes after a reset.

Storage can be linked to a [storage disk](storage.md#disks).

A storage volume can also set optional `uid`, `gid` (integers) and `mode` (octal string, e.g. `"0750"`) so containers running as a non-root user can write to their volumes without an `lxc.hook.pre-start` hook. Pantavisor applies them to the volume's top directory on every mount (or as `tmpfs` mount options for `boot` volumes without a disk), without recursing into existing files. See [Storage Object](../reference/pantavisor-state-format-v2.md#storage-object) for details, ignored volume types, and older Pantavisor compatibility.

### Remount Policies

After mounting the rootfs and additional volumes, Pantavisor can perform one to many remount operations. These operations can be defined either at a [global level](../reference/pantavisor-state-format-v2.md#4-infrastructure-devicejson) or [per container](../reference/pantavisor-state-format-v2.md#7-container-containerrunjson).

Several policies can be defined, but only one will be run, depending on the `PV_REMOUNT_POLICY` key set in [configuration](../reference/pantavisor-configuration.md).

Each policy contains a list of remount directives that follows the [mount command](https://www.man7.org/linux/man-pages/man8/mount.8.html) format for path (can use wildcards) and mount options.

### Configuration Overlay

On top of that, [additional files](../reference/pantavisor-state-format-v2.md#1-root-level-statejson) can be attached to a [revision](revisions.md) to create a new overlay that will overwrite whatever is in that location in the rootfs of the container, creating the directories or files if necessary.

Thanks to this, configuration files or scripts can be added or modified without having to do it in the rootfs itself when preparing a new revision. It is advisable to limit this fature to small text based files, as bigger files might make boot up slower.

Underneath the cover, these config overlay files will be attached using the multiple-lower-dir feature of Linux 'overlayfs'. The mount command that
sets up this multi lowerdir overlay mount for the pantavisor rootfs is akin to:

```
mount -t overlay overlay -olowerdir=/configs/container:/volumes/container/root.squashfs,upperdir=/volumes/container/lxc-overlay /path/to/rootfs/mountpoint
```

### Exports

Container rootfs directories can be mounted back into the host using the `exports` feature from [a container](../reference/pantavisor-state-format-v2.md#7-container-containerrunjson). Those will be mounted to `/exports/<container>` at a relative path equal to its absolute path in the container.

This opens the possibility to share directories between containers and Pantavisor itself.

## Networking

Containers can opt into IP networking by declaring a named pool in their `run.json`. Pantavisor's [IPAM subsystem](ipam.md) allocates an address from the pool's subnet, derives a deterministic MAC, creates the bridge, and — for pools with `nat: true` — installs a MASQUERADE rule so the container can reach the external network. Stop/start and auto-recovery preserve the assigned IP by reusing the lease keyed on the container name.

See also:
- [IPAM technical overview](ipam.md) — pools, leases, lifecycle
- [Pantavisor IPAM reference](../reference/pantavisor-ipam.md) — schema, fields, error handling
- [Inter-container communication (xconnect)](xconnect.md) — service-level mediation on top of (or instead of) flat IP reachability

## Groups

Containers can be [grouped](../reference/pantavisor-state-format-v2.md#7-container-containerrunjson).

Groups main function is to define the order in which containers are started. Groups are ordered and will not begin the mount and/or start up of their containers until all [status goals](#status-goal) from all the containers belonging to the previous group are achieved. The status goal of each container can be configured at group level as well as overloaded for each container. If not configured at container level, group also determines the [restart policy](#restart-policy) in a similar way as the status goal.

If groups are not [explicitly configured](../reference/pantavisor-state-format-v2.md#5-orchestration-groupsjson), Pantavisor will create the default ones:

| name | default status goal | default restart policy | description | 
| ---- | ------------------- | ---------------------- | ----------- | 
| data | MOUNTED | system | containers which volumes we want to mount but not to be started |
| root | STARTED | system | container or containers that are in charge of setting network connectivity up for the board |
| platform | STARTED | system | middleware and utility containers |
| app | STARTED | container | application level containers |

**Note:** this "platform" is a default group *name*, unrelated to the other
two senses of the word elsewhere in these docs — a `kas/platforms/*.yaml`
SoC/board family in meta-pantavisor's build system, or a Docker `platform`
architecture string (e.g. `linux/arm64`) in an image config. Same word,
three unrelated meanings depending on where you see it.

When using the default groups and if a container is not linked to a group, it will be automatically set to _platform_, except if it is the first container in alphabetical order and no other container has been set to _root_, in which case it will be set to _root_. If not using the default groups and if a container is not linked to a group, the [revision](revisions.md) will [fail](updates.md#error).

## Roles

[Roles](../reference/pantavisor-state-format-v2.md#7-container-containerrunjson) can be set to a given container. Roles will determine the elements that Pantavisor will make available in the container rootfs. There is just two role supported for now: `mgmt` and `nobody`.

If no role or the role `nobody` is defined, Pantavisor just mounts these elements into the container under the /pantavisor path:

* [pv-ctrl socket](../reference/pantavisor-commands.md) with no privileges (only allows to report [signals](#signals) to alter the [status goal](#status-goal)).
* [pv-ctrl-log socket](../reference/logserver-sockets.md#pv-ctrl-log) to send logs at [Log Server](storage.md#logs).
* [pv-fd-log socket](../reference/logserver-sockets.md#pv-fd-log) to subscribe file descriptor at [Log Server](storage.md#logs).
* The [stored logs](storage.md#logs) for that container and revision.
* The stored [user metadata](storage.md#user-metadata) and [device metadata](storage.md#device-metadata) for that container.

In addition to this, `mgmt` containers get these elements in /pantavisor:

* [pv-ctrl socket](../reference/pantavisor-commands.md) with privileges (full request support) for [local control](local-control.md).
* [pv-ctrl-log socket](../reference/logserver-sockets.md#pv-ctrl-log) to send logs at [Log Server](storage.md#logs).
* [pv-fd-log socket](../reference/logserver-sockets.md#pv-fd-log) to subscribe file descriptor at [Log Server](storage.md#logs).
* Full [stored logs](storage.md#logs) for all containers and revisions.
* The stored [user metadata](storage.md#user-metadata) and [device metadata](storage.md#device-metadata) for all containers.
* Challenge and device-id information for [Pantacor Hub](remote-control.md#pantacor-hub).
* While a [devmode](devmode.md#look-at-files-and-change-them) revision runs, a read-only directory `/pantavisor/devmode/<container>` per container, showing the whole filesystem of that container. Changes go to its inlay through `pvcontrol devmode files`.

## Restart Policy

[Restart policy](../reference/pantavisor-state-format-v2.md#7-container-containerrunjson) defines how Pantavisor is going to [transition](updates.md#inprogress) into a new revision. There are two types of policies:

* system: any update that modifies any object or JSON belonging to at least one of the containers with _system_ restart policy will result in a [reboot transition](updates.md#reboot-transition).
* container: any update that only modifies objects or JSONs belonging to containers with the _container_ restart policy will result in a [non-reboot transition](updates.md#non-reboot-transition)

If the restart policy is not [explicitly configured](../reference/pantavisor-state-format-v2.md#7-container-containerrunjson) in a container, it will be set according to its [group](#groups) default one.

## Status

After a new [revision](revisions.md) is [updated](updates.md), or after the board is booted up, the containers will try to start if they were not previously started (this could happen in case of a [non-reboot update](updates.md#non-reboot-transition)).

These are the different [status](../reference/pantavisor-commands.md#status-values) containers can be at:

* INSTALLED: the container is installed and ready to go.
* MOUNTED: the container volumes are mounted, but not yet started.
* STAGED: the container is mounted and its [drivers](#drivers) are loaded, same as a container that is about to start, but the container process itself is not forked. It waits here to be started on demand, e.g. via the [control socket](#lifecycle-control).
* BLOCKED: any of the [status goals](#status-goal) from a container belonging to the previous group are not yet achieved.
* STARTING: container is starting.
* STARTED: container PID is running.
* READY: Pantavisor has received a readiness [signal](#signals) from the container.
* RECOVERING: container crashed and [auto-recovery](#auto-recovery) is waiting to restart it.
* STOPPING: container is stopping because of an [update transition](updates.md).
* STOPPED: container has stopped.

Every [status](#status) change is also announced on the [device console](../../meta-pantavisor/getting-started/operate/device-access/serial-port.md) as a [console alert](storage.md#console-alerts), one line per transition.

This status is also stored at the [group](#groups) level. The status of a group is always READY, except if any of the containers that form the group has not yet achieved their [status goal](#status-goal). In that case, the status of a group is the same as the container with the lower status, not counting the containers that have reached its status goal. This group status can be consulted from our [local control interface](../reference/pantavisor-commands.md#groups) and is also registered at the [Pantavisor logs](storage.md#logs).

Same way as with the group status, a [revision](revisions.md) global status is also stored. The way to calculate this status is the same as with the group one, but taking all containers from the revision into account. The revision status is stored in [device metadata](../reference/pantavisor-metadata.md#device-metadata), can be consulted from our [local control interface](../reference/pantavisor-commands.md#device-meta) and changes are registered at the [Pantavisor logs](storage.md#logs).

### Status Goal

Status goal defines the [status](#status) that Pantavisor is going to aim for a container and, ultimately, this is going to affect how [groups](#groups) are activated.

These are the status goals currently supported:

* MOUNTED: for containers whose volumes we want to be mounted but not started.
* STAGED: for containers we want mounted, with drivers loaded, but not started, ready to be [started on demand](#lifecycle-control).
* STARTED: rest of containers that we want mounted and started, but we only check if its PID is running.
* READY: same as STARTED, but a readiness [signal](#signals) coming from the container namespace is required.

Set the goal in the container's [`run.json`](../reference/pantavisor-state-format-v2.md#7-container-containerrunjson), or for a whole [group](../reference/pantavisor-state-format-v2.md#5-orchestration-groupsjson). STAGED is set with `lifecycle_goal`, keeping `status_goal: MOUNTED` as the fallback for Pantavisor versions that predate `lifecycle_goal`:

```json
{
    "status_goal": "MOUNTED",
    "lifecycle_goal": "STAGED"
}
```

With [`pvr`](https://docs.pantavisor.io/development/pvr), put `"PV_STATUS_GOAL": "STAGED"` in an `app add --arg-json args.json` template and it writes both keys for you. An unknown `lifecycle_goal` value logs a warning and falls back to `status_goal`.

A container without a status goal of its own inherits its [group](#groups)'s.

A [timeout](../reference/pantavisor-state-format-v2.md#4-infrastructure-devicejson) can be configured so an [update](updates.md#testing) will [fail](updates.md#error) if the status goal is not achieved withing the defined time value. If the timeout occurs during a regular bootup, the status goal checking will be omited and the following [group](#groups) will be unlocked.

### Signals

Signals can be sent from the container namespace to Pantavisor using the [local control interface](../reference/pantavisor-commands.md#signal) in order to affect the container [status](#status).

For now, we only support the `ready` signal, which can be used to get to the [READY status goal](#status-goal) from a container.

Once all containers have met their [status goal](#status-goal), Pantavisor fires the `system-done` [hook point](hooks.md#hook-points), allowing operators to react to the platform reaching its fully-running state.

## Auto-Recovery

Containers can be configured to automatically restart after a crash using the `auto_recovery` object in [run.json](../reference/pantavisor-state-format-v2.md#7-container-containerrunjson) or inherited from the container's [group](#groups).

### Recovery Policies

The recovery policy controls what happens if a container unexpectedly stops. A container either
never restarts (`no`, the default), restarts on any exit (`always`), restarts unless it was
explicitly stopped through [ctrl](local-control.md) (`unless-stopped`), or restarts on failure
(`on-failure`). See the
[auto-recovery object](../reference/pantavisor-state-format-v2.md#auto-recovery-object) for the
full field list.

### Exponential Backoff

When a container crashes, Pantavisor waits `retry_delay` seconds before restarting. On each subsequent crash, the delay is multiplied by `backoff_factor` (e.g., 5s, 10s, 20s, 40s with factor 2.0). The `reset_window` resets the retry counter if the container has been running longer than the configured seconds since its last start.

### Stability Tracking

The `stable_timeout` field defines how many seconds a container must survive after reaching its [status goal](#status-goal) before being considered stable. This does **not** block [group](#groups) startup chaining — groups still gate on `status_goal` only. However, during [TESTING](updates.md#testing), the commit is held until all containers with a `stable_timeout` have proven stable. If a container crashes within its stability window, the timer resets on the next successful start.

### Backoff Policy

The `backoff_policy` field controls what happens after all restart retries is exhausted: reboot
the system (`reboot`, the default), leave the container stopped (`never`), or wait a
[duration](../reference/pantavisor-state-format-v2.md#auto-recovery-object) such as `10min` before
resetting the retry counter and restarting the whole recovery cycle.

During [TESTING](updates.md#testing), a restart retry exhaustion always triggers a
[rollback](updates.md#error) regardless of the backoff policy.

### Group-Level Defaults

Groups in [device.json](../reference/pantavisor-state-format-v2.md#4-infrastructure-devicejson) can define a default `auto_recovery` object. Containers inherit this configuration **all-or-nothing**: if a container has its own `auto_recovery` in `run.json`, it is used entirely; otherwise the group's default applies. No field-level merging is performed. The default `app` group ships with an on-failure recovery policy.

## Lifecycle Control

Containers with [restart_policy](containers.md#restart-policy): "container" can be stopped, started, and restarted at runtime via the [control socket](../reference/pantavisor-commands.md#containers). Containers with [restart_policy](containers.md#restart-policy): "system" cannot be controlled this way — they require a system-level transition ([reboot](../reference/pantavisor-commands.md#commands) or [update](updates.md)).

### Stop

Stopping a container via the API is fundamentally different from a crash. It sets the `user_stopped` flag on the container's auto-recovery state, which tells the recovery engine to leave the container stopped. No retry counters are consumed and no [backoff policy](#backoff-policy) is triggered — even for containers with `max_retries: 0` that would normally go to backoff on first crash.

When a container transitions to [STOPPED](#status), its volumes are unmounted. This ensures clean state for a subsequent start.

### Start

Starting a [STAGED](#status) or previously stopped container.

```
$ pvcontrol containers start pv-example-app
```

If the container was previously stopped, it clears the `user_stopped` flag and transitions the container to INSTALLED, which triggers the normal engine lifecycle: volumes are mounted, drivers are loaded, and the container process is started. Auto-recovery is fully restored with its original configuration.

If the container was previously [STAGED](#status), its volumes are already mounted, so it skips straight to loading drivers and forking the container process.

Starting a container with a plain [MOUNTED](#status) goal (no `lifecycle_goal: STAGED`) is rejected with HTTP 400.

### Restart

Restart force-stops the container and resets the auto-recovery retry counter to zero. For containers with auto-recovery configured, the recovery engine picks up the stopped container and restarts it through the standard recovery path (respecting [retry delays and backoff](#exponential-backoff)). For containers without auto-recovery, the restart transitions the container directly to INSTALLED for an immediate start.

## Drivers

Containers can [reference](../reference/pantavisor-state-format-v2.md#7-container-containerrunjson) the BSP [managed drivers](bsp.md#managed-drivers) as required, optional or manual.

* required: these drivers will be loaded on the way to [STARTED](#status) (or [STAGED](#status), for a container with `lifecycle_goal: STAGED`). The container does not start if the BSP cannot provide one of them.
* optional: these drivers will be loaded on the way to [STARTED](#status) (or [STAGED](#status)) too. One the BSP cannot provide is logged and the container starts without it.
* manual: drivers can be loaded from within containers trough [local control](local-control.md). The success or failure of loading drivers using the REST API will not determine whether a revision fails or not, but the [calls](../reference/pantavisor-commands.md#drivers) will return an error response if necessary.

A required or optional driver with a [CDI spec](../reference/pantavisor-state-format-v2.md#cdi-driver-specs) in the BSP also changes the container before it starts. The spec names files to bind-mount read-only where the container's libraries are expected, device nodes to give it, environment variables, and hooks to run. A GPU or NPU container then needs no copy of the driver's userspace and no `LD_LIBRARY_PATH`: it lists the driver and uses the files where the spec puts them. Pantavisor loads the driver's modules first and applies the spec after, so the spec's device nodes exist by then. To check what a container got, run from inside it:

```bash
grep squashfs /proc/mounts
tr '\0' '\n' < /proc/1/environ
```

The first shows the files the specs mounted. The second shows the environment they added. The environment is set for the container's init, so read `/proc/1/environ` and not `env`.

A BSP volume should hold only userspace that must match the kernel modules, such as `libcuda`, NVML or `librknnrt`. Runtimes that applications link against and that work across driver releases, such as `libcudart`, belong in the application container.

## Loggers

Containers, by default, will automatically direct these logs from the container to the [Log Server](storage.md#logs):

* syslog
* messages
* lxc log
* lxc console

The syslog stream is captured through the container's own
[/dev/log socket](../reference/logserver-sockets.md#devlog), so anything an application sends with a
standard syslog library is collected without the container configuring anything.

## Service Mesh

Containers can expose services to each other and consume services from other containers through [xconnect](xconnect.md), Pantavisor's built-in service mesh. Providers declare services in a `services.json` manifest; consumers declare requirements in their `run.json`. The `pv-xconnect` daemon handles mediation and resource injection at runtime, supporting Unix sockets, REST, D-Bus, DRM, and Wayland.

## Reference

- [State Format → Container](../reference/pantavisor-state-format-v2.md#7-container-containerrunjson) — every `run.json` field, plus the auto-recovery, storage and service-requirement objects
- [Control Socket → /containers](../reference/pantavisor-commands.md#containers) — listing, lifecycle actions, and the status values
- [xconnect](../reference/pantavisor-xconnect.md) — the service manifests behind the service mesh

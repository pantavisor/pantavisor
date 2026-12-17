---
title: "Running a Standalone Appengine Instance"
sidebar_position: 3
description: "Booting, driving and removing standalone appengine instances with run.docker.sh, and writing their setup json."
---
# Running a Standalone Appengine Instance

`./run.docker.sh` boots an appengine instance from a setup json and leaves it running. It
runs from an [installed distro](install.md). For what an instance is and when to use one,
see [the standalone appengine](appengine-standalone.md).

## Booting and driving an instance

```sh
./run.docker.sh up templates/run.docker.json -d -N demo  # boot in background as daemon, return once DONE
./run.docker.sh ls                                       # name, status, revision, IP, workdir
./run.docker.sh exec demo pvcontrol ls                   # any command, bash by default
./run.docker.sh attach demo                              # follow the console, Ctrl-C detaches
./run.docker.sh logs demo                                # print the console log
./run.docker.sh stop demo                                # power off, keep storage
./run.docker.sh start demo -d                            # boot it again as a daemon
./run.docker.sh wait demo -t 300                         # wait for the running revision to be DONE
./run.docker.sh down demo                                # remove the instance, its images and its workdir
```

Without `-d`, `up` and `start` show the console until Ctrl-C, which powers the instance
off.

## Options of `up`

| Option | Effect |
|--------|--------|
| `-d`, `--detach` | Boot in the background, return once the revision is DONE |
| `-N`, `--name NAME` | Instance name (default: json basename) |
| `-w`, `--work PATH` | Instance workdir, holding its storage |
| `-e KEY=VALUE` | Boot config on top of `setup.config.env` (repeatable) |
| `-p [ADDR:]HOST:CTR` | Publish instance port `CTR` on the host (repeatable) |
| `--host-net` | Run in the host network namespace, see [Host network](#host-network); not with `-p` |
| `-c`, `--cdi SPEC[=DEV]` | Give the instance the device nodes of CDI spec device `DEV` (default: all) at their host paths, and its files under `/cdi/<kind>/<containerPath>` (repeatable) |
| `--nvidia` | `--cdi` on a spec from `nvidia-ctk cdi generate`; `start` regenerates it |
| `-t`, `--timeout SECS` | Ready wait (default: 300) |
| `-V`, `--valgrind` | Run Pantavisor under valgrind |
| `--hub URL` | Hub the instance targets |

`./run.docker.sh -h` prints the same list.

### Using a CDI device in a container

`--cdi` and `--nvidia` only bring the device into the instance. A container imports what it
needs with `lxc.mount.entry` lines in its `PV_LXC_EXTRA_CONF`, for example the NVIDIA
driver libraries, tools and device nodes:

```
lxc.mount.entry = /cdi/nvidia.com/gpu/usr/lib/x86_64-linux-gnu usr/local/nvidia/lib none bind,ro,create=dir 0 0
lxc.mount.entry = /cdi/nvidia.com/gpu/usr/bin usr/local/nvidia/bin none bind,ro,create=dir 0 0
lxc.mount.entry = /dev/nvidia0 dev/nvidia0 none bind,create=file 0 0
lxc.mount.entry = /dev/nvidiactl dev/nvidiactl none bind,create=file 0 0
lxc.mount.entry = /dev/nvidia-uvm dev/nvidia-uvm none bind,create=file 0 0
```

The kind and paths come from the spec: `ls -R <workdir>/cdi` shows them. The image must
find the libraries: NVIDIA's CUDA images already have `/usr/local/nvidia/lib` on
`LD_LIBRARY_PATH`, other images need it set. Variables the spec sets are in
`/cdi/<kind>/env`, to add to the container's environment.

A device node with a `by-path` link on the host, such as `/dev/dri/cardN`, is found through that
link on every `start`, so the instance still starts when a host boot renumbers it. Inside the
instance the node keeps the path it had at `up`.

## Writing a setup json

Start from the `templates/run.docker.json` template. Tarball paths are relative to the
json file:

```json
{
	"#spec": "pv-appengine@1",
	"description": "my setup",
	"setup": {
		"config": { "env": "PV_CONTROL_REMOTE=0", "usrmeta": "" },
		"containers": { "tarballs": ["../targets/appengine/local/pv-example-app.pvrexport.tgz"] }
	}
}
```

| Field | Purpose | Notes |
|-------|---------|-------|
| `#spec` | `"pv-appengine@1"` | `"pv-test@1"` also supported |
| `setup.config.env` | boot config, as space-separated `KEY=VALUE` | `-e KEY=VALUE` adds to it |
| `setup.config.pantavisor` | list of `KEY=VALUE` lines for `pantavisor.config`, for example `["PV_DEVMODE_ALLOWED=1"]` | added before pantavisor starts |
| `setup.config.usrmeta` | user metadata, as space-separated `KEY=VALUE` | saved once the instance is ready |
| `setup.containers.tarballs` | pvrexport tarballs added on top of the factory revision | relative to the json file or absolute |
| `setup.self-claim` | `"false"` | `"true"` not supported |

A `test.json` is accepted as well, using only its `setup` and resolving
`common/tarballs/` paths to the installed `targets/appengine/`:

```sh
./run.docker.sh up local/<category>/<test>/test.json
```

## Host network

By default the instance sits on a docker bridge. On a server it can instead run like a real
device, in the host network namespace: its containers bind host ports directly (an ingress
container on 443) and see the host addresses, including public IPv4/IPv6 and `tailscale0`.

```sh
./run.docker.sh up --host-net -d -N pvai setup.json
```

`-p` is an error with `--host-net`, because the ports are the host's already. The instance
is `127.0.0.1` from the host, so its `pvr` endpoint is `http://localhost:12368/cgi-bin/pvr`.

:::warning
Every container port is open on all host addresses, so the host firewall decides what
is reachable. Check it before starting the instance, mind port 12368 (`pvr`) and 22 (ssh)
in particular.
:::

Pantavisor builds its own bridge at boot, which would otherwise be `lxcbr0` with
`10.0.3.1/24` in the host namespace, over a host's own `lxcbr0`. `--host-net` sets
`PV_NET_BRDEV=pvae0` and `PV_NET_BRADDRESS4=10.223.0.1` for the instance instead; give
your own with `-e` if that range is taken. Pantavisor has no setting to skip the bridge.
A network pool in `device.json` (the default one names `lxcbr0` on `10.0.3.0/24`, with NAT) is
set up by IPAM from the revision, not from these keys, so it is still created on the host.

### Moving an existing instance

A docker container cannot change its network, so `set-net` powers the instance off and
boots it again on the other network, on the same workdir. The storage, so the
revision and everything installed, stays; so do the loop slot, the boot config
(`-e`) and `--cdi`/`--nvidia`. It never removes the workdir, unlike `down`.

```sh
./run.docker.sh set-net pvai host -d       # bridge -> host
./run.docker.sh set-net pvai bridge -d     # back; add -p HOST:CTR to publish ports again
```

Published ports (`-p`) are not kept when moving to the host network.

## Reaching the instance

The initial revision is named `locals/<name>` and boots as the factory revision, already
DONE. `-p PORT:12368` publishes the `pvr` endpoint on the host. Without it, the instance IP on
the `test-appengine-net` bridge is reachable from the host:

```sh
pvr clone http://<ip>:12368/cgi-bin/pvr demo
```

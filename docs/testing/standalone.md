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
./run.docker.sh down demo                                # remove the container and its workdir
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

## Reaching the instance

The initial revision is named `locals/<name>` and boots as the factory revision, already
DONE. `-p PORT:12368` publishes the `pvr` endpoint on the host. Without it, the instance IP on
the `test-appengine-net` bridge is reachable from the host:

```sh
pvr clone http://<ip>:12368/cgi-bin/pvr demo
```

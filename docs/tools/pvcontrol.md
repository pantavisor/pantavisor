---
title: "pvcontrol"
sidebar_position: 2
description: "Full pvcontrol CLI reference with worked examples."
---

# pvcontrol

**Overview:** [Local Control](../overview/local-control.md) explains where `pvcontrol` fits; the
[Control Socket reference](../reference/pantavisor-commands.md) documents the endpoints it calls.

`pvcontrol` is the on-device CLI for controlling Pantavisor from inside a
container. It is a small POSIX-shell wrapper (`tools/pvcontrol`) around
[`pvcurl`](pantavisor-tools.md#pvcurl) that talks to the pv-ctrl REST API over
a Unix socket. Every subcommand maps to one HTTP endpoint documented in
[pantavisor-commands.md](../reference/pantavisor-commands.md).

Use `pvcontrol` for everyday operations (status, metadata, lifecycle,
commands) and drop down to raw `pvcurl` only when you need a method/endpoint
`pvcontrol` does not wrap, or when you need to inspect HTTP status codes
directly.

## Synopsis

```bash
pvcontrol [options] <command> [arguments]
```

### Options

| Option | Description |
|--------|-------------|
| `-h` | Show help and exit. Also available per-command as `<command> --help`. |
| `-v` | Verbose — passes `-v` through to the underlying curl/pvcurl call. |
| `-s <path>` | Use `<path>` as the pv-ctrl socket instead of the auto-detected one. |
| `-f <path>` | Write the response body to `<path>` instead of stdout. |
| `-m <message>` | Commit message — only used by `steps install` and `steps put`. |

### Socket auto-detection

When `-s` is not given, the socket is selected in this order:

1. `/run/pantavisor/pv/pv-ctrl` — appengine / embedded mode
2. `/pv/pv-ctrl` — alternative embedded path
3. `/pantavisor/pv-ctrl` — default location inside a container (fallback)

If the chosen socket does not exist, `pvcontrol` prints `ERROR: <socket> not found`
and exits non-zero.

### Environment variables

| Variable | Default | Description |
|----------|---------|-------------|
| `CURL_CMD` | `pvcurl` | HTTP client to use. Falls back to `curl` if `pvcurl` is not on `PATH`. |
| `CURL_ARGS` | `-s -w '\n%{http_code}' --connect-timeout 5 --max-time 240` | Overrides the default curl argument set. |

### Exit codes

`pvcontrol` reports API errors through its exit code (the response body is
printed to stderr):

| Code | Meaning |
|------|---------|
| `0` | Success (HTTP 200). |
| `48` | Not enough disk space available. |
| `60` | Object has bad checksum. |
| `70` | State verification failed. Not currently reachable — see the note below. |
| `75` | HTTP 503: an update is ongoing, or another command is still pending. Retry after the interval in the response's `Retry-After` header — see [Rejections](../reference/pantavisor-commands.md#rejections). |
| `255` | Any other non-200 response. |

:::note
Exit code `70` matches on an error string Pantavisor does not currently emit, so a real
state-verification failure on `steps put` or `steps install` exits `255` with the actual reason
(`Storage: …`, `Secureboot: …` or `Parser: …`) on stderr.
:::

> Because errors surface only through the exit code, assert HTTP status codes
> with raw `pvcurl -w '%{http_code}'` when you need to distinguish, e.g., 404
> from 422.

The examples below are run from inside a container on the device — a shell
obtained over SSH, `pventer`, or a service's own startup script. `pvcontrol`
finds the pv-ctrl socket automatically (see above), so no socket path is needed
in the common case.

A few examples drop down to raw `pvcurl` to read HTTP status codes directly. Those call the socket
explicitly, e.g. `pvcurl --unix-socket /pantavisor/pv-ctrl ...`.

---

## Status and inspection

### Containers

```bash
# Short form: list containers in the current revision
pvcontrol ls

# Full lifecycle view with status, group, restart policy, roles
pvcontrol containers ls
```

Each container entry carries `name`, `group`, `status` (and `status_goal`),
`restart_policy`, `roles`, and `user_stopped`. Example output (JSON, one entry
per container):

```json
[{"name":"pv-example-app","group":"root","status":"STARTED","status_goal":"STARTED","restart_policy":"container","roles":["mgmt"],"user_stopped":"false"},
 {"name":"pv-example-norole","group":"root","status":"STARTED","status_goal":"STARTED","restart_policy":"container","roles":[],"user_stopped":"false"}]
```

### Groups

```bash
pvcontrol groups ls
```

Lists container groups with their aggregate status. Example output:

```json
[{"name":"root","status_goal":"STARTED","restart_policy":"container","status":"READY"}]
```

### Build info

```bash
pvcontrol buildinfo
```

Plain-text build manifest. May be empty on some builds.

### Configuration

```bash
pvcontrol config ls    # legacy /config — frozen, dotted-alias keys only
pvcontrol conf ls      # full /config2 — complete configuration object
```

Both return the active Pantavisor configuration. `conf ls` returns an array of
`{key, value, modified}` records (the `modified` field shows where the value
came from — `default`, a config file, etc.) covering every key; `config ls`
returns a flat object with dotted keys, but only for the ones that predate the
env-var scheme — that alias table is frozen, so a key added since (e.g. the
`PV_POWER_*` power keys) has no dotted form and only ever shows up in
`conf ls`:

```json
// pvcontrol conf ls
[{"key":"PH_CREDS_HOST","value":"api.pantahub.com","modified":"ph conf file"},
 {"key":"PH_CREDS_PORT","value":"443","modified":"ph conf file"}]

// pvcontrol config ls
{"creds.host":"api.pantahub.com","creds.port":443,"metadata.usrmeta.interval":5,"updater.interval":60}
```

See [pantavisor-configuration.md](../reference/pantavisor-configuration.md) for the key
reference.

### xconnect graph

```bash
pvcontrol graph ls
```

Returns the current xconnect service-mesh graph (providers/consumers and the
links between them). See [pantavisor-xconnect.md](../reference/pantavisor-xconnect.md).

### Wakelocks

```bash
pvcontrol wakelocks ls
```

Returns the current power mode and wakelock state — mode, refcount, whether
autosleep/settle/poll are active, and which scopes are held. Example output:

```json
{"mode":"locks","count":0,"degraded":false,"autosleep":false,"settling":false,"polling":false,"run_window":false,"held":{"boot":false,"update":false,"update_check":false,"devmeta":false,"usrmeta":false,"sync":false,"shutdown":false,"debug_shell":false,"poll":false}}
```

See [`GET /wakelocks`](../reference/pantavisor-power.md#get-wakelocks) for the field-by-field
semantics and [Power](../reference/pantavisor-power.md#configuration-keys) for the `PV_POWER_*`
configuration keys.

---

## Metadata

Device metadata is reported by the device; user metadata is set by the
operator. Both support `ls`, `save`, and `delete`.

```bash
# Device metadata
pvcontrol devmeta ls
pvcontrol devmeta save my-key "my-value"     # create or update
pvcontrol devmeta delete my-key

# User metadata
pvcontrol usrmeta ls
pvcontrol usrmeta save my-key "my-value"
pvcontrol usrmeta delete my-key
```

`save` with the same key overwrites the existing value. Deleting a
non-existent key returns HTTP 404 (exit code 255). See
[pantavisor-metadata.md](../reference/pantavisor-metadata.md).

A user-metadata round-trip looks like:

```console
$ pvcontrol usrmeta save greeting "hello world"
$ pvcontrol usrmeta ls
{"greeting":"hello world"}
$ pvcontrol usrmeta delete greeting
$ pvcontrol usrmeta ls
{}
```

Device metadata is auto-populated by Pantavisor — `devmeta ls` returns keys
such as `pantavisor.arch`, `pantavisor.revision`, `pantavisor.mode`,
`storage`, `interfaces`, and `sysinfo` in addition to anything saved.

---

## Container lifecycle

```bash
pvcontrol containers start <name>
pvcontrol containers stop <name>
pvcontrol containers restart <name>
```

Only containers whose restart policy is `container` can be controlled through
this API — containers under the default `system` policy cannot be stopped or
started via the lifecycle endpoints. See
[containers.md#restart-policy](../overview/containers.md#restart-policy).

```bash
# Stop a container, then start it again
pvcontrol containers stop my-app
pvcontrol containers ls | grep my-app     # STOPPED
pvcontrol containers start my-app
```

### Run a command in a container

While a [devmode](../overview/devmode.md) revision runs, a container with the `mgmt` role can run a command in
another running container. The command gets no shell: each argument after `--` reaches it as it is.

```bash
pvcontrol containers exec [--stdin] [--timeout <s>] [--max-output <bytes>] [--cwd <dir>] [--env <K=V>] <name> -- <command> [args...]
```

| Option | Meaning |
|--------|---------|
| `--stdin` | send the standard input of `pvcontrol` to the command |
| `--timeout <s>` | end the command after this many seconds: 30 by default, at most 600 |
| `--max-output <bytes>` | keep this many bytes of stdout and of stderr, 16384 by default, at most 1 MiB |
| `--cwd <dir>` | working directory in the container, `/` by default |
| `--env <K=V>` | environment variable for the command, can be repeated up to 32 times |

`pvcontrol` prints stdout of the command on its own stdout and stderr on its own stderr, and exits with the exit code
of the command: 124 after a timeout, 128 plus the signal number when a signal ended the command, 75 when 4 commands
already run, 255 when pantavisor refuses the call.

```bash
pvcontrol containers exec my-app -- cat /etc/os-release
echo "hello" | pvcontrol containers exec --stdin my-app -- tr a-z A-Z
pvcontrol containers exec --timeout 5 my-app -- sh -c "sleep 60"; echo $?     # 124
```

The raw call and the answers are in the [control socket reference](../reference/pantavisor-commands.md#run-a-command-in-a-container).

---

## Daemons

Managed daemons (e.g. `pv-xconnect`) exposed through the REST API.

```bash
pvcontrol daemons ls                  # name, pid, respawn for each daemon
pvcontrol daemons start <name>
pvcontrol daemons stop <name>
pvcontrol daemons restart <name>      # stop then start
```

Each entry carries `name`, `pid`, and `respawn`. Example output:

```json
[{"name":"hwrngd","pid":0,"respawn":true},{"name":"pv-xconnect","pid":161,"respawn":true}]
```

Stopping a daemon sets `respawn: false` and zeroes its `pid`; starting it again
sets `respawn: true` and a live `pid`. An unknown daemon name returns HTTP 404
("Daemon not found").

```bash
pvcontrol daemons stop pv-xconnect
sleep 2; pvcontrol daemons ls     # pv-xconnect gone, respawn false
pvcontrol daemons start pv-xconnect
```

---

## Signals

Status signals a container sends to Pantavisor. The `/signal` endpoint is the
one non-management endpoint — it does not require management-socket access.

```bash
pvcontrol signal ready    # container has finished starting
```

`ready` is the only signal Pantavisor implements. `pvcontrol` will send any other value the
CLI accepts, but the runtime answers "signal not supported".

> Signals issued from a platform container (e.g. pvr-sdk) may return HTTP 500
> because that caller is not ready-gated; this is expected.

---

## Commands

`pvcontrol cmd <subcommand>` drives the Pantavisor state machine via
`POST /commands`.

```bash
# Run / commit a locally installed revision
pvcontrol cmd run        locals/<rev>      # run an installed step
pvcontrol cmd run-commit locals/<rev>      # run and commit an installed step

# Power
pvcontrol cmd reboot   "optional message"
pvcontrol cmd poweroff "optional message"

# Maintenance
pvcontrol cmd run-gc                       # run the garbage collector now
pvcontrol cmd make-factory [revision]      # mark revision factory (unclaimed devices); current if omitted

# SSH (until next reboot, ignoring config)
pvcontrol cmd enable-ssh
pvcontrol cmd disable-ssh

# Remote / debug
pvcontrol cmd go-remote                    # go remote from a locals/ revision (if config allows)
pvcontrol cmd reset-identity               # remove Hub credentials; device registers a new identity and becomes claimable again (DONE local revision only)
pvcontrol cmd defer-reboot <new_timeout>   # defer a pending debug-shell reboot
```

`run-gc` may return HTTP 503 with a `Retry-After` header if a GC cycle is
already in progress.

> **`poweroff`/`reboot` are destructive.** They stop all containers and bring
> the device down.

---

## Storage

`pvcontrol storage gc` runs the garbage collector synchronously via
`POST /storage/gc`. Unlike `cmd run-gc` — which only queues the command for
the state machine — the call returns once the collection has finished,
reporting the bytes reclaimed from orphaned objects:

```console
$ pvcontrol storage gc
{"reclaimed": 8646656}
```

---

## Objects

Content-addressed blobs in the object store, keyed by SHA256.

`objects ls` returns an array of `{sha256, size}` records:

```json
[{"sha256":"27be710f4b7780f844ee3bdf63348a6f8ee282a718dc6641266fbde3ab0bdfb3","size":"71"},
 {"sha256":"9e06ba6fc490b38f95695654eb6ba6936c5c0092f5b3f9e6c39ec6d3709447da","size":"8646656"}]
```

A file upload / download round-trip (a successful `put` prints nothing and
exits 0):

```console
$ echo "hello pvcontrol" > /tmp/o.txt
$ SHA=$(sha256sum /tmp/o.txt | awk '{print $1}')
$ pvcontrol objects put /tmp/o.txt "$SHA"
$ pvcontrol objects get "$SHA"          # raw body to stdout
hello pvcontrol
$ pvcontrol -f /tmp/out.bin objects get "$SHA"   # ... or to a file
```

Notes:

- Uploads are chunked, so large objects stream without buffering the whole file.
- The store is **content-verified**: a `put` whose bytes do not match the
  supplied SHA256 is rejected with HTTP 422 (exit code 60) and not stored.
- `put` is **idempotent** — re-uploading an object that already exists is a
  no-op 200.
- `get` writes the raw body. Use `-f <path>` to save it; without `-f` it goes
  to stdout.

#### Streaming an object from stdin

Instead of a file path, `objects put` accepts a path of the form `-<size>`: a
literal dash immediately followed by the object's byte count. This reads the
object body from stdin and sends it with `Content-Length: <size>` — useful for
piping objects in without staging them to a file first.

The size is **required**: a bare `-` sends an empty `Content-Length` and fails.

```bash
SHA=$(sha256sum /tmp/file.bin | awk '{print $1}')
SIZE=$(stat -c%s /tmp/file.bin)

# Redirect a file into stdin
pvcontrol objects put -"$SIZE" "$SHA" < /tmp/file.bin

# Or pipe from another command (size must still match the bytes produced)
cat /tmp/file.bin | pvcontrol objects put -"$SIZE" "$SHA"
```

---

## Steps (revisions)

Steps are revisions of device state. See
[revisions.md](../overview/revisions.md) and
[pantavisor-state-format-v2.md](../reference/pantavisor-state-format-v2.md).

```bash
pvcontrol steps ls                              # list revisions on the device
pvcontrol steps get current                     # state.json of the running revision
pvcontrol steps get 0                           # state.json of revision 0
pvcontrol steps show-progress current           # update progress (status: DONE/...)
pvcontrol steps rm devmode/l/my-rev             # remove a devmode revision that does not run

# Save state.json straight into a new local revision (with commit message)
pvcontrol -f /tmp/state.json steps get current
pvcontrol -m "my change" steps put /tmp/state.json locals/my-rev

# Install a packaged .tgz step (json + objects/) as a local revision
pvcontrol -m "install build" steps install /tmp/step.tgz locals/my-rev
```

`steps ls` returns one record per revision, each embedding its `progress`;
`show-progress` returns just the progress object:

```json
// pvcontrol steps ls   (after a steps put created locals/my-rev)
[{"name":"0","date":"2026-05-26T10:00:50Z","commitmsg":"","progress":{"status":"DONE","status-msg":"Factory revision","progress":100,"retries":0}},
 {"name":"locals/my-rev","date":"2026-06-08T16:18:18Z","commitmsg":"my change","progress":{"status":"NEW","status-msg":"Update ready to be run","progress":0,"retries":0}}]

// pvcontrol steps show-progress current
{"status":"DONE","status-msg":"Factory revision","progress":100,"retries":0}
```

`steps install` unpacks the tarball (which must contain a `json` file and an
`objects/` directory), uploads any objects the device is missing, then
registers the state under the given `locals/<rev>` name (auto-generating a name
from the tarball SHA if `<rev>` is omitted). `steps put` uploads a bare
`state.json` only. The `-m` message is attached via the
`/steps/{name}/commitmsg` endpoint on success.

#### Streaming a state from stdin

`steps put` accepts `-` as the path, passing `--upload-file -` to the HTTP
client so the state JSON is read from stdin.

> **Backend caveat.** Unlike `objects put`, this form carries no explicit size.
> The bundled `pvcurl` backend cannot determine the length of a stdin stream,
> so it sends an empty `Content-Length` and the server rejects the body with
> HTTP 422. The stdin form therefore only works when real `curl` is the backend
> (`CURL_CMD=curl`, which uses chunked transfer encoding). With `pvcurl` —
> the default on appengine/device images — write the state to a file first and
> pass the path:
>
> ```bash
> pvcontrol steps get current > /tmp/state.json
> # ... edit /tmp/state.json ...
> pvcontrol -m "my change" steps put /tmp/state.json locals/my-rev
> ```
>
> With a `curl` backend the pipe form works directly:
>
> ```bash
> CURL_CMD=curl pvcontrol steps get current \
>     | CURL_CMD=curl pvcontrol -m "patched" steps put - locals/my-rev
> ```

`steps install` has no stdin form — it must be given a `.tgz` file path because
it unpacks the archive on disk.

To activate an installed local revision, follow with `pvcontrol cmd run` /
`run-commit`.

---

## Devmode

[Devmode](../overview/devmode.md) needs
[`PV_DEVMODE_ALLOWED`](../reference/pantavisor-configuration.md#summary) set to
`1`, see [Enable devmode](../overview/devmode.md#enable-devmode). All
subcommands need the `mgmt` role.

```bash
pvcontrol devmode status
pvcontrol devmode create
pvcontrol devmode create 12
pvcontrol devmode create locals/my-rev
pvcontrol devmode create 12 --resume
pvcontrol devmode reset my-container
pvcontrol devmode apply my-container
pvcontrol devmode apply my-system-container --reboot
pvcontrol devmode files ls my-container
pvcontrol devmode files put my-container etc/my-app.conf ./my-app.conf --mode 0644
pvcontrol devmode files get my-container etc/my-app.conf
pvcontrol devmode files get my-container --tar > my-container.tar
pvcontrol devmode files get my-container etc/nginx --tar | tar -x -C ./nginx
pvcontrol devmode files rm my-container etc/motd
pvcontrol devmode files mv my-container etc/my-app.conf etc/my-app.conf.old
pvcontrol devmode files chmod my-container opt/my-app/run.sh --mode 0755 --uid 1000
```

| Subcommand | Description |
|------------|-------------|
| `status` | Devmode state and the inlay directory of each container. |
| `create [base] [--resume]` | One `POST /devmode`. Pantavisor copies the state json of `base` into `devmode/r/<number>` (`base` is a revision number) or `devmode/l/<name>` (`base` is `locals/<name>`), then runs it. Without `base`, the committed revision is used. A left-over devmode revision of that base is removed first; `--resume` keeps its files. |
| `reset <container>` | Removes all files from the inlay of the container. |
| `apply <container> [--reboot]` | Restarts the container so it sees the inlay files. A container with restart policy `system` needs `--reboot`, which reboots the device into the devmode revision. |
| `files ls <container>` | `GET /devmode/files/<container>`: JSON list of what devmode changed in the container, with the `sha256` of each file. A removed file of the image has `"type":"deleted"`. |
| `files get <container> <path>` | `GET /devmode/files/<container>/<path>`: the file, as the container sees it, on standard output. |
| `files get <container> [<path>] --tar` | `GET /devmode/files/<container>[/<path>]?format=tar`: a tar of the folder `<path>`, or of the whole container without a path, on standard output. Entry names are relative to the container root and carry mode, owner, mtime and symlinks. Sockets, fifos and device nodes are left out. |
| `files put <container> <path> [<file>\|-] [--mode <octal>] [--uid <n>] [--gid <n>] [--type file\|dir\|symlink] [--target <path>]` | `PUT /devmode/files/<container>/<path>`: stores `<file>`, or standard input without a file or with `-`. Missing directories are created. |
| `files rm <container> <path> [--recursive]` | `DELETE /devmode/files/<container>/<path>`: removes the file or directory from the container; `--recursive` for a directory with content. |
| `files mv <container> <from> <to>` | `PUT /devmode/files/<container>/<to>?type=rename&from=<from>`: renames a file, directory or symlink; missing directories of `<to>` are created. |
| `files chmod <container> <path> [--mode <octal>] [--uid <n>] [--gid <n>]` | `PUT /devmode/files/<container>/<path>?type=attrs`: changes mode or owner in place, at least one option is needed. A symlink only takes an owner. |

The path is relative to the root of the container. `pvcontrol` percent-encodes the path and `--target`, so they can hold spaces, `#`, `?`, `%` and non-ASCII letters. `put` with `--type dir` or `--type symlink` sends no content. The commands work for the `_pv_` shell of the host, for example over ssh, and for containers with the `mgmt` role, so no extra tool is needed on the device:

```console
$ ssh root@device "pvcontrol devmode files put my-container etc/my-app.conf -" < my-app.conf
{"path":"etc/my-app.conf","sha256":"6cd1...","size":19}
$ pvcontrol devmode files ls my-container
{"container":"my-container","files":[{"path":"etc","type":"dir","mode":"0755","uid":0,"gid":0},{"path":"etc/my-app.conf","type":"file","size":19,"mode":"0644","uid":0,"gid":0,"sha256":"6cd1..."}]}
```

```console
$ pvcontrol devmode create 12
starting the devmode revision; the device reboots now and this connection will drop
{"revision":"devmode/r/12","base":"12","resumed":false,"reboot":true}
$ pvcontrol devmode status
{"enabled":true,"active":true,"revision":"devmode/r/12","base":"12","containers":[{"name":"my-container","inlay":"/storage/disks/rev/devmode/r/12/my-container/_devmode","inlay_storage":"disks/rev/devmode/r/12/my-container/_devmode","container_layer":".container-layer/my-container","container_layer_persistence":"boot"}]}
```

Commands that reboot the device print a line to stderr first:

| Command | Line |
|---------|------|
| `devmode create` | `starting the devmode revision; the device reboots now and this connection will drop` |
| `devmode apply <system container> --reboot` | `rebooting into the devmode revision to restart <system container>; the device reboots now and this connection will drop` |
| `cmd run <revision>` leaving devmode | `leaving devmode for <revision>; the device reboots now and this connection will drop` |
| `cmd run devmode/r/<number>` | `running devmode/r/<number>; the device reboots now and this connection will drop` |
| `cmd reboot` in devmode | `rebooting back into devmode/r/<number>; the device reboots now and this connection will drop` |

## Drivers

The [managed drivers](../overview/containers.md#drivers) of the calling container. Only a container with the `mgmt` role can call these; others get HTTP 403.

```bash
pvcontrol drivers ls                  # name, type, module status and CDI spec of each driver
pvcontrol drivers load [name]         # load one manual driver, or all of them
pvcontrol drivers unload [name]       # unload one manual driver, or all of them
```

Example output from a container that requires `rknpu`, whose userspace comes from a CDI spec in a BSP volume:

```json
[{"name":"rknpu","type":"REQUIRED","status":"UNKNOWN","cdi":"/volumes/bsp/drivers-rknpu.squashfs/rknpu.json"}]
```

`cdi` is the spec applied for the driver and is absent when none was. `status` is `UNKNOWN` when the name has no modules in `bsp/drivers.json`. See [`/drivers`](../reference/pantavisor-commands.md#drivers) for every field. A container with no drivers gets `[]`, and `load` and `unload` then do nothing and succeed. `load` and `unload` only act on `manual` drivers; required and optional ones are loaded before the container starts.

---

## Command-to-endpoint reference

| `pvcontrol` command | HTTP | Endpoint |
|---------------------|------|----------|
| `ls` / `containers ls` | GET | `/containers` |
| `containers start\|stop\|restart <name>` | PUT | `/containers/{name}` |
| `containers exec <name> -- <command>` | POST | `/containers/{name}/exec` |
| `groups ls` | GET | `/groups` |
| `daemons ls` | GET | `/daemons` |
| `daemons start\|stop\|restart <name>` | PUT | `/daemons/{name}` |
| `drivers ls` | GET | `/drivers` |
| `drivers load\|unload [name]` | PUT | `/drivers/load` / `/drivers/{name}/load` (same for `unload`) |
| `graph ls` | GET | `/xconnect-graph` |
| `wakelocks ls` | GET | `/wakelocks` |
| `signal ready` | POST | `/signal` |
| `cmd <subcommand>` | POST | `/commands` |
| `storage gc` | POST | `/storage/gc` |
| `devmeta ls` | GET | `/device-meta` |
| `devmeta save\|delete <key>` | PUT / DELETE | `/device-meta/{key}` |
| `usrmeta ls` | GET | `/user-meta` |
| `usrmeta save\|delete <key>` | PUT / DELETE | `/user-meta/{key}` |
| `buildinfo` | GET | `/buildinfo` |
| `config ls` | GET | `/config` |
| `conf ls` | GET | `/config2` |
| `objects ls` | GET | `/objects` |
| `objects get\|put <sha>` | GET / PUT | `/objects/{sha}` |
| `steps ls` | GET | `/steps` |
| `steps get\|show-progress <rev>` | GET | `/steps/{rev}` / `/steps/{rev}/progress` |
| `steps put\|install <path> <rev>` | PUT | `/steps/{rev}` (+ `/commitmsg`) |
| `steps rm <devmode/l/rev\|devmode/r/number>` | DELETE | `/steps/devmode/l/{rev}` / `/steps/devmode/r/{number}` |
| `devmode status` | GET | `/devmode` |
| `devmode create [base] [--resume]` | POST | `/devmode` |
| `devmode reset <container>` | DELETE | `/devmode/files/{name}` |
| `devmode apply <container> [--reboot]` | PUT | `/containers/{name}` (`--reboot` adds `?reboot=1`) |
| `devmode files ls <container>` | GET | `/devmode/files/{name}` |
| `devmode files get <container> <path>` | GET | `/devmode/files/{name}/{path}` |
| `devmode files get <container> [<path>] --tar` | GET | `/devmode/files/{name}[/{path}]?format=tar` |
| `devmode files put <container> <path> [<file>\|-]` | PUT | `/devmode/files/{name}/{path}` |
| `devmode files rm <container> <path>` | DELETE | `/devmode/files/{name}/{path}` |
| `devmode files mv <container> <from> <to>` | PUT | `/devmode/files/{name}/{to}?type=rename&from={from}` |
| `devmode files chmod <container> <path>` | PUT | `/devmode/files/{name}/{path}?type=attrs` |

For the authoritative endpoint contracts (request/response shapes, status
codes, management-socket requirements), see
[pantavisor-commands.md](../reference/pantavisor-commands.md).

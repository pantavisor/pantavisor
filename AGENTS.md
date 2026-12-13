# Pantavisor

Pantavisor is a container-based runtime for embedded Linux systems. It handles container orchestration, atomic OTA updates, remote management, and inter-container communication.

## Key Components

| Component | Description |
|-----------|-------------|
| `xconnect/` | Service mesh daemon with plugins (unix, rest, dbus, drm, wayland) |
| `ctrl/` | REST API: /xconnect-graph, /daemons, /signal, /containers, /groups endpoints |
| `appengine/` | `pv-appengine` entrypoint, baseline config and rev0 state for running Pantavisor as PID 1 in a container |
| `tools/pvcurl` | Lightweight curl wrapper using nc for HTTP-over-Unix-socket |
| `tools/pvcontrol` | CLI wrapper around pvcurl for pv-ctrl operations |
| `utils/tsh.c` | Daemon stdout/stderr capture via logserver |

## Documentation

**Read [docs/CONTRIBUTING.md](docs/CONTRIBUTING.md) before writing or editing anything under `docs/`.** It is the
single source of truth for placement, table conventions, frontmatter, and link conventions. The
essentials:

| Folder | Answers | Contains | Never contains |
|--------|---------|----------|----------------|
| `docs/overview/` | *How does this work, and why?* | Prose, rationale, diagrams, worked examples | Exhaustive key/field/endpoint tables — link to reference |
| `docs/reference/` | *What exactly are the valid values?* | Complete tables: keys, values, defaults, fields, status codes | Multi-paragraph explanation — link to overview |
| `docs/tools/` | *How do I invoke it?* | CLI synopsis, flags, exit codes, worked invocations | Subsystem theory |
| `docs/testing/` | *How do I test it?* | pvtest harness, running the suite, authoring tests, the test list | Yocto build steps — those stay in meta-pantavisor |

Reference is authoritative and complete; overview is readable top-to-bottom and never complete.
If a value is enumerable from the code, it belongs in a reference table — never write `string`
where the parser accepts a fixed set of tokens.

Write for the reader's task, not the change: lead with what they set or run, keep design rationale
and implementation constraints in commits and code comments, describe the present (no history),
rewrite rather than append, and keep table cells to one line. See "Writing for the reader" in
[docs/CONTRIBUTING.md](docs/CONTRIBUTING.md).

### Every change gets a documentation pass

After any change — a new feature, a change to an existing one, a fix that alters behaviour — stop
and ask whether the **overview** and the **reference** still describe reality. Usually one of them
needs an edit and often both do: the reference because a value, field or endpoint moved, and the
overview because the explanation around it no longer matches.

Answering "no change needed" is a fine outcome, but it should be an answer, not an omission.

Run `scripts/check-docs.sh` before committing. It mechanically verifies configuration keys, control
socket routes and device metadata keys against the code, and validates frontmatter, index membership
and links — but it only catches what is enumerable. Whether the prose still makes sense is on you.

### Reference (`docs/reference/`)

API and format specifications, versioned with each Pantavisor release. Always update when modifying the corresponding feature.

| Document | Location | Description |
|----------|----------|-------------|
| **State Format** | [docs/reference/pantavisor-state-format-v2.md](docs/reference/pantavisor-state-format-v2.md) | state.json format (v2) |
| **Configuration** | [docs/reference/pantavisor-configuration.md](docs/reference/pantavisor-configuration.md) | All configuration keys, values, defaults, and levels |
| **Control Socket** | [docs/reference/pantavisor-commands.md](docs/reference/pantavisor-commands.md) | pv-ctrl HTTP endpoints (containers → PV) |
| **xconnect** | [docs/reference/pantavisor-xconnect.md](docs/reference/pantavisor-xconnect.md) | Service mesh manifests and mediation patterns |
| **xconnect Spec** | [xconnect/XCONNECT.md](xconnect/XCONNECT.md) | Technical specification and plugin architecture |
| **Metadata** | [docs/reference/pantavisor-metadata.md](docs/reference/pantavisor-metadata.md) | User and device metadata reference |
| **Log Sockets** | [docs/reference/logserver-sockets.md](docs/reference/logserver-sockets.md) | Logserver sockets, protocols, outputs, timestamp formats |
| **IPAM** | [docs/reference/pantavisor-ipam.md](docs/reference/pantavisor-ipam.md) | Address pool schema, per-container assignment, backend-plugin hook |
| **Hooks** | [docs/reference/pantavisor-hooks.md](docs/reference/pantavisor-hooks.md) | Hook points, hook environment variables, failure semantics |
| **Power** | [docs/reference/pantavisor-power.md](docs/reference/pantavisor-power.md) | Power modes, wakelock scopes, `PV_POWER_*` keys, `/wakelocks` |

### Tools (`docs/tools/`)

On-device CLI tool docs, versioned with each Pantavisor release alongside `docs/reference/`.

| Document | Location | Description |
|----------|----------|-------------|
| **Tools** | [docs/tools/pantavisor-tools.md](docs/tools/pantavisor-tools.md) | pventer, pvcurl, pvcontrol, pvtx — on-device CLI tools |
| **pvcontrol** | [docs/tools/pvcontrol.md](docs/tools/pvcontrol.md) | Full `pvcontrol` CLI reference with worked examples |

### Technical Overview (`docs/overview/`)

Feature overview intended to be read top-to-bottom as a book, versioned with each Pantavisor release alongside `docs/reference/`. Synced to the docs site under the "Technical Overview" section.

| Document | Location | Description |
|----------|----------|-------------|
| **Architecture** | [docs/overview/pantavisor-architecture.md](docs/overview/pantavisor-architecture.md) | High-level architecture and state machine |
| **Revisions** | [docs/overview/revisions.md](docs/overview/revisions.md) | Revision concept and state JSON structure |
| **BSP** | [docs/overview/bsp.md](docs/overview/bsp.md) | Kernel, modules, firmware, bootloader |
| **Containers** | [docs/overview/containers.md](docs/overview/containers.md) | Container runtime, groups, roles, status |
| **Updates** | [docs/overview/updates.md](docs/overview/updates.md) | Update flow, states, transitions |
| **Storage** | [docs/overview/storage.md](docs/overview/storage.md) | On-disk layout, logs, metadata, integrity |
| **Disks** | [docs/overview/disks.md](docs/overview/disks.md) | Disk types, dual mode, dm-crypt, boot sequence |
| **Remote Control** | [docs/overview/remote-control.md](docs/overview/remote-control.md) | Pantacor Hub client and remote controllers |
| **Local Control** | [docs/overview/local-control.md](docs/overview/local-control.md) | pv-ctrl socket, Pantabox, pvcontrol |
| **IPAM** | [docs/overview/ipam.md](docs/overview/ipam.md) | Container IP address management: pools, allocation, network namespaces |
| **Inter-Container Communication** | [docs/overview/xconnect.md](docs/overview/xconnect.md) | xconnect service mesh overview |
| **Hooks** | [docs/overview/hooks.md](docs/overview/hooks.md) | System lifecycle hooks |
| **Watchdog** | [docs/overview/watchdog.md](docs/overview/watchdog.md) | Watchdog configuration and modes |
| **Power and Wakelocks** | [docs/overview/wakelocks.md](docs/overview/wakelocks.md) | Suspend, wakelocks, managed power mode |
| **Configuration Levels** | [docs/overview/pantavisor-configuration-levels.md](docs/overview/pantavisor-configuration-levels.md) | Configuration levels and precedence |
| **Init Mode** | [docs/overview/init-mode.md](docs/overview/init-mode.md) | Embedded, standalone, appengine modes |
| **Cgroup Version** | [docs/overview/cgroups.md](docs/overview/cgroups.md) | Cgroup v1/v2 choice and container cgroup line filtering |
| **Certificate Denylist** | [docs/overview/certificate-denylist.md](docs/overview/certificate-denylist.md) | Blocking certificates by public key for HTTPS connections |
| **Devmode** | [docs/overview/devmode.md](docs/overview/devmode.md) | Fast edit loop: inlay layer per container, never-committed devmode revisions |

## Docs Pipeline

The `docs/` folder is published on [docs.pantavisor.io/reference](https://docs.pantavisor.io/reference) by the [docs.pantavisor](https://github.com/pantavisor/docs.pantavisor) Docusaurus site, versioned per release rather than by folder:
1. Each meta-pantavisor release publishes a docs tarball, tracked in [`releases.json`](https://pantavisor-ci.s3.amazonaws.com/meta-pantavisor/releases.json) on S3. The tarball bundles this repo's `docs/` as `pantavisor/` and meta-pantavisor's `docs/` as a sibling `meta-pantavisor/` directory.
2. `scripts/sync-reference.mjs` + `migrate-docs.js` in docs.pantavisor download the tarball for each published version listed in `releases.json` and generate a versioned instance at `/reference/<version>/pantavisor/...`. This covers everything under `docs/` — `docs/reference/`, `docs/overview/`, and `docs/tools/` alike — snapshotted together per release.
3. Hand-authored, versionless guides live in the site's `curated/` instance (served at the site root, e.g. `/build`, `/install`, `/operate`); they are never generated from this repo.
4. Pages marked `draft: true` — [docs/CONTRIBUTING.md](docs/CONTRIBUTING.md) and [docs/issues.md](docs/issues.md) — are excluded from the published build.
5. `docs.pantahub.com`, the retired MkDocs site, still 301-redirects into some of those published URLs. A page's path under `docs/` is its URL, so renaming, moving, deleting or drafting one of the pages frozen in [docs/CONTRIBUTING.md](docs/CONTRIBUTING.md#page-urls-are-permanent) turns a live redirect into a 404. `scripts/check-docs.sh` enforces the list.

## Architecture

- **pv-xconnect**: Standalone mediation service for cross-container communication
  - Detailed design in [xconnect/XCONNECT.md](xconnect/XCONNECT.md)
  - Plugin-driven: unix, rest, dbus, drm, wayland
  - Runs as a managed daemon (DM_ALL mode, all init modes)
- **Pantavisor as Security Broker**: Containers use logical service names, access granted via explicit `run.json` requirements
- **Build flag**: `PANTAVISOR_XCONNECT` (CMake), controlled by `xconnect` in `PANTAVISOR_FEATURES` (Yocto)

## Pull requests

A reviewer opening a PR knows master and nothing else. The description must tell them three things
before anything else: the problem, what the PR does about it, and how. Use the headings in
[.github/pull_request_template.md](.github/pull_request_template.md): **Problem**, **Approach**,
**Implementation**, **In this PR**, **Tested**, **Review notes**.

**Never write the description in the session that wrote the code.** That session carries every
approach it tried and dropped, the names it made up along the way and the steps it took for
granted, and the description comes out as the story of the work instead of an explanation of the
change. Write it from a fresh session that sees only master, the branch and a few facts from the
author:

1. **Author facts.** The author (person or session that did the work) writes down only facts, as
   short lists: the problem in one sentence as a user sees it, where the change was tested and what
   ran, and what was not tested. No explanation of the code.
2. **Write.** A new session, with no access to the earlier conversation, reads
   `git log origin/master..HEAD` and `git diff origin/master...HEAD`, takes the author facts, and
   writes the title and description using the template.
3. **Cold read.** Another new session reads only the title and description, never the diff, and
   answers: what is the problem, what does the PR do about it, how is it done, and which words or
   steps it could not follow. The agent that did the work compares those answers with its facts
   and the commits. If one is wrong or missing, repeat step 2 with the reader's questions added,
   at most twice, then show the person what is still unclear.

An agent does this on its own whenever it opens a PR or rewrites a PR description; nobody has to
ask for it. Steps 2 and 3 each run in a fresh subagent that does not inherit the conversation (in
Claude Code a `general-purpose` agent, never a fork), and each gets only what its step names. If
the agent was not part of the work, it asks the person for the author facts instead of guessing.
Between rounds it does not edit the text itself: a wrong fact is fixed in the author facts and the
description written again. It shows the person the result before posting.

Rules for the text:

- The first sentence of **Problem** makes sense to someone who has never seen the code: name the
  config key, command, path or test a user deals with. No function names before **Implementation**.
- Describe the present. No history of earlier designs, no commit hashes as background.
- Every commit appears in **In this PR**. A commit that does not belong to the problem goes in its
  own PR.
- **Tested** always says what was not tested. "Nothing known" is an answer, leaving it out is not.
- Use the project's own words (container, revision, group, volume, pvtest) and plain English
  otherwise. A term made up during the work does not go in the description.
- **Implementation** is minimal: a few bullets naming the files or functions a reviewer should
  look at, one line each. No walkthrough of the code; the diff shows that.
- A small PR (one commit, obvious change) needs only **Problem**, **Approach** and **Tested**.

## Development Guidelines

- **Configuration keys**: the `PV_*`/`PH_*` env-var name in `entries[]` (config.c) is the only identity of a key. The dotted `aliases[]` table is frozen legacy: never add an alias for a new entry, and write docs, commits, and examples in the env-var form only (see the note in [docs/reference/pantavisor-configuration.md](docs/reference/pantavisor-configuration.md)).
- **State schema evolution**: a revision must never WONTGO on the device that installs it just because it carries a key or value that pantavisor doesn't know yet (see [Compatibility](docs/reference/pantavisor-state-format-v2.md#compatibility)). Add a feature to `state.json` as a new field. Never add an accepted value to an existing enum field, and never change an existing key's JSON type. If a value can't be additive, pair it with a new key that older parsers ignore, as `lifecycle_goal` pairs with `status_goal`. A new key must not start with an existing key's name at the same level: older pantavisor versions match `run.json` keys by prefix, so a `status_goal_v2` key would be read as `status_goal`.
- **Documentation**: Every change gets a [documentation pass](#every-change-gets-a-documentation-pass) in the same commit — consider both the overview and the reference. See [docs/CONTRIBUTING.md](docs/CONTRIBUTING.md) for what belongs where, and run `scripts/check-docs.sh` before committing.
- **Commits**: Always use the [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/) specification (v1.0.0) for all commit messages.
- **Commit headlines**: they become the release changelog (`.github/scripts/make-changelog.sh`), so name the behaviour that changes, not the function that changed: `fix(logserver): apply log capture config on revision change`, not `fix(logserver): replace pv_logserver_toggle()`.
- **Pull requests**: write the description from a fresh session, see [Pull requests](#pull-requests).
- **Formatting**: Run `clang-format -i` on modified `.c`/`.h` files before committing
- **API testing**: Use `pvcurl` (not `curl`) inside appengine containers
- **Build**: Use `kas/with-workspace.yaml` overlay for local source development
- **pvtest**: the integration test framework lives here in `pvtest/`, split by **where a file runs** — `tester/` (`pvtest-run.in`, `utils.in`) runs inside the tester container, `host/` (`test.docker.sh`, `test.native.sh`, `run.docker.sh`, `host-common`, `host-docker`, `device.txt`, `templates/run.docker.json`, the three READMEs) runs on the workstation or CI runner, `shared/common.in` is sourced by both, and `suites/{local,remote}/` is the test data. `tester/` and `shared/` are installed by CMake under `PANTAVISOR_PVTEST=ON`; `host/` and `suites/` ship as plain files. The deployed tarball layout is flatter than the source tree and does not follow this split. meta-pantavisor only assembles it into the appengine distro, so **a pvtest change is a change here**, and `.github/workflows/onpush-pvtest.yaml` runs the suite against every non-draft PR, picking jobs per changed file: `pvtest/suites/local/` runs `local` on both assignment models (`volatile` and `persistent`) and `pvtest/suites/remote/` does the same for `remote`, so a test that leaks state into the next one on a shared device fails the PR; the framework (anything else under `pvtest/`) runs both suites on both models; the Hub client (`pantahub/`, `updater`, `event/event_rest`) runs `remote` on `volatile`; `config` runs `local` and `remote` on `volatile`; anything else outside `docs/` runs `local` on `volatile` (full table in `docs/testing/pvtest-harness.md` § CI coverage). `remote` needs the `PH_USER`/`PH_TOKEN` (Pantahub personal token) repository secrets (`PH_PASS` is a deprecated fallback). A manual dispatch takes `test_scope` and `test_model` to override the selection. Authoring rules and the harness architecture are documented here, in `docs/testing/`; the Yocto build that assembles the distro stays in meta-pantavisor's `docs/overview/testing/automated/`. Never source `utils` on the host: it shadows `pvcontrol`/`pventer`/`pvcurl`/`pvtx`.
- **pvtest harness-owned config keys**: a test (`test.json` or test script) must never set `PV_DEBUG_SSH` or `PV_DEBUG_SSH_AUTHORIZED_KEYS` (the tester drives the target over debug SSH) or `PV_LOOP_INDEX_BASE` (the host assigns it per slot) or `PV_DEBUG_SHELL_AUTOLOGIN` (an open debug shell holds every device reboot and drops harness commands). `PH_CREDS_HOST`/`PH_CREDS_PORT` (injected from `$PVTEST_HUB_URL`) and `PV_LOG_SERVER_OUTPUTS`/`PV_LOG_TIMESTAMP` (set by the harness) are overridden only by tests about them. See `docs/testing/authoring.md` § Test authoring rules.
- **pvtest container fixtures**: the `pv-example-*` containers the suites run against are bitbake recipes in **meta-pantavisor** (`recipes-containers/pv-examples/`), listed in `PV_PVTEST_CONTAINERS` / `PV_PVTEST_CONTAINERS_XCONNECT` in `pantavisor-appengine-distro.bb`. This repo carries no yocto content, so **a new test container is a meta-pantavisor PR alongside the pantavisor PR carrying the test that uses it**. Building one is `bitbake <name>` in a meta-pantavisor build — no `devtool modify`, the recipe does not need pantavisor's source — and `./test.docker.sh install-tarballs <type> <name>.pvrexport.tgz` drops the result into an installed distro without rebuilding it. meta-pantavisor pins this repo once, as recipe source (`PANTAVISOR_SRCREV` in `pantavisor.inc`).
- **pvtest cross-repo work**: what still spans both repos is a change to `container-pvrexport.bbclass`, to the assembly recipes, or to `pv-avahi`/`pv-avahi-browse`. To validate a pair before either merges, dispatch `onpush-pvtest.yaml` with `meta_ref` set to the meta branch.

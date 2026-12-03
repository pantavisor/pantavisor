#!/bin/bash

PVTEST_LOG_SOURCE=run.docker.sh
PVTEST_LOG_HOST="$(hostname 2>/dev/null || echo host)"

_pvtest_root="$(dirname "$0")"
[ -r "$_pvtest_root/pvtest/common" ] || _pvtest_root="$_pvtest_root/.."
. "$_pvtest_root/pvtest/common" || exit 1
. "$_pvtest_root/pvtest/host-common" || exit 1
. "$_pvtest_root/pvtest/host-docker" || exit 1

PVTEST_IMAGE_TAG="${PVTEST_IMAGE_TAG:-latest}"
PVTEST_INSTANCES_DIR="${PVTEST_INSTANCES_DIR:-${XDG_DATA_HOME:-$HOME/.local/share}/pvtest/instances}"

# far above the pvtest slot range ((slot * 64 + S) * 64) so instances and test runs share a host
_LOOP_BASE0=524288

usage() {
	echo ""
	echo "Usage: $0 [options] <command> [arguments]"
	echo "Run Pantavisor appengine instances"
	echo ""
	echo "Options:"
	echo "  -h, --help    Display this help message"
	echo "  -v, --verbose Print debug logs"
	echo ""
	echo "Commands:"
	echo "  install-deps          Install dependencies (and docker)"
	echo "  install-docker        Load the appengine docker image"
	echo "  up <json>             Boot a new instance with the setup in <json>"
	echo "  ls                    List instances"
	echo "  attach <name>         Follow the console of a running instance"
	echo "  exec <name> [cmd...]  Run cmd in an instance (default: bash)"
	echo "  logs <name>           Print the instance console log"
	echo "  stop <name>           Power off the instance, keep its storage"
	echo "  start <name> [-d]     Boot a stopped instance again"
	echo "  set-net <name> host|bridge [-p ..] [-d]"
	echo "                        Move the instance to the host network or back to"
	echo "                        the bridge, keeping its storage and revision"
	echo "  down <name>           Remove the instance and its storage"
	echo ""
	echo "Arguments for 'up' command:"
	echo "  -d, --detach          Run in background, return once ready"
	echo "  -N, --name NAME       Instance name (default: json basename)"
	echo "  -w, --work PATH       Instance workdir (default:"
	echo "                        $PVTEST_INSTANCES_DIR/NAME)"
	echo "  -e KEY=VALUE          Config on top of setup.config.env (repeatable)"
	echo "  -p [ADDR:]HOST:CTR    Publish container port CTR on host (repeatable)"
	echo "  --host-net            Run in the host network namespace: containers bind"
	echo "                        host ports and see host addresses (no -p)"
	echo "  -c, --cdi SPEC[=DEV]  Apply CDI spec device DEV (default: all), files at"
	echo "                        /cdi/<kind>/ (repeatable)"
	echo "  --nvidia              --cdi on a spec from nvidia-ctk cdi generate"
	echo "  -t, --timeout SECS    Ready wait (default: 300)"
	echo "  -V, --valgrind        Run Pantavisor with valgrind"
	echo "  --hub URL             Hub the instance targets (default:"
	echo "                        https://api.pantahub.com)"
	echo ""
	echo "<json> is a templates/run.docker.json (\"#spec\": \"pv-appengine@1\") or a test.json; see"
	echo "README.md."
	echo ""
}

_ctr() { printf 'pantavisor-appengine-%s-i-%s' "$USER" "$1"; }

_label() { docker inspect -f "{{index .Config.Labels \"$2\"}}" "$(_ctr "$1")" 2>/dev/null; }

_status() { docker inspect -f '{{.State.Status}}' "$(_ctr "$1")" 2>/dev/null; }

# Print CDI spec $1 as JSON (YAML needs python3 with PyYAML)
_cdi_json() {
	jq -e . "$1" 2> /dev/null && return 0
	python3 -c 'import json, sys, yaml; json.dump(yaml.safe_load(open(sys.argv[1])), sys.stdout)' "$1" 2> /dev/null && return 0
	pvtest_log ERROR "CDI spec '$1' is neither JSON nor YAML that python3-yaml can read"
	return 1
}

_stable_dev() {
	local l s
	for l in "$(dirname "$1")"/by-path/*; do
		[ "$(readlink -f "$l")" = "$1" ] || continue
		s="$work/dev/$(basename "$l" | tr ':' '_')"
		mkdir -p "$work/dev" && ln -sfn "$l" "$s" && { echo "$s"; return; }
	done
	echo "$1"
}

# Apply device $2 of CDI spec $1 into directory $3: device nodes to CDI_ARGS,
# mounts copied to $3/<kind>/<containerPath>, env to $3/<kind>/env
_cdi_apply() {
	local spec="$1" dev="$2" dir="$3" json kind root f l
	json=$(_cdi_json "$spec") || return 1
	kind=$(jq -r '.kind // empty' <<< "$json")
	case "$kind" in ""|*..*|/*) pvtest_log ERROR "CDI spec '$spec': bad kind '$kind'"; return 1 ;; esac
	if ! jq -e --arg d "$dev" 'any(.devices[]?; .name == $d)' <<< "$json" > /dev/null; then
		pvtest_log ERROR "CDI spec '$spec' has no device '$dev'"
		return 1
	fi
	root="$dir/$kind"
	mkdir -p "$root" || return 1
	json=$(jq -c --arg d "$dev" '[.containerEdits // {}, (.devices[] | select(.name == $d) | .containerEdits // {})]' <<< "$json")
	while IFS=$'\t' read -r f l; do
		CDI_ARGS+=(--device "$(_stable_dev "$f"):$l")
	done < <(jq -r '.[].deviceNodes[]? | [.hostPath // .path, .path] | @tsv' <<< "$json" | sort -u)
	while IFS=$'\t' read -r f l; do
		if [ -d "$f" ] || [ -f "$f" ]; then
			mkdir -p "$root/$(dirname "$l")" && cp -rL "$f" "$root/$l" || return 1
		else
			pvtest_log WARN "CDI $kind: skipping $f (not a file or directory)"
		fi
	done < <(jq -r '.[].mounts[]? | [.hostPath, .containerPath] | @tsv' <<< "$json")
	jq -r '.[].env[]?' <<< "$json" >> "$root/env"
	# NVIDIA's create-symlinks hook is the one hook we can replay: target::link
	# ("nvidia-cdi-hook create-symlinks", or "nvidia-ctk hook create-symlinks" from older toolkits)
	while IFS= read -r l; do
		case "${l#*::}" in /dev/*) continue ;; esac
		mkdir -p "$root/$(dirname "${l#*::}")" && ln -sfn "${l%%::*}" "$root/${l#*::}" || return 1
	done < <(jq -r '.[].hooks[]?.args | select(any(.[]; . == "create-symlinks"))
		| . as $a | range(2; length) | select($a[.] == "--link") | $a[. + 1]' <<< "$json")
	while IFS= read -r l; do
		pvtest_log WARN "CDI $kind: hook '$l' not applied"
	done < <(jq -r '.[].hooks[]? | select(any(.args[]; . == "create-symlinks") | not) | "\(.hookName): \(.args | join(" "))"' <<< "$json")
}

# Rebuild $work/cdi from the --cdi specs ($1, "spec=device ...") and --nvidia ($2); sets CDI_ARGS.
# Built aside and swapped in on success, so a failure keeps the previous copy.
_cdi_prepare() {
	local specs="$1" nvidia="$2" new="$work/cdi.new" s
	CDI_ARGS=()
	rm -rf "$new"
	mkdir -p "$new" || return 1
	if [ "$nvidia" = true ]; then
		if ! command -v nvidia-ctk > /dev/null; then
			pvtest_log ERROR "--nvidia needs nvidia-ctk (nvidia-container-toolkit)"
			return 1
		fi
		if ! nvidia-ctk cdi generate --format=json --output="$work/nvidia.json.new" > /dev/null 2>&1; then
			pvtest_log ERROR "nvidia-ctk cdi generate failed"
			return 1
		fi
		mv "$work/nvidia.json.new" "$work/nvidia.json" || return 1
		specs="$work/nvidia.json=all $specs"
	fi
	for s in $specs; do
		_cdi_apply "${s%=*}" "${s##*=}" "$new" || { rm -rf "$new"; return 1; }
	done
	rm -rf "$work/cdi" && mv "$new" "$work/cdi" || return 1
	CDI_ARGS+=(-v "$work/cdi":/cdi:ro)
	pvtest_log INFO "cdi: $(cd "$work/cdi" && find . -mindepth 2 -maxdepth 2 -type d | sed 's|^\./||' | xargs), $(printf '%s\n' "${CDI_ARGS[@]}" | grep -cx -- --device) device nodes"
}

_ip() {
	if [ "$(_label "$1" pvtest.net)" = host ]; then
		echo 127.0.0.1
		return
	fi
	docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$(_ctr "$1")" 2>/dev/null
}

# Die unless instance $1 exists; sets $work
_need_instance() {
	if [ -z "$1" ]; then
		pvtest_log ERROR "missing instance name"
		usage
		exit 1
	fi
	if [ -z "$(_status "$1")" ]; then
		pvtest_log ERROR "no instance '$1' (see: $0 ls)"
		exit 1
	fi
	work=$(_label "$1" pvtest.work)
}

# Lowest loop slot index not used by any instance on this host, any user
_loop_index() {
	local used i=0
	used=$(docker ps -aq --filter label=pvtest.loopidx \
		| xargs -r docker inspect -f '{{index .Config.Labels "pvtest.loopidx"}}' 2>/dev/null)
	while printf '%s\n' $used | grep -qx "$i"; do i=$((i + 1)); done
	printf '%s' "$i"
}

# Resolve test.json/run.docker.json tarball $1 against json dir $2
_resolve_tarball() {
	local t="$1" jdir="$2" s
	case "$t" in
		/*) [ -f "$t" ] && { printf '%s' "$t"; return 0; } ;;
		*)
			[ -f "$jdir/$t" ] && { printf '%s' "$jdir/$t"; return 0; }
			# test.json paths point at the suite common/tarballs, installed under targets/
			case "$t" in
				*common/tarballs/*)
					for s in local remote; do
						local f="$_pvtest_root/targets/${PVTEST_DEVICE_TYPE:-appengine}/$s/${t##*/}"
						[ -f "$f" ] && { printf '%s' "$f"; return 0; }
					done
					;;
			esac
			;;
	esac
	return 1
}

# Start the detached console follower of instance $1, appending to its console.log
_follow() {
	local name="$1" since
	_unfollow "$name"
	since=$(docker inspect -f '{{.State.StartedAt}}' "$(_ctr "$name")")
	setsid -f sh -c 'echo $$ > "$1/.console.pid"; exec docker logs -f --since "$2" "$3" >> "$1/console.log" 2>&1' \
		_ "$work" "$since" "$(_ctr "$name")" < /dev/null > /dev/null 2>&1
	local i=0
	while [ ! -s "$work/.console.pid" ] && [ "$i" -lt 50 ]; do sleep 0.1; i=$((i + 1)); done
}

_unfollow() {
	[ -f "$work/.console.pid" ] || return 0
	kill "$(cat "$work/.console.pid")" 2>/dev/null || true
	rm -f "$work/.console.pid"
}

# Follow console.log of instance $1 until its container stops (or Ctrl-C)
_tail() {
	local pid
	pid=$(cat "$work/.console.pid" 2>/dev/null)
	tail -n +1 -f ${pid:+--pid="$pid"} "$work/console.log"
}

# Wait up to $3 secs for instance $1 to run revision $2 (any if empty) in DONE
_wait_ready() {
	local name="$1" want="$2" timeout="$3" ctr rev st t=0
	ctr=$(_ctr "$name")
	while [ "$t" -lt "$timeout" ]; do
		if [ "$(_status "$name")" != running ]; then
			pvtest_log ERROR "$name stopped while booting (see $work/console.log)"
			return 1
		fi
		rev=$(docker exec "$ctr" pvcontrol devmeta ls 2>/dev/null \
			| jq -r '.["pantavisor.revision"] // empty' 2>/dev/null | tr -d '\r')
		if [ -n "$rev" ] && { [ -z "$want" ] || [ "$rev" = "$want" ]; }; then
			st=$(docker exec "$ctr" pvcontrol steps show-progress "$rev" 2>/dev/null \
				| jq -r '.status // empty' 2>/dev/null)
			# the seeded revision is DONE from boot, so also wait for its containers
			if [ "$st" = DONE ] && docker exec "$ctr" pvcontrol ls 2>/dev/null \
				| jq -e 'length > 0 and all(.[]; .status == .status_goal)' > /dev/null 2>&1; then
				READY_REV="$rev"
				return 0
			fi
		fi
		sleep 2
		t=$((t + 2))
	done
	pvtest_log ERROR "$name not ready after ${timeout}s (revision='${rev:-<none>}' status='${st:-<none>}')"
	return 1
}

_ready_msg() {
	local name="$1" ip
	ip=$(_ip "$name")
	pvtest_log INFO "$name: ready, revision $READY_REV DONE (ip ${ip:-<none>})"
	pvtest_log INFO "  shell:   $0 exec $name"
	pvtest_log INFO "  console: $0 attach $name"
	pvtest_log INFO "  pvr:     http://${ip:-<ip>}:12368/cgi-bin/pvr"
}

_poweroff() {
	local name="$1" t=0
	[ "$(_status "$name")" = running ] || return 0
	docker exec "$(_ctr "$name")" pvcontrol cmd poweroff "run.docker.sh: stop" > /dev/null 2>&1 || true
	while [ "$(_status "$name")" = running ] && [ "$t" -lt 30 ]; do sleep 1; t=$((t + 1)); done
	[ "$(_status "$name")" = running ] && docker stop --time 5 "$(_ctr "$name")" > /dev/null 2>&1
	return 0
}

# Attached mode: show the console until the instance stops; Ctrl-C powers it off
_attached() {
	local name="$1" want="$2" timeout="$3" usrmeta="$4" tail_pid
	trap 'trap - INT TERM; pvtest_log INFO "stopping $name ..."; _poweroff "$name"; _unfollow "$name"; kill $tail_pid 2>/dev/null; exit 130' INT TERM
	_tail &
	tail_pid=$!
	if _wait_ready "$name" "$want" "$timeout"; then
		_apply_usrmeta "$name" "$usrmeta"
		_ready_msg "$name"
	fi
	wait "$tail_pid"
	trap - INT TERM
	_unfollow "$name"
}

_apply_usrmeta() {
	local name="$1" kv
	for kv in $2; do
		pvtest_log INFO "$name: usrmeta save ${kv%%=*}=${kv#*=}"
		docker exec "$(_ctr "$name")" pvcontrol usrmeta save "${kv%%=*}" "${kv#*=}" > /dev/null \
			|| pvtest_log ERROR "$name: usrmeta save ${kv%%=*} failed"
	done
}

# Bridge the instance gets in the host network: its own name and range, so the
# host's lxcbr0 and its address are left alone
HOSTNET_BRDEV=pvae0
HOSTNET_BRADDRESS4=10.223.0.1

# Print the -e arguments that move pantavisor's bridge off the host's, unless config $1 sets them
_hostnet_env() {
	case " $1 " in *" PV_NET_BRDEV="*) ;; *) printf '%s ' -e PV_NET_BRDEV=$HOSTNET_BRDEV ;; esac
	case " $1 " in *" PV_NET_BRADDRESS4="*) ;; *) printf '%s ' -e PV_NET_BRADDRESS4=$HOSTNET_BRADDRESS4 ;; esac
}

# Create and start the container of instance $1 (revision $2, loop slot $3, nvidia $4, cdi $5,
# network $6 = bridge|host, valgrind $7); reads env_args, ports and CDI_ARGS from the caller
_docker_run() {
	local name="$1" rev="$2" idx="$3" nvidia="$4" cdi="$5" net="$6" valgrind="$7"
	local run_args=("${ports[@]}")
	[ "$nvidia" = true ] || [ -n "$cdi" ] && run_args+=("${CDI_ARGS[@]}")
	if [ "$valgrind" = true ]; then
		mkdir -p "$work/valgrind"
		run_args+=(-v "$work/valgrind":/tmp/valgrind)
	fi
	# docker refuses two --net options, so the bridge one is dropped for host
	local base_args=() a
	for a in "${_AE_DOCKER_ARGS[@]}"; do
		[ "$net" = host ] && [ "${a#--net=}" != "$a" ] && continue
		base_args+=("$a")
	done
	[ "$net" = host ] && base_args+=(--net=host)
	docker run -d \
		--name "$(_ctr "$name")" \
		--label pvtest.user="$USER" \
		--label pvtest.instance="$name" \
		--label pvtest.work="$work" \
		--label pvtest.rev="$rev" \
		--label pvtest.loopidx="$idx" \
		--label pvtest.nvidia="$nvidia" \
		--label pvtest.cdi="${cdi# }" \
		--label pvtest.net="$net" \
		"${base_args[@]}" \
		-v "$work/storage":/var/pantavisor/storage \
		-v "$work/seed":/usr/lib/pantavisor/pvtx.extra.d:ro \
		"${run_args[@]}" \
		-e PV_APPENGINE_INITIAL_REV="$rev" \
		-e VALGRIND="$valgrind" \
		-e PV_LOG_SERVER_OUTPUTS="filetree,stdout_direct" \
		-e PV_LOG_TIMESTAMP="absolute" \
		"${env_args[@]}" \
		-e PV_LOOP_INDEX_BASE=$((_LOOP_BASE0 + idx * 64)) \
		"pantavisor-appengine:$PVTEST_IMAGE_TAG" \
			/usr/bin/pv-appengine > /dev/null
}

cmd_up() {
	local json= name= detach=false timeout=300 valgrind=false hub_url= hub_explicit=false
	local cli_env="" nvidia=false ports=() cdi="" net=bridge

	if [ -n "$1" ] && [ "${1#-}" = "$1" ]; then
		json="$1"
		shift
	fi
	while [ $# -gt 0 ]; do
		case "$1" in
			-d|--detach) detach=true; shift ;;
			-N|--name) name="$2"; shift 2 ;;
			-w|--work) work="$2"; shift 2 ;;
			-e) cli_env="$cli_env $2"; shift 2 ;;
			-p) ports+=(-p "$2"); shift 2 ;;
			--host-net) net=host; shift ;;
			--nvidia) nvidia=true; shift ;;
			-c|--cdi)
				case "$2" in *=*) ;; *) set -- "$1" "$2=all" "${@:3}" ;; esac
				if [ ! -f "${2%=*}" ]; then
					pvtest_log ERROR "CDI spec '${2%=*}' not found"
					exit 1
				fi
				cdi="$cdi $(realpath "${2%=*}")=${2##*=}"
				shift 2
				;;
			-t|--timeout) timeout="$2"; shift 2 ;;
			-V|--valgrind) valgrind=true; shift ;;
			--hub) hub_url="$2"; hub_explicit=true; shift 2 ;;
			*)
				pvtest_log ERROR "Unknown argument: $1"
				usage
				exit 1
				;;
		esac
	done

	if [ -z "$json" ] || [ ! -f "$json" ]; then
		pvtest_log ERROR "up needs an existing setup json (got '${json:-<none>}')"
		usage
		exit 1
	fi
	local spec
	spec=$(jq -r '."#spec" // empty' "$json" 2>/dev/null) || {
		pvtest_log ERROR "'$json' is not valid JSON"
		exit 1
	}
	case "$spec" in
		pv-appengine@1|pv-test@1) ;;
		*)
			pvtest_log ERROR "'$json': unsupported #spec '${spec:-<none>}' (expected pv-appengine@1 or pv-test@1)"
			exit 1
			;;
	esac
	if [ "$(jq -r '.setup."self-claim" // "false"' "$json")" = "true" ]; then
		pvtest_log ERROR "'$json': self-claim=true is not supported by run.docker.sh"
		exit 1
	fi
	case "$timeout" in ""|*[!0-9]*) pvtest_log ERROR "-t needs seconds"; exit 1 ;; esac
	if [ "$net" = host ] && [ ${#ports[@]} -gt 0 ]; then
		pvtest_log ERROR "-p cannot be used with --host-net: container ports are the host's own"
		exit 1
	fi

	local jdir
	jdir=$(cd "$(dirname "$json")" && pwd)
	if [ -z "$name" ]; then
		name=$(basename "$json" .json)
		# a test.json is named after its test
		[ "$name" = test ] && name=$(basename "$jdir")
	fi
	case "$name" in
		""|*[!A-Za-z0-9_.-]*)
			pvtest_log ERROR "invalid instance name '$name' (letters, digits, '_', '.', '-')"
			exit 1
			;;
	esac
	local PVTEST_LOG_TAG="$name"
	if [ -n "$(_status "$name")" ]; then
		pvtest_log ERROR "instance '$name' exists; use 'start $name' or 'down $name'"
		exit 1
	fi
	[ -n "$work" ] || work="$PVTEST_INSTANCES_DIR/$name"
	if [ -e "$work" ] && [ -n "$(ls -A "$work" 2>/dev/null)" ]; then
		pvtest_log ERROR "workdir '$work' is not empty; remove it or pass another -w"
		exit 1
	fi
	mkdir -p "$work/storage" "$work/seed" || exit 1
	work=$(cd "$work" && pwd)
	cp "$json" "$work/setup.json"

	local t src n=0
	while IFS= read -r t; do
		[ -n "$t" ] || continue
		if ! src=$(_resolve_tarball "$t" "$jdir"); then
			pvtest_log ERROR "tarball '$t' not found (relative to $jdir)"
			rm -rf "$work"
			exit 1
		fi
		cp "$src" "$(printf '%s/%02d-%s' "$work/seed" "$n" "${src##*/}")" || exit 1
		n=$((n + 1))
	done < <(jq -r '.setup.containers.tarballs[]? // empty' "$json")

	_resolve_hub_url "$hub_url" || exit 1
	local cfg usrmeta
	cfg=$(pvtest_cfg_with_hub "$(pvtest_json_cfg "$json") $cli_env" "$PVTEST_HUB_URL")
	if [ "$hub_explicit" = true ] && [ "${cfg#*PH_CREDS_HOST=}" = "$cfg" ]; then
		cfg="$cfg $(pvtest_hub_cfg "$PVTEST_HUB_URL")"
	fi
	usrmeta=$(jq -r '.setup.config.usrmeta // ""' "$json")

	local rev="locals/$(printf '%s' "$name" | tr '.-' '__')"
	local env_args=() kv conf=
	for kv in $cfg; do
		case "$kv" in
		conf:*) conf="${conf:+$conf;}${kv#conf:}" ;;
		*) env_args+=(-e "$kv") ;;
		esac
	done
	[ -z "$conf" ] || env_args+=(-e "PV_APPENGINE_CONFIG=$conf")
	[ "$net" = host ] && env_args+=($(_hostnet_env "$cfg"))
	if [ "$nvidia" = true ] || [ -n "$cdi" ]; then
		_cdi_prepare "$cdi" "$nvidia" || { rm -rf "$work"; exit 1; }
	fi

	[ "$net" = host ] || setup_network0 || exit 1

	# Serialize loop index picking against concurrent 'up'
	local lock_fd idx
	exec {lock_fd}>/tmp/pv_appengine.instance.lock || exit 1
	flock "$lock_fd"
	idx=$(_loop_index)

	pvtest_log INFO "booting $name (revision $rev, $n tarball(s), net $net, cfg=[${cfg:-<none>}])"
	if ! _docker_run "$name" "$rev" "$idx" "$nvidia" "$cdi" "$net" "$valgrind"; then
		exec {lock_fd}>&-
		pvtest_log ERROR "docker run failed for $name"
		exit 1
	fi
	exec {lock_fd}>&-

	: > "$work/console.log"
	_follow "$name"

	if [ "$detach" = false ]; then
		_attached "$name" "$rev" "$timeout" "$usrmeta"
		return 0
	fi
	_wait_ready "$name" "$rev" "$timeout" || {
		pvtest_log ERROR "$name left running for inspection; '$0 down $name' to remove"
		exit 1
	}
	_apply_usrmeta "$name" "$usrmeta"
	_ready_msg "$name"
}

cmd_start() {
	local name="$1" detach=false timeout=300
	shift
	while [ $# -gt 0 ]; do
		case "$1" in
			-d|--detach) detach=true; shift ;;
			-t|--timeout) timeout="$2"; shift 2 ;;
			*) pvtest_log ERROR "Unknown argument: $1"; usage; exit 1 ;;
		esac
	done
	_need_instance "$name"
	local PVTEST_LOG_TAG="$name"
	if [ "$(_status "$name")" = running ]; then
		pvtest_log ERROR "$name is already running"
		exit 1
	fi
	[ "$(_label "$name" pvtest.net)" = host ] || setup_network0 || exit 1
	# follow host driver and spec changes; device nodes stay as created
	local nvidia cdi
	nvidia=$(_label "$name" pvtest.nvidia)
	cdi=$(_label "$name" pvtest.cdi)
	if [ "$nvidia" = true ] || [ -n "$cdi" ]; then
		_cdi_prepare "$cdi" "$nvidia" || exit 1
	fi
	docker start "$(_ctr "$name")" > /dev/null || exit 1
	_follow "$name"
	if [ "$detach" = false ]; then
		_attached "$name" "" "$timeout" ""
		return 0
	fi
	_wait_ready "$name" "" "$timeout" || exit 1
	_ready_msg "$name"
}

# Recreate instance $1 on the host network or the bridge, on the same storage
cmd_set_net() {
	local name="$1" net="$2" detach=false timeout=300 ports=()
	shift 2 2>/dev/null
	while [ $# -gt 0 ]; do
		case "$1" in
			-d|--detach) detach=true; shift ;;
			-t|--timeout) timeout="$2"; shift 2 ;;
			-p) ports+=(-p "$2"); shift 2 ;;
			*) pvtest_log ERROR "Unknown argument: $1"; usage; exit 1 ;;
		esac
	done
	_need_instance "$name"
	local PVTEST_LOG_TAG="$name"
	case "$net" in host|bridge) ;; *) pvtest_log ERROR "set-net needs host or bridge"; usage; exit 1 ;; esac
	if [ "$net" = host ] && [ ${#ports[@]} -gt 0 ]; then
		pvtest_log ERROR "-p cannot be used with host: container ports are the host's own"
		exit 1
	fi
	local cur
	cur=$(_label "$name" pvtest.net)
	if [ "${cur:-bridge}" = "$net" ]; then
		pvtest_log INFO "$name is already on the $net network"
		return 0
	fi
	if [ ! -d "$work/storage" ]; then
		pvtest_log ERROR "$name: no storage at '$work/storage', refusing to recreate"
		exit 1
	fi
	# carry over the boot config: the container env without what the image sets itself
	local env_args=() kv rev idx nvidia cdi valgrind=false
	while IFS= read -r kv; do
		[ -n "$kv" ] || continue
		case "$kv" in
			PV_APPENGINE_INITIAL_REV=*|VALGRIND=*|PV_LOG_SERVER_OUTPUTS=*|PV_LOG_TIMESTAMP=*|PV_LOOP_INDEX_BASE=*)
				[ "$kv" = VALGRIND=true ] && valgrind=true
				continue ;;
			PV_NET_BRDEV=$HOSTNET_BRDEV|PV_NET_BRADDRESS4=$HOSTNET_BRADDRESS4) continue ;;
		esac
		env_args+=(-e "$kv")
	done < <(comm -23 \
		<(docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$(_ctr "$name")" | sort) \
		<(docker image inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "pantavisor-appengine:$PVTEST_IMAGE_TAG" | sort))
	[ "$net" = host ] && env_args+=($(_hostnet_env "${env_args[*]}"))
	rev=$(_label "$name" pvtest.rev)
	idx=$(_label "$name" pvtest.loopidx)
	nvidia=$(_label "$name" pvtest.nvidia)
	cdi=$(_label "$name" pvtest.cdi)
	if [ "$nvidia" = true ] || [ -n "$cdi" ]; then
		_cdi_prepare "$cdi" "$nvidia" || exit 1
	fi
	[ "$net" = host ] || setup_network0 || exit 1

	_poweroff "$name"
	_unfollow "$name"
	pvtest_log INFO "recreating $name on the $net network, storage kept at $work/storage"
	# keep the old container until the new one runs, so a failed run can go back to it
	local old
	old="$(_ctr "$name")-old"
	docker rm -f "$old" > /dev/null 2>&1
	docker rename "$(_ctr "$name")" "$old" || exit 1
	if ! _docker_run "$name" "$rev" "$idx" "$nvidia" "$cdi" "$net" "$valgrind"; then
		pvtest_log ERROR "docker run failed for $name; starting the old container again"
		docker rm -f "$(_ctr "$name")" > /dev/null 2>&1
		docker rename "$old" "$(_ctr "$name")" && docker start "$(_ctr "$name")" > /dev/null
		_follow "$name"
		exit 1
	fi
	docker rm -f "$old" > /dev/null
	_follow "$name"
	if [ "$detach" = false ]; then
		_attached "$name" "" "$timeout" ""
		return 0
	fi
	_wait_ready "$name" "" "$timeout" || exit 1
	_ready_msg "$name"
}

cmd_stop() {
	_need_instance "$1"
	local PVTEST_LOG_TAG="$1"
	_poweroff "$1"
	_unfollow "$1"
	pvtest_log INFO "$1: $(_status "$1")"
}

cmd_down() {
	_need_instance "$1"
	local PVTEST_LOG_TAG="$1"
	_poweroff "$1"
	_unfollow "$1"
	docker rm -f "$(_ctr "$1")" > /dev/null
	# storage is written as root from inside the container
	if [ -n "$work" ] && [ -f "$work/setup.json" ]; then
		docker run --rm -v "$work":/work "pantavisor-appengine:$PVTEST_IMAGE_TAG" \
			-c "rm -rf /work/storage /work/valgrind" > /dev/null 2>&1
		rm -rf "$work"
	fi
	pvtest_log INFO "$1: removed"
}

cmd_attach() {
	_need_instance "$1"
	if [ "$(_status "$1")" != running ]; then
		pvtest_log ERROR "$1 is not running (status: $(_status "$1"))"
		exit 1
	fi
	# a host reboot or kill can lose the follower
	if ! kill -0 "$(cat "$work/.console.pid" 2>/dev/null)" 2>/dev/null; then
		_follow "$1"
	fi
	trap 'exit 0' INT
	_tail
}

cmd_exec() {
	local name="$1"
	shift
	_need_instance "$name"
	local tty=()
	[ -t 0 ] && [ -t 1 ] && tty=(-t)
	[ $# -gt 0 ] || set -- bash
	exec docker exec -i "${tty[@]}" "$(_ctr "$name")" "$@"
}

cmd_logs() {
	_need_instance "$1"
	cat "$work/console.log"
}

cmd_ls() {
	local cid
	printf '%-20s %-10s %-24s %-15s %s\n' NAME STATUS REVISION IP WORKDIR
	docker ps -aq --filter label=pvtest.user="$USER" --filter label=pvtest.instance \
		| while IFS= read -r cid; do
			docker inspect -f '{{index .Config.Labels "pvtest.instance"}} {{.State.Status}} {{index .Config.Labels "pvtest.rev"}} {{if not .State.Running}}-{{else if eq (index .Config.Labels "pvtest.net") "host"}}host{{else}}{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}{{end}} {{index .Config.Labels "pvtest.work"}}' "$cid"
		done | sort | while read -r n s r i w; do
			printf '%-20s %-10s %-24s %-15s %s\n' "$n" "$s" "$r" "$i" "$w"
		done
}

verbose="false"
work=

while [ $# -gt 0 ]; do
	case "$1" in
		-h|--help) usage; exit 0 ;;
		-v|--verbose) set -x; verbose="true"; shift ;;
		*) break ;;
	esac
done

if [ $# -eq 0 ]; then
	pvtest_log ERROR "Missing command"
	usage
	exit 1
fi

command="$1"
shift

case "$command" in
	install-deps) install_deps appengine ;;
	install-docker) install_docker appengine ;;
	up) cmd_up "$@" ;;
	start) cmd_start "$@" ;;
	set-net) cmd_set_net "$@" ;;
	stop) cmd_stop "$1" ;;
	down) cmd_down "$1" ;;
	attach) cmd_attach "$1" ;;
	exec) cmd_exec "$@" ;;
	logs) cmd_logs "$1" ;;
	ls) cmd_ls ;;
	*)
		pvtest_log ERROR "Unknown command: $command"
		usage
		exit 1
		;;
esac

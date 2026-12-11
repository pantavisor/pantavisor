/*
 * Copyright (c) 2017-2025 Pantacor Ltd.
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <fcntl.h>
#include <string.h>
#include <dirent.h>
#include <ctype.h>
#include <netdb.h>
#include <errno.h>

#include <sys/types.h>
#include <sys/wait.h>
#include <sys/reboot.h>
#include <sys/resource.h>

#include <linux/limits.h>
#include <mbedtls/version.h>
#if MBEDTLS_VERSION_MAJOR >= 3 &&                                              \
	(defined(MBEDTLS_PSA_CRYPTO_C) || defined(MBEDTLS_PSA_CRYPTO_CLIENT))
#include <psa/crypto.h>
#endif

#include "pantavisor.h"
#include "loop.h"
#include "platforms.h"
#include "volumes.h"
#include "disk/disk.h"
#include "bootloader.h"
#include "ctrl/ctrl_cmd.h"
#include "ctrl/ctrl.h"
#include "version.h"
#include "wdt.h"
#include "power/wakelock.h"
#include "network.h"
#include "blkid.h"
#include "init.h"
#include "state.h"
#include "storage.h"
#include "metadata.h"
#include "signature.h"
#include "paths.h"
#include "logserver/logserver.h"
#include "mount.h"
#include "debug.h"
#include "cgroup.h"
#include "buffer.h"
#include "daemons.h"

#include "event/event.h"
#include "event/event_periodic.h"
#include "event/event_rest.h"
#include "event/event_socket.h"

#include "pantahub/pantahub.h"
#include "pantahub/pantahub_proto.h"

#include "parser/parser.h"
#include "ipam.h"

#include "utils/timer.h"
#include "utils/fs.h"
#include "utils/str.h"
#include "utils/tsh.h"

#define MODULE_NAME "controller"
#define pv_log(level, msg, ...)                                                \
	vlog(MODULE_NAME, level, "(%s:%d) " msg, __FUNCTION__, __LINE__,       \
	     ##__VA_ARGS__)
#include "log.h"

#define WAIT_INTERVAL 2
#define BLOCK_INTERVAL 1
#define CMDLINE_OFFSET 7

char pv_user_agent[4096];

static struct pantavisor *global_pv;

struct pantavisor *pv_get_instance()
{
	return global_pv;
}

static struct timer timer_rollback_remote;
static struct timer timer_wait_delay;
static struct timer timer_commit;
// the commit countdown is logged at INFO once per timer start
static bool commit_countdown_logged;

static const int PV_WAIT_PERIOD = 1;

typedef enum {
	PV_STATE_INIT,
	PV_STATE_RUN,
	PV_STATE_WAIT,
	PV_STATE_COMMAND,
	PV_STATE_ROLLBACK,
	PV_STATE_REBOOT,
	PV_STATE_POWEROFF,
	PV_STATE_BLOCK_REBOOT,
	PV_STATE_ERROR,
	PV_STATE_EXIT,
	MAX_STATES
} pv_state_t;

static const char *pv_state_string(pv_state_t st)
{
	switch (st) {
	case PV_STATE_INIT:
		return "STATE_INIT";
	case PV_STATE_RUN:
		return "STATE_RUN";
	case PV_STATE_WAIT:
		return "STATE_WAIT";
	case PV_STATE_COMMAND:
		return "STATE_COMMAND";
	case PV_STATE_ROLLBACK:
		return "STATE_ROLLBACK";
	case PV_STATE_REBOOT:
		return "STATE_REBOOT";
	case PV_STATE_POWEROFF:
		return "STATE_POWEROFF";
	case PV_STATE_BLOCK_REBOOT:
		return "STATE_BLOCK_REBOOT";
	case PV_STATE_ERROR:
		return "STATE_ERROR";
	case PV_STATE_EXIT:
		return "STATE_EXIT";
	default:
		return "STATE_UNKNOWN";
	}

	return "STATE_UNKNOWN";
}

typedef pv_state_t pv_state_func_t(struct pantavisor *pv);

static bool pv_wait_delay_timedout()
{
	struct timer_state tstate = timer_current_state(&timer_wait_delay);
	// first, we check if timed out
	if (!tstate.fin)
		return false;

	// then, we set 1 sec for next wait cycle
	timer_start(&timer_wait_delay, PV_WAIT_PERIOD, 0, RELATIV_TIMER);

	return true;
}

static pv_state_t _pv_init(struct pantavisor *pv)
{
	pv_log(DEBUG, "%s():%d", __func__, __LINE__);

	pv_debug_start();

	if (pv_do_execute_init())
		return PV_STATE_EXIT;

	return PV_STATE_RUN;
}

static pv_state_t _pv_run(struct pantavisor *pv)
{
	pv_log(DEBUG, "%s():%d", __func__, __LINE__);
	pv_state_t next_state = PV_STATE_ROLLBACK;
	char *json = NULL;

	// Initialize IPAM subsystem
	pv_ipam_init();

	// resume update if we are booting up to test a new revision
	if (pv_update_resume(pv_pantahub_queue_progress)) {
		pv_log(ERROR, "update could not be resumed");
		goto out;
	}

	if (pv_update_get_state()) {
		// for non-reboot updates...
		pv_logserver_transition(pv_update_get_rev());

		pv_log(INFO, "transitioning...");

		pv_state_transition(pv_update_get_state(), pv->state);
	} else {
		// after a reboot...
		json = pv_storage_get_state_json(pv_bootloader_get_rev());
		if (!json) {
			pv_log(ERROR,
			       "get_state_json returned NULL for rev '%s'",
			       pv_bootloader_get_rev());
			pv_update_set_error_no_state_json();
			goto out;
		}
		sign_state_res_t sres;
		sres = pv_signature_verify(json);
		if (sres != SIGN_STATE_OK) {
			pv_log(ERROR,
			       "state signature verification went wrong");
			pv_update_set_error_signature(
				pv_signature_sign_state_str(sres));
			goto out;
		}
		pv->state = pv_parser_get_state(json, pv_bootloader_get_rev());
		if (!pv->state) {
			pv_log(ERROR, "state could not be loaded");
			goto out;
		}
	}

	if (!pv->state) {
		pv_log(ERROR, "current state not loaded");
		goto out;
	}

	// set current log and trail links
	pv_storage_set_active(pv);

	if (!pv_state_validate_checksum(pv->state)) {
		pv_log(ERROR, "state objects validation went wrong");
		pv_update_set_error_checksum();
		goto out;
	}

	pv_update_set_factory();

	pv_state_load_done(pv->state);

	// Setup IPAM network bridges (must happen after state parsing)
	pv_ipam_setup_bridges();

	// Reserve static IPs baked into each container's backend config so
	// IPAM's dynamic allocator doesn't hand them to someone else. Runs
	// after bridge+pool setup so the lookups find the right subnet.
	pv_platforms_reserve_static_ips(pv->state);

	// once state is verified, we can load credentials, in case they are stored in a volume
	if (!pv_update_get_state()) {
		// mount bsp volumes
		if (pv_state_start(pv->state)) {
			pv_log(ERROR, "error starting state");
			goto out;
		}

		if (pv_pantahub_start()) {
			pv_log(ERROR, "pantahub client could not be started");
			goto out;
		}
	}
	// load configuration that lives in revision
	pv_config_load_update(pv->state->rev, pv->state->bsp.config);

	// PV_POWER_MODE may live in a config level loaded only now (e.g.
	// pantahub.config on /storage); apply it so managed mode can start
	pv_wakelock_apply_config();

	// reload remote bool after non reboot updates, when we don't load config again
	pv->remote_mode = pv_config_get_bool(PV_CONTROL_REMOTE);
	pv->loading_objects = false;

	// we know if we are in local if the running revision has the local format
	if (pv_storage_is_revision_local(pv->state->rev)) {
		pv_log(INFO, "running local revision %s", pv->state->rev);
		pv->remote_mode = pv_is_remote_forced_on_local(pv->state->rev);
		if (pv->remote_mode)
			pv_log(DEBUG, "remote mode forced on local revision");
	}

	if (!pv->remote_mode)
		pv_log(INFO,
		       "running in local mode. Will not consume new updates from Pantahub");

	pv_logserver_reconfigure();

	if (!pv_update_get_state()) {
		if (pv_metadata_init()) {
			pv_log(ERROR, "metadata mount failed");
			goto out;
		}
	}

	// the devmode inlays depend on PV_DEVMODE_ALLOWED (pantavisor.config or OEM)
	pv_volumes_add_devmode(pv->state);

	// trail .pvr/ initialization
	pv_storage_init_trail_pvr();

	// meta data initialization, also to be uploaded as soon as possible when connected
	pv_metadata_init_devmeta(pv);

	timer_start(&timer_commit, pv_config_get_int(PV_UPDATER_COMMIT_DELAY),
		    0, RELATIV_TIMER);
	timer_start(&timer_rollback_remote,
		    pv_config_get_int(PH_UPDATER_NETWORK_TIMEOUT), 0,
		    RELATIV_TIMER);
	timer_start(&timer_wait_delay, PV_WAIT_PERIOD, 0, RELATIV_TIMER);

	if (pv_config_get_wdt_mode() <= WDT_STARTUP)
		pv_wdt_stop();

	next_state = PV_STATE_WAIT;
out:
	if (json)
		free(json);

	return next_state;
}

static pv_state_t pv_wait_update()
{
	struct pantavisor *pv = pv_get_instance();
	plat_goal_state_t goal_state;

	if (pv_update_is_inprogress()) {
		goal_state = pv_state_check_goals(pv->state);

		switch (goal_state) {
		case PLAT_GOAL_UNACHIEVED:
			return PV_STATE_WAIT;
		case PLAT_GOAL_ACHIEVED:
			timer_start(&timer_commit,
				    pv_config_get_int(PV_UPDATER_COMMIT_DELAY),
				    0, RELATIV_TIMER);
			commit_countdown_logged = false;
			// progress update state to testing
			pv_update_set_testing();
			break;
		case PLAT_GOAL_TIMEDOUT:
			pv_log(ERROR,
			       "timed out before all goals were met. Rolling back...");
			pv_update_set_error_goal();
			return PV_STATE_ROLLBACK;
		default:
			pv_log(ERROR,
			       "could not check groups goals. Rolling back...");
			return PV_STATE_ROLLBACK;
		}
	}
	if (pv_update_is_testing()) {
		// progress if possible the state of testing update
		struct timer_state tstate = timer_current_state(&timer_commit);
		if (!tstate.fin) {
			if (!commit_countdown_logged) {
				pv_log(INFO,
				       "committing new update in %jd seconds",
				       (intmax_t)tstate.sec);
				commit_countdown_logged = true;
			} else {
				pv_log(DEBUG,
				       "committing new update in %jd seconds",
				       (intmax_t)tstate.sec);
			}
			return PV_STATE_WAIT;
		}

		/* commit timer expired — hold commit until all containers
		 * have become stable. A container that exhausts max_retries
		 * during TESTING already triggers ret=-1 in pv_state_run,
		 * which falls through to the rollback path above.
		 */
		if (pv_state_is_stability_pending(pv->state)) {
			pv_update_set_stability_wait();
			return PV_STATE_WAIT;
		}

		pv_update_set_final();
	}

	return PV_STATE_WAIT;
}

bool pv_is_remote_forced_on_local(const char *rev)
{
	return pv_config_get_bool(PV_CONTROL_REMOTE_ALWAYS) ||
	       (pv_config_get_bool(PV_CONTROL_REMOTE) &&
		!strcmp(rev, IDENTITY_RESET_LOCAL_REV));
}

void pv_reset_identity()
{
	struct pantavisor *pv = pv_get_instance();
	if (!pv)
		return;

	pv_storage_gc_run();
	pv_config_set_creds_prn("");
	pv_config_set_creds_secret("");
	// pantahub.config
	if (pv_config_save_creds())
		pv_log(WARN, "could not remove credentials from disk");
	pv->unclaimed = true;
	// unclaimed.config
	if (pv_config_save_creds())
		pv_log(WARN,
		       "could not remove unclaimed credentials from disk");
	pv_pantahub_stop();
	pv_metadata_add_devmeta(DEVMETA_KEY_PH_CLAIMED, "0");
	// restart from init so the client registers again
	if (pv->remote_mode)
		pv_pantahub_start();
}

void pv_reset_identity_transition()
{
	struct pantavisor *pv = pv_get_instance();
	if (!pv)
		return;

	if (pv_storage_copy_rev(pv->state->rev, IDENTITY_RESET_LOCAL_REV) < 0) {
		pv_log(ERROR, "cannot install revision %s",
		       IDENTITY_RESET_LOCAL_REV);
		return;
	}

	pv_update_run(IDENTITY_RESET_LOCAL_REV);
	if (pv->update && !pv_update_is_final()) {
		pv_issue_reboot();
		pv_wake_state_machine();
	}
}

static pv_state_t pv_wait_network(struct pantavisor *pv)
{
	struct timer_state tstate;

	// we don't want to rollback local revisions because of failing Hub comms
	// which could happen when remote mode is forced on them
	if (pv_update_is_local() || pv_update_is_devmode())
		goto out;

	if (pv_update_is_inprogress() && !pv_pantahub_is_reporting()) {
		tstate = timer_current_state(&timer_rollback_remote);
		if (tstate.fin) {
			pv_log(ERROR,
			       "timed out before getting any response from cloud. Rolling back...");
			pv_update_set_error_hub_reach();
			return PV_STATE_ROLLBACK;
		}
		pv_log(WARN, "no connection. Will rollback in %jd seconds",
		       (intmax_t)tstate.sec);
		// in this case, we skip testing till getting comms or rollback
		return PV_STATE_WAIT;
	} else if (pv_update_is_testing() && pv_pantahub_got_any_failure()) {
		pv_log(ERROR,
		       "connection with cloud not stable during testing, Rolling back...");
		pv_update_set_error_hub_unstable();
		return PV_STATE_ROLLBACK;
	}

out:
	// process ongoing updates, if any
	return pv_wait_update();
}

static pv_state_t state = PV_STATE_INIT;

static struct pv_event_periodic heartbeat_timer;
static uint64_t heartbeat_start_sec;

static void _heartbeat_cb(evutil_socket_t fd, short events, void *arg)
{
	struct pantavisor *pv = pv_get_instance();
	int started = 0, total = 0;
	struct pv_platform *p, *tmp;
	uint64_t up;

	if (!pv || !pv->state)
		return;

	dl_list_for_each_safe(p, tmp, &pv->state->platforms, struct pv_platform,
			      list)
	{
		total++;
		if (pv_platform_is_started(p) || pv_platform_is_ready(p))
			started++;
	}

	up = timer_get_current_time_sec(BOOT_TIMER) - heartbeat_start_sec;
	pv_log(INFO,
	       "alive: revision %s, state %s, hub %s, %d/%d containers started, running for %ldh%02ldm",
	       pv->state->rev, pv_state_string(state) + strlen("STATE_"),
	       pv_pantahub_status_string(), started, total, (long)(up / 3600),
	       (long)(up % 3600 / 60));
}

// no-op while the interval is unchanged, so it can run on every WAIT tick
static void _refresh_heartbeat(void)
{
	pv_event_periodic_set(&heartbeat_timer,
			      pv_config_get_int(PV_LOG_HEARTBEAT_INTERVAL),
			      _heartbeat_cb);
}

static pv_state_t _pv_wait(struct pantavisor *pv)
{
	struct timer t;
	struct timer_state tstate;
	pv_state_t next_state = PV_STATE_WAIT;

	_refresh_heartbeat();

	// check if any platform has exited and we need to tear down
	if (pv_state_run(pv->state)) {
		pv_log(ERROR,
		       "a platform did not work as expected. Tearing down...");
		if (pv_update_is_inprogress() || pv_update_is_testing()) {
			pv_update_set_error_platform();
			next_state = PV_STATE_ROLLBACK;
		} else
			next_state = PV_STATE_REBOOT;
		goto out;
	}

	if (pv->remote_mode) {
		pv_metadata_add_devmeta(DEVMETA_KEY_PV_MODE, "remote");
		timer_start(&t, 5, 0, RELATIV_TIMER);
		// with this wait, we make sure we have not consecutively executed network stuff
		// twice in less than the configured interval
		if (pv_wait_delay_timedout()) {
			if (pv->unclaimed) {
				// drive the update FSM too: claim is gated on
				// running a DONE rev, so an unclaimed device that
				// boots into a try revision (e.g. a local upgrade
				// installed before claim under
				// PV_CONTROL_REMOTE_ALWAYS=1) would otherwise
				// deadlock — claim refuses while INPROGRESS, and
				// pv_wait_update() never runs from this branch.
				next_state = pv_wait_update();
			} else {
				// rest of network wait stuff: connectivity check. update management,
				// meta data uppload, ph logger push start...
				next_state = pv_wait_network(pv);
			}
		}
		tstate = timer_current_state(&t);
		if (tstate.fin)
			pv_log(DEBUG,
			       "network operations are taking %jd seconds!",
			       (intmax_t)(5 + tstate.sec));
	} else {
		pv_metadata_add_devmeta(DEVMETA_KEY_PV_MODE, "local");
		pv_pantahub_stop();
		// process ongoing updates, if any
		next_state = pv_wait_update();
	}

	if (next_state != PV_STATE_WAIT)
		goto out;

	// update network info in devmeta
	pv_network_update_meta(pv);

	// check state of debug tools
	pv_debug_check_ssh_running();

	// check if we need to run garbage collector
	pv_storage_gc_run_threshold();

	if (pv->cmd)
		next_state = PV_STATE_COMMAND;

out:
	return next_state;
}

static pv_state_t _pv_command(struct pantavisor *pv)
{
	struct pv_ctrl_cmd *cmd = pv->cmd;
	pv_state_t next_state = PV_STATE_WAIT;
	char *rev;

	if (!cmd)
		return PV_STATE_WAIT;

	switch (cmd->op) {
	case CMD_UPDATE_METADATA:
		if (pv->remote_mode) {
			pv_log(DEBUG,
			       "metadata command with payload '%s' received. Parsing metadata...",
			       cmd->payload);
			pv_metadata_parse_devmeta(cmd->payload);
		}
		break;
	case CMD_REBOOT_DEVICE:
		if (pv->update) {
			pv_log(WARN,
			       "ignoring reboot command because an update is in progress");
			goto out;
		}

		pv_log(DEBUG,
		       "reboot command with message '%s' received. Rebooting...",
		       cmd->payload);
		// a requested reboot stays in devmode; resets still fall back
		if (pv_update_devmode_reboot())
			pv_issue_reboot();
		break;
	case CMD_POWEROFF_DEVICE:
		if (pv->update) {
			pv_log(WARN,
			       "ignoring poweroff command because an update is in progress");
			goto out;
		}

		pv_log(DEBUG,
		       "poweroff command with message '%s' received. Powering off...",
		       cmd->payload);
		pv_issue_poweroff();
		break;
	case CMD_LOCAL_RUN:
		if (pv->update) {
			pv_log(WARN,
			       "ignoring install local command because an update is in progress");
			goto out;
		}

		if (pv_storage_is_revision_devmode(cmd->payload) &&
		    !pv_config_get_bool(PV_DEVMODE_ALLOWED)) {
			pv_log(WARN, "ignoring %s: devmode is disabled",
			       cmd->payload);
			goto out;
		}

		pv_log(DEBUG, "install local received. Processing %s json...",
		       cmd->payload);

		pv_update_run(cmd->payload);
		break;
	case CMD_LOCAL_RUN_COMMIT:
		if (pv->update) {
			pv_log(WARN,
			       "ignoring local run commit command because an update is in progress");
			goto out;
		}

		pv_log(DEBUG,
		       "install run commit received. Processing %s json...",
		       cmd->payload);
		pv_update_run(cmd->payload);
		pv_issue_reboot();
		break;
	case CMD_MAKE_FACTORY:
		if (!pv->unclaimed) {
			pv_log(WARN,
			       "ignoring make factory command because device is already claimed");
			goto out;
		}

		if (pv->update) {
			pv_log(WARN,
			       "ignoring make factory command because an update is in progress");
			goto out;
		}

		if (strlen(cmd->payload) > 0)
			rev = cmd->payload;
		else
			rev = pv->state->rev;

		pv_log(DEBUG,
		       "make factory received. Transferring revision %s to remote revision 0",
		       rev);
		if (pv_storage_update_factory(rev) < 0) {
			pv_log(ERROR, "cannot update factory revision");
			goto out;
		}

		pv_log(INFO, "revision 0 updated. Progressing to revision 0");

		pv_update_run("0");
		break;
	case CMD_RUN_GC:
		pv_log(DEBUG, "run garbage collector received. Running...");
		pv_storage_gc_run();
		break;
	case CMD_ENABLE_SSH:
		pv_log(DEBUG, "enable SSH command received");
		pv_config_override_value("debug.ssh", "1");
		break;
	case CMD_DISABLE_SSH:
		pv_log(DEBUG, "disable SSH command received");
		pv_config_override_value("debug.ssh", "0");
		break;
	case CMD_GO_REMOTE:
		pv_log(DEBUG, "go remote command received");
		if (!pv_config_get_bool(PV_CONTROL_REMOTE)) {
			pv_log(WARN, "remote mode is disabled by config");
			goto out;
		}
		pv->remote_mode = true;
		pv_metadata_add_devmeta(DEVMETA_KEY_PV_MODE, "remote");
		pv_pantahub_start();
		break;
	case CMD_RESET_IDENTITY:
		if (pv->unclaimed) {
			pv_log(WARN,
			       "ignoring reset identity command because device is unclaimed");
			goto out;
		}

		if (!pv_config_get_bool(PV_CONTROL_REMOTE)) {
			pv_log(WARN,
			       "ignoring reset identity command because remote mode is disabled by config");
			goto out;
		}

		if (pv->update) {
			pv_log(WARN,
			       "ignoring reset identity command because an update is in progress");
			goto out;
		}

		if (!pv_storage_is_revision_local(pv->state->rev)) {
			pv_log(WARN,
			       "ignoring reset identity command because current revision is not local");
			goto out;
		}

		if (!pv_state_is_done(pv->state)) {
			pv_log(WARN,
			       "ignoring reset identity command because current revision is not DONE");
			goto out;
		}

		pv_log(DEBUG,
		       "reset identity command received. Removing credentials...");
		pv_reset_identity();
		break;
	case CMD_DEFER_REBOOT:
		if (!pv_config_get_bool(PV_DEBUG_SHELL)) {
			pv_log(WARN,
			       "defer reboot command received but debug shell is not active");
			goto out;
		}
		if (strlen(cmd->payload) == 0)
			goto out;

		pv_log(DEBUG, "defer reboot command received, new timeout '%s'",
		       cmd->payload);

		pv_debug_defer_reboot_shell(cmd->payload);
		break;
	default:
		pv_log(WARN, "unknown command received. Ignoring...");
	}
out:
	// free processing command so we can take further ones
	pv_ctrl_cmd_free(pv->cmd);
	pv->cmd = NULL;
	return next_state;
}

static pv_state_t _pv_rollback(struct pantavisor *pv)
{
	pv_log(DEBUG, "%s():%d", __func__, __LINE__);

	/*
	 * Do NOT clear pv_try here. We are about to reboot into the
	 * previous (good) revision, which needs pv_try to still be set
	 * so it can detect that a rollback happened, do its cleanup
	 * (report to cloud, etc.), and only then clear pv_try itself.
	 */

	if (pv->state && !strncmp(pv->state->rev, "0", sizeof("0"))) {
		pv_log(ERROR, "bad factory revision");
		return PV_STATE_ERROR;
	}

	return PV_STATE_REBOOT;
}

static void pv_remove(struct pantavisor *pv)
{
	pv_log(DEBUG, "removing pantavisor");

	if (!pv)
		return;

	if (pv->cmdline)
		free(pv->cmdline);

	pv_state_free(pv->state);
	pv->state = NULL;
	pv_ctrl_cmd_free(pv->cmd);
	pv_config_free();
	pv_metadata_remove();

	free(pv);
	global_pv = NULL;
}

static pv_state_t pv_shutdown(struct pantavisor *pv, pv_system_transition_t t)
{
	if (!pv)
		return PV_STATE_EXIT;

	// Bridge the teardown window: pv_update_finish() below releases the
	// update lock mid-shutdown, but sync + container teardown + unmounts
	// must not be interrupted by a suspend. Never released (reboot/exit
	// ends the process).
	pv_wakelock_acquire(WL_SHUTDOWN);

	init_mode_t init_mode = pv_config_get_system_init_mode();

	pv_log(INFO, "preparing '%s'...", pv_system_transition_str(t));
	if (init_mode == IM_APPENGINE)
		pv_log(INFO,
		       "will not actually perform '%s' as we are in appengine mode",
		       pv_system_transition_str(t));

	if ((PV_SYSTEM_TRANSITION_REBOOT == t) &&
	    (pv_config_get_wdt_mode() >= WDT_SHUTDOWN))
		pv_wdt_start();

	// give it a final sync here...
	sync();

	// free up update resources
	pv_update_finish();

	// stop childs leniently
	pv_state_stop_lenient(pv->state);

	// force stop childs
	pv_state_stop_force(pv->state);

	pv_event_periodic_stop(&heartbeat_timer);
	pv_pantahub_stop();
	pv_event_rest_cleanup();
	pv_config_unload_creds();

	// stop pvctrl
	pv_ctrl_stop();

	// stop managed daemons
	pv_init_stop_daemons();

	pv_debug_stop_ssh();
	pv_logserver_stop();

	// unmounting
	pv_volumes_umount_firmware_modules();
	pv_log_umount();
	pv_mount_umount();
	pv_metadata_umount();
	pv_state_disk_umount_all(pv->state);
	pv_storage_umount();
	pv_init_umount();

	pv_mount_print();

	// free up memory
	pv_bootloader_remove();
	pv_buffer_close();

	// at this point, we can shutdown if not in appengine
	if (init_mode != IM_APPENGINE) {
		pv_log(INFO,
		       "shutdown complete, performing '%s' in 2 second...",
		       pv_system_transition_str(t));
		sleep(2);
		pv_remove(pv);
		pv_event_base_close();
		sync();
		reboot(pv_system_linux_reboot_cmd(t));
	} else {
		pv_log(INFO, "shutdown complete...");
		pv_remove(pv);
		sync();
		if (t == PV_SYSTEM_TRANSITION_POWEROFF) {
			pv_event_base_close();
			exit(3);
		}
	}

	return PV_STATE_EXIT;
}

static pv_state_t _pv_reboot(struct pantavisor *pv)
{
	if (pv_debug_is_shell_open() || !pv_pantahub_is_progress_queue_empty())
		return PV_STATE_BLOCK_REBOOT;

	return pv_shutdown(pv, PV_SYSTEM_TRANSITION_REBOOT);
}

static pv_state_t _pv_poweroff(struct pantavisor *pv)
{
	return pv_shutdown(pv, PV_SYSTEM_TRANSITION_POWEROFF);
}

static pv_state_t _pv_block_reboot(struct pantavisor *pv)
{
	if (pv->cmd) {
		if (pv->cmd->op == CMD_DEFER_REBOOT) {
			_pv_command(pv);
		} else {
			pv_log(WARN,
			       "cmd received but ignored. Only defer-reboot cmd allowed in this state");
			// free processing command so we can take further ones
			pv_ctrl_cmd_free(pv->cmd);
			pv->cmd = NULL;
		}
	}

	if (pv_debug_is_shell_open()) {
		pv_log(DEBUG, "holding on reboot because shell is opened");
		return PV_STATE_BLOCK_REBOOT;
	}

	if (!pv_pantahub_is_progress_queue_empty()) {
		pv_log(DEBUG,
		       "holding on reboot because progress queue is not empty");
		return PV_STATE_BLOCK_REBOOT;
	}

	pv_log(INFO, "continuing with normal reboot");

	return PV_STATE_REBOOT;
}

static pv_state_t _pv_error(struct pantavisor *pv)
{
	return PV_STATE_REBOOT;
}

pv_state_func_t *const state_table[MAX_STATES] = {
	_pv_init,   _pv_run,	  _pv_wait,	    _pv_command, _pv_rollback,
	_pv_reboot, _pv_poweroff, _pv_block_reboot, _pv_error,	 NULL,
};

// Invariant: at most one _pv_run_state_cb is pending at any time, either as an
// immediate one-shot (when wake_pending is true) or as the persistent
// safety-net timer (wait_timer_ev). pv_wake_state_machine() cancels the timer
// and schedules the one-shot; _pv_run_state_cb clears wake_pending on entry
// and _next_state re-arms the timer when returning to WAIT / BLOCK_REBOOT.
static bool wake_pending = false;
static struct event *wait_timer_ev = NULL;

static void _next_state(pv_state_t next_state);
static void _pv_run_state_cb(evutil_socket_t fd, short events, void *arg);

static void _cancel_wait_timer(void)
{
	if (wait_timer_ev)
		event_del(wait_timer_ev);
}

static void _arm_wait_timer(int secs, event_callback_fn cb)
{
	struct event_base *base = pv_event_get_base();
	if (!base)
		return;

	if (!wait_timer_ev) {
		wait_timer_ev = event_new(base, -1, EV_PERSIST, cb, NULL);
		if (!wait_timer_ev) {
			pv_log(ERROR, "could not create wait safety-net timer");
			return;
		}
	}

	struct timeval tv = { secs, 0 };
	event_add(wait_timer_ev, &tv);
}

void pv_wake_state_machine(void)
{
	if (wake_pending)
		return;

	wake_pending = true;
	_cancel_wait_timer();
	pv_event_one_shot(_pv_run_state_cb);

	pv_log(TRACE, "state machine wake scheduled");
}

static void _pv_run_state_cb(evutil_socket_t fd, short events, void *arg)
{
	pv_state_t next_state;
	struct pantavisor *pv = pv_get_instance();
	if (!pv)
		return;

	wake_pending = false;

	pv_wdt_kick();

	pv_log(TRACE, "run event: cb=%p", (void *)_pv_run_state_cb);

	pv_state_t queued_state = state;

	switch (pv->issued_transition) {
	case PV_SYSTEM_TRANSITION_NONREBOOT:
		state = PV_STATE_RUN;
		break;
	case PV_SYSTEM_TRANSITION_REBOOT:
		state = PV_STATE_REBOOT;
		break;
	case PV_SYSTEM_TRANSITION_POWEROFF:
		state = PV_STATE_POWEROFF;
		break;
	}
	pv->issued_transition = PV_SYSTEM_TRANSITION_NONE;

	if (state != queued_state)
		pv_log(DEBUG, "next state: '%s'", pv_state_string(state));
	next_state = state_table[state](pv);

	if (next_state == PV_STATE_EXIT) {
		pv_event_base_loopbreak();
		return;
	}

	_next_state(next_state);
}

static void _next_state(pv_state_t next_state)
{
	struct pantavisor *pv = pv_get_instance();
	if (!pv)
		return;

	pv_state_t prev_state = state;
	state = next_state;

	// WAIT re-enters every poll tick; only a real transition is INFO
	pv_log(prev_state == next_state ? TRACE : INFO, "next state: '%s'",
	       pv_state_string(next_state));

	// Release the boot lock the first time the top-level FSM reaches
	// steady state (RUN -> WAIT): _pv_run has resumed any pending update,
	// started platforms and armed the timers. RUN -> WAIT recurs on every
	// later non-reboot update, so a static latch releases only once.
	static bool boot_released = false;
	if (!boot_released && prev_state == PV_STATE_RUN &&
	    next_state == PV_STATE_WAIT) {
		pv_wakelock_release(WL_BOOT);
		boot_released = true;
		// managed mode: now that platforms are up and the boot lock is
		// gone, turn on opportunistic suspend (deferred from init).
		pv_wakelock_managed_ready();
	}

	if (state != PV_STATE_WAIT && state != PV_STATE_BLOCK_REBOOT) {
		pv_wake_state_machine();
		return;
	}

	int interval =
		(state == PV_STATE_WAIT) ? WAIT_INTERVAL : BLOCK_INTERVAL;

	// First entry into WAIT / BLOCK_REBOOT: run the handler immediately so
	// container group progression and command handling do not pay a full
	// interval of latency before the first evaluation.
	if (prev_state != state)
		pv_wake_state_machine();

	_arm_wait_timer(interval, _pv_run_state_cb);
}

int pv_start()
{
	struct pantavisor *pv = pv_get_instance();
	if (!pv)
		return 1;

	SNPRINTF_WTRUNC(pv_user_agent, sizeof(pv_user_agent), PV_USER_AGENT_FMT,
			pv_build_arch, pv_build_version, pv_build_date);

#if MBEDTLS_VERSION_MAJOR >= 3 &&                                              \
	(defined(MBEDTLS_PSA_CRYPTO_C) || defined(MBEDTLS_PSA_CRYPTO_CLIENT))
	// needed before any signature check or TLS when Mbed TLS uses PSA
	if (psa_crypto_init() != PSA_SUCCESS)
		pv_log(ERROR, "could not initialise PSA crypto");
#endif

	if (pv_event_base_init() < 0)
		return 1;

	heartbeat_start_sec = timer_get_current_time_sec(BOOT_TIMER);

	// bring up suspend-blocking wakelocks before the FSM runs, then hold the
	// device awake from the first instruction until it reaches steady state
	if (pv_wakelock_init() < 0)
		return 1;
	pv_wakelock_acquire(WL_BOOT);

	_next_state(PV_STATE_INIT);

	pv_event_base_loop();

	pv_wakelock_deinit();

	return 0;
}

void pv_stop()
{
	struct pantavisor *pv = pv_get_instance();
	if (!pv)
		return;

	pv_shutdown(pv, PV_SYSTEM_TRANSITION_REBOOT);
}

pv_system_transition_t pv_run_update()
{
	struct pv_state *new_state = pv_update_get_state();
	struct pantavisor *pv = pv_get_instance();

	if (!pv)
		goto out;
	if (!new_state)
		goto out;

	// try to only stop the platforms that we need to run the new state
	if (pv_state_stop_platforms(pv->state, new_state)) {
		pv_log(INFO, "running new state requires reboot");
		if (pv_storage_is_devmode_change(pv->state->rev,
						 new_state->rev))
			pv_log(WALL, "rebooting into %s", new_state->rev);
		pv_issue_reboot();
		goto out;
	}

	pv_log(INFO, "running new state does not require reboot");
	pv_issue_nonreboot();
out:
	return pv->issued_transition;
}

void pv_issue_nonreboot()
{
	struct pantavisor *pv = pv_get_instance();
	if (!pv)
		return;

	pv_log(INFO, "setting device for non-reboot transition");

	pv->issued_transition = PV_SYSTEM_TRANSITION_NONREBOOT;
}

void pv_issue_reboot()
{
	struct pantavisor *pv = pv_get_instance();
	if (!pv)
		return;

	pv_log(INFO, "setting device for reboot");

	pv->issued_transition = PV_SYSTEM_TRANSITION_REBOOT;
}

void pv_issue_poweroff()
{
	struct pantavisor *pv = pv_get_instance();
	if (!pv)
		return;

	pv_log(INFO, "setting device for poweroff");

	pv->issued_transition = PV_SYSTEM_TRANSITION_POWEROFF;
}

void pv_init()
{
	struct pantavisor *pv;

	pv = calloc(1, sizeof(struct pantavisor));
	if (pv)
		global_pv = pv;
}

static int pv_pantavisor_init(struct pv_init *this)
{
	struct pantavisor *pv = NULL;

	pv = pv_get_instance();
	if (!pv)
		return -1;
	// Make sure this is initialized
	pv->state = NULL;
	pv->update = NULL;
	pv->remote_mode = false;
	pv->loading_objects = false;
	pv->issued_transition = PV_SYSTEM_TRANSITION_NONE;

	pv_cgroup_print();

	return 0;
}

struct pv_init pv_init_pantavisor = {
	.init_fn = pv_pantavisor_init,
	.flags = 0,
};

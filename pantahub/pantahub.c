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
#include <string.h>
#include <netdb.h>
#include <unistd.h>
#include <fcntl.h>
#include <limits.h>
#include <errno.h>

#include <sys/socket.h>
#include <sys/select.h>
#include <sys/types.h>
#include <sys/stat.h>

#include <netinet/in.h>

#include <arpa/inet.h>

#include <jsmn/jsmnutil.h>

#include "pantahub/pantahub.h"

#include "pantavisor.h"
#include "json.h"
#include "metadata.h"
#include "paths.h"
#include "state.h"
#include "storage.h"

#include "update/update.h"

#include "event/event.h"
#include "event/event_rest.h"

#include "pantahub/pantahub_logger.h"
#include "pantahub/pantahub_proto.h"

#include "power/wakelock.h"

#include "utils/tsh.h"
#include "utils/str.h"
#include "utils/fs.h"

#define MODULE_NAME "pantahub"
#define pv_log(level, msg, ...)                                                \
	vlog(MODULE_NAME, level, "(%s:%d) " msg, __FUNCTION__, __LINE__,       \
	     ##__VA_ARGS__)
#include "log.h"

#define ENDPOINT_FMT "/devices/%s"

#define REQ_INTERVAL 6

#define PANTAVISOR_EXTERNAL_REGISTER_HANDLER_FMT "/btools/%s.register"

static struct pv_pantahub *global_ph;
static bool creds_loaded = false;

const char *_get_state_string(ph_state_t state)
{
	switch (state) {
	case PH_STATE_INIT:
		return "init";
	case PH_STATE_REGISTER:
		return "register";
	case PH_STATE_CLAIM:
		return "claim";
	case PH_STATE_PREP_SYNC:
		return "prep sync";
	case PH_STATE_SYNC_OBJECTS:
		return "sync objects";
	case PH_STATE_SYNC_STATE:
		return "sync state";
	case PH_STATE_LOGIN:
		return "login";
	case PH_STATE_RESET_CONFIRM:
		return "reset confirm";
	case PH_STATE_WAIT_HUB:
		return "wait Hub";
	case PH_STATE_REPORT:
		return "report";
	case PH_STATE_IDLE:
		return "idle";
	case PH_STATE_PREP_DOWNLOAD:
		return "prep download";
	case PH_STATE_DOWNLOAD:
		return "download";
	default:
		return "unknown";
	}

	return "unknown";
}

static void _save_hint_file(const char *name, const char *value)
{
	char buf[256], path[PATH_MAX];

	pv_paths_pv_file(path, PATH_MAX, name);
	SNPRINTF_WTRUNC(buf, sizeof(buf), "%s\n", value);
	if (pv_fs_file_save(path, buf, 0444) < 0)
		pv_log(WARN, "could not save file %s: %s", path,
		       strerror(errno));
}

struct pv_pantahub *_get_ph_instance()
{
	return global_ph;
}

static void _summary_cb(evutil_socket_t fd, short event, void *arg)
{
	pv_log(TRACE, "run event: cb=%p", (void *)_summary_cb);
	pv_pantahub_proto_log_summary(pv_pantahub_status_string());
}

// no-op while the interval is unchanged, so it can run on every Hub tick
static void _refresh_summary()
{
	struct pv_pantahub *ph = _get_ph_instance();
	int interval = pv_config_get_int(PH_LOG_SUMMARY_INTERVAL);

	if (!ph)
		return;

	// do not carry the counts into the line that comes after turning it on
	if (interval <= 0)
		pv_pantahub_proto_reset_summary();

	pv_event_periodic_set(&ph->summary_timer, interval, _summary_cb);
}

static void _close_state()
{
	struct pv_pantahub *ph = _get_ph_instance();
	if (!ph)
		return;

	pv_log(DEBUG, "closing state: %s", _get_state_string(ph->state));

	pv_event_periodic_stop(&ph->request_timer);
	pv_event_periodic_stop(&ph->devmeta_timer);
	pv_event_periodic_stop(&ph->usrmeta_timer);
	pv_pantahub_logger_pause();

	if (!pv_pantahub_proto_is_auth()) {
		pv_wakelock_devmeta_deauth();
		pv_wakelock_release(WL_SYNC);
	}
}

int pv_pantahub_stop()
{
	struct pv_pantahub *ph = _get_ph_instance();
	if (!ph)
		return -1;

	_close_state();
	// not in _close_state: a state change must not push the next line back
	pv_event_periodic_stop(&ph->summary_timer);

	pv_pantahub_logger_stop();

	// callbacks of still in-flight requests must find no client
	global_ph = NULL;

	pv_pantahub_proto_close();

	free(ph);

	return 0;
}

static void _run_state_cb(evutil_socket_t fd, short events, void *arg);

static void _next_state(ph_state_t state)
{
	struct pv_pantahub *ph = _get_ph_instance();
	if (!ph)
		return;

	if (ph->state == state)
		return;

	_close_state();

	pv_log(DEBUG, "next state: %s", _get_state_string(state));

	ph->state = state;
	pv_metadata_add_devmeta(DEVMETA_KEY_PH_STATE, _get_state_string(state));

	pv_event_one_shot(_run_state_cb);
}

static void _run_state_init()
{
	struct pantavisor *pv = pv_get_instance();

	pv_pantahub_proto_init();

	if (pv_event_rest_init()) {
		pv_log(ERROR, "HTTP REST initialization failed");
		return;
	}

	// a registered but not yet claimed device keeps its creds here
	if (pv->unclaimed)
		pv_config_load_unclaimed_creds();

	pv_pantahub_evaluate_state();
}

static bool _is_claim_allowed()
{
	struct pantavisor *pv = pv_get_instance();

	if (pv_state_is_done(pv->state))
		return true;

	WARN_ONCE("will not allow claiming if not running a DONE revision");
	return false;
}

static int _register_ext()
{
	char path[PATH_MAX];
	int status;

	SNPRINTF_WTRUNC(path, sizeof(path),
			PANTAVISOR_EXTERNAL_REGISTER_HANDLER_FMT,
			pv_config_get_str(PH_CREDS_TYPE));

	if (!pv_fs_path_exist(path)) {
		pv_log(ERROR, "register handler '%s' does not exist", path);
		return -1;
	}

	if (tsh_run(path, 1, &status) < 0) {
		pv_log(ERROR, "registration failed: %s", path);
		return -1;
	}

	return 0;
}

static void _register_cb(evutil_socket_t fd, short event, void *arg)
{
	pv_log(TRACE, "run event: cb=%p", (void *)_register_cb);

	if (!_is_claim_allowed())
		return;

	switch (pv_config_get_creds_type()) {
	case CREDS_BUILTIN:
		pv_pantahub_proto_post_device();
		break;
	case CREDS_EXTERNAL:
		if (!_register_ext())
			pv_pantahub_evaluate_state();
		break;
	default:
		pv_log(ERROR,
		       "cannot register: supported PH_CREDS_TYPE are builtin and ext-*");
		break;
	}
}

static void _run_state_register()
{
	struct pv_pantahub *ph = _get_ph_instance();
	if (!ph)
		return;

	pv_event_periodic_start(&ph->request_timer,
				pv_config_get_int(PH_UPDATER_INTERVAL),
				_register_cb);
}

static void _login_cb(evutil_socket_t fd, short event, void *arg)
{
	pv_log(TRACE, "run event: cb=%p", (void *)_login_cb);

	pv_pantahub_proto_post_auth();
}

static void _run_state_login()
{
	struct pv_pantahub *ph = _get_ph_instance();
	if (!ph)
		return;

	pv_event_periodic_start(&ph->request_timer, REQ_INTERVAL, _login_cb);
}

static void _reset_confirm_cb(evutil_socket_t fd, short event, void *arg)
{
	pv_log(TRACE, "run event: cb=%p", (void *)_reset_confirm_cb);

	pv_pantahub_proto_put_identity_reset_confirm();
}

static void _run_state_reset_confirm()
{
	struct pv_pantahub *ph = _get_ph_instance();
	if (!ph)
		return;

	pv_event_periodic_start(&ph->request_timer, REQ_INTERVAL,
				_reset_confirm_cb);
}

static void _claim_cb(evutil_socket_t fd, short event, void *arg)
{
	pv_log(TRACE, "run event: cb=%p", (void *)_claim_cb);

	if (!_is_claim_allowed())
		return;

	pv_pantahub_proto_get_device();
}

static void _run_state_claim()
{
	struct pv_pantahub *ph = _get_ph_instance();
	if (!ph)
		return;

	pv_event_periodic_start(&ph->request_timer,
				pv_config_get_int(PH_UPDATER_INTERVAL),
				_claim_cb);
}

static void _wait_hub_cb(evutil_socket_t fd, short event, void *arg)
{
	pv_log(TRACE, "run event: cb=%p", (void *)_wait_hub_cb);

	pv_pantahub_proto_get_trails_status();
}

static void _run_state_wait_hub()
{
	struct pv_pantahub *ph = _get_ph_instance();
	if (!ph)
		return;

	pv_event_periodic_start(&ph->request_timer, REQ_INTERVAL, _wait_hub_cb);
}

static void _hash_objects_cb(evutil_socket_t fd, short event, void *arg)
{
	struct pv_pantahub *ph = _get_ph_instance();

	pv_log(TRACE, "run event: cb=%p", (void *)_hash_objects_cb);

	if (!ph || ph->state != PH_STATE_PREP_SYNC)
		return;

	if (pv_pantahub_proto_hash_objects())
		pv_pantahub_evaluate_state();
	else
		pv_event_one_shot(_hash_objects_cb);
}

static void _prep_sync_cb(evutil_socket_t fd, short event, void *arg)
{
	pv_log(TRACE, "run event: cb=%p", (void *)_prep_sync_cb);

	if (pv_pantahub_proto_post_objects())
		pv_pantahub_evaluate_state();
}

static void _run_state_prep_sync()
{
	struct pv_pantahub *ph = _get_ph_instance();
	if (!ph)
		return;

	pv_pantahub_proto_init_sync();

	pv_event_one_shot(_hash_objects_cb);
	pv_event_periodic_start(&ph->request_timer, REQ_INTERVAL,
				_prep_sync_cb);
}

static void _sync_objects_cb(evutil_socket_t fd, short event, void *arg)
{
	pv_log(TRACE, "run event: cb=%p", (void *)_sync_objects_cb);

	if (pv_pantahub_proto_put_objects())
		pv_pantahub_evaluate_state();
}

static void _run_state_sync_objects()
{
	struct pv_pantahub *ph = _get_ph_instance();
	if (!ph)
		return;

	pv_event_periodic_start(&ph->request_timer, REQ_INTERVAL,
				_sync_objects_cb);
}

static void _sync_state_cb(evutil_socket_t fd, short event, void *arg)
{
	pv_log(TRACE, "run event: cb=%p", (void *)_sync_state_cb);

	pv_pantahub_proto_post_trail();
}

static void _run_state_sync_state()
{
	struct pv_pantahub *ph = _get_ph_instance();
	if (!ph)
		return;

	pv_event_periodic_start(&ph->request_timer, REQ_INTERVAL,
				_sync_state_cb);
}

static void _evaluate_sync()
{
	pv_wakelock_acquire(WL_SYNC);

	if (pv_pantahub_proto_is_sync_posting())
		_next_state(PH_STATE_PREP_SYNC);
	else if (pv_pantahub_proto_is_sync_putting())
		_next_state(PH_STATE_SYNC_OBJECTS);
	else
		_next_state(PH_STATE_SYNC_STATE);
}

static void _usrmeta_cb(evutil_socket_t fd, short event, void *arg)
{
	pv_log(TRACE, "run event: cb=%p", (void *)_usrmeta_cb);

	if (!pv_pantahub_proto_is_online())
		return;

	// hold the device awake around the usrmeta GET; released in
	// _recv_get_usrmeta_cb
	pv_wakelock_acquire(WL_USRMETA);
	pv_pantahub_proto_get_usrmeta();
}

static void _devmeta_cb(evutil_socket_t fd, short event, void *arg)
{
	pv_log(TRACE, "run event: cb=%p", (void *)_devmeta_cb);

	if (!pv_pantahub_proto_is_online())
		return;

	pv_pantahub_proto_set_devmeta();
}

static void _run_state_report()
{
	struct pv_pantahub *ph = _get_ph_instance();
	if (!ph)
		return;

	// we reset the request failure count to begin testing Hub comms
	pv_pantahub_proto_reset_fail();

	pv_event_periodic_start(&ph->usrmeta_timer,
				pv_config_get_int(PH_METADATA_USRMETA_INTERVAL),
				_usrmeta_cb);
	pv_event_periodic_start(&ph->devmeta_timer,
				pv_config_get_int(PH_METADATA_DEVMETA_INTERVAL),
				_devmeta_cb);
	pv_pantahub_logger_start_push();
}

static void _updater_cb(evutil_socket_t fd, short event, void *arg)
{
	pv_log(TRACE, "run event: cb=%p", (void *)_updater_cb);
	pv_pantahub_proto_get_pending_steps();
}

static void _run_state_idle()
{
	struct pv_pantahub *ph = _get_ph_instance();
	if (!ph)
		return;

	pv_event_periodic_start(&ph->request_timer,
				pv_config_get_int(PH_UPDATER_INTERVAL),
				_updater_cb);
	pv_event_periodic_start(&ph->usrmeta_timer,
				pv_config_get_int(PH_METADATA_USRMETA_INTERVAL),
				_usrmeta_cb);
	pv_event_periodic_start(&ph->devmeta_timer,
				pv_config_get_int(PH_METADATA_DEVMETA_INTERVAL),
				_devmeta_cb);
	pv_pantahub_logger_start_push();
	pv_pantahub_logger_start_range();
}

static void _prep_download_cb(evutil_socket_t fd, short event, void *arg)
{
	pv_log(TRACE, "run event: cb=%p", (void *)_prep_download_cb);

	// poll for a Hub-side cancel before issuing more requests
	pv_pantahub_proto_get_step_status();

	if (pv_pantahub_proto_get_objects_metadata()) {
		_next_state(PH_STATE_IDLE);
		return;
	}
}

static void _run_state_prep_download()
{
	struct pv_pantahub *ph = _get_ph_instance();
	if (!ph)
		return;

	pv_pantahub_proto_init_object_transfer();

	pv_event_periodic_start(&ph->request_timer, REQ_INTERVAL,
				_prep_download_cb);
	pv_event_periodic_start(&ph->usrmeta_timer,
				pv_config_get_int(PH_METADATA_USRMETA_INTERVAL),
				_usrmeta_cb);
	pv_event_periodic_start(&ph->devmeta_timer,
				pv_config_get_int(PH_METADATA_DEVMETA_INTERVAL),
				_devmeta_cb);
	pv_pantahub_logger_start_push();
}

static void _download_objects_cb(evutil_socket_t fd, short event, void *arg)
{
	pv_log(TRACE, "run event: cb=%p", (void *)_download_objects_cb);

	// poll for a Hub-side cancel before issuing more requests
	pv_pantahub_proto_get_step_status();

	if (pv_pantahub_proto_get_objects()) {
		_next_state(PH_STATE_IDLE);
		return;
	}
	// download progress is reported from the step poll callback, after it
	// came back without a cancel, so the PUT cannot overwrite a fresh CANCEL
}

static void _run_state_download()
{
	struct pv_pantahub *ph = _get_ph_instance();
	if (!ph)
		return;

	pv_pantahub_proto_init_object_transfer();

	pv_event_periodic_start(&ph->request_timer, REQ_INTERVAL,
				_download_objects_cb);
	pv_event_periodic_start(&ph->usrmeta_timer,
				pv_config_get_int(PH_METADATA_USRMETA_INTERVAL),
				_usrmeta_cb);
	pv_event_periodic_start(&ph->devmeta_timer,
				pv_config_get_int(PH_METADATA_DEVMETA_INTERVAL),
				_devmeta_cb);
	pv_pantahub_logger_start_push();
}

static void _run_state_cb(evutil_socket_t fd, short events, void *arg)
{
	pv_log(TRACE, "run event: cb=%p", (void *)_run_state_cb);

	struct pv_pantahub *ph = _get_ph_instance();
	if (!ph)
		return;

	_refresh_summary();

	switch (ph->state) {
	case PH_STATE_INIT:
		_run_state_init();
		break;
	case PH_STATE_REGISTER:
		_run_state_register();
		break;
	case PH_STATE_LOGIN:
		_run_state_login();
		break;
	case PH_STATE_RESET_CONFIRM:
		_run_state_reset_confirm();
		break;
	case PH_STATE_CLAIM:
		_run_state_claim();
		break;
	case PH_STATE_WAIT_HUB:
		_run_state_wait_hub();
		break;
	case PH_STATE_PREP_SYNC:
		_run_state_prep_sync();
		break;
	case PH_STATE_SYNC_OBJECTS:
		_run_state_sync_objects();
		break;
	case PH_STATE_SYNC_STATE:
		_run_state_sync_state();
		break;
	case PH_STATE_REPORT:
		_run_state_report();
		break;
	case PH_STATE_IDLE:
		_run_state_idle();
		break;
	case PH_STATE_PREP_DOWNLOAD:
		_run_state_prep_download();
		break;
	case PH_STATE_DOWNLOAD:
		_run_state_download();
		break;
	default:
		pv_log(WARN, "state not implemented");
	}
}

int pv_pantahub_start()
{
	struct pantavisor *pv = pv_get_instance();
	char tmp[256];

	if (_get_ph_instance())
		return 0;

	pv_log(DEBUG, "starting Pantacor Hub client...");

	// load pantahub.config from vol or storage
	if (!creds_loaded) {
		if (pv_config_load_creds()) {
			pv_log(ERROR, "creds load failed");
			return -1;
		}
		creds_loaded = true;

		const char *prn = pv_config_get_str(PH_CREDS_PRN);
		pv->unclaimed = !prn || !strcmp(prn, "");
	}

	global_ph = calloc(1, sizeof(struct pv_pantahub));
	if (!global_ph)
		return -1;

	global_ph->state = PH_STATE_INIT;

	if (pv->unclaimed) {
		pv_log(INFO, "device is not claimed yet");
	} else {
		pv_log(INFO, "device is already claimed");
		_save_hint_file(DEVICE_ID_FNAME,
				pv_config_get_str(PH_CREDS_ID));
	}

	SNPRINTF_WTRUNC(tmp, sizeof(tmp), "https://%s:%d",
			pv_config_get_str(PH_CREDS_HOST),
			pv_config_get_int(PH_CREDS_PORT));
	_save_hint_file(PHHOST_FNAME, tmp);

	pv_event_one_shot(_run_state_cb);

	return 0;
}

void pv_pantahub_evaluate_state()
{
	struct pantavisor *pv = pv_get_instance();
	struct pv_pantahub *ph = _get_ph_instance();
	if (!pv || !ph)
		return;

	_refresh_summary();

	if (!pv_pantahub_proto_is_registered()) {
		_next_state(PH_STATE_REGISTER);
		return;
	}

	if (!pv_pantahub_proto_is_auth()) {
		_next_state(PH_STATE_LOGIN);
		return;
	}

	if (pv->unclaimed) {
		_next_state(PH_STATE_CLAIM);
		return;
	}

	if (pv_pantahub_proto_is_trails_unknown()) {
		_next_state(PH_STATE_WAIT_HUB);
		return;
	}

	if (pv_pantahub_proto_is_trails_unsynced()) {
		_evaluate_sync();
		return;
	}

	if (!pv->update || pv_update_is_final()) {
		_next_state(PH_STATE_IDLE);
		return;
	}

	if (pv_pantahub_proto_is_any_progress_request_pending()) {
		pv_log(DEBUG,
		       "cannot leave state because still have progress request pending");
		return;
	}

	if (pv_update_is_queued()) {
		_next_state(PH_STATE_PREP_DOWNLOAD);
		return;
	}

	if (pv_update_is_downloading()) {
		_next_state(PH_STATE_DOWNLOAD);
		return;
	}

	if (pv_update_is_inprogress()) {
		_next_state(PH_STATE_REPORT);
		return;
	}
}

static void _identity_reset_transition_cb(evutil_socket_t fd, short event,
					  void *arg)
{
	pv_log(TRACE, "run event: cb=%p",
	       (void *)_identity_reset_transition_cb);

	pv_log(INFO, "identity reset requested. Transferring revision to %s",
	       IDENTITY_RESET_LOCAL_REV);
	pv_reset_identity_transition();
}

static void _identity_reset_cb(evutil_socket_t fd, short event, void *arg)
{
	pv_log(TRACE, "run event: cb=%p", (void *)_identity_reset_cb);

	if (pv_config_save_parent_creds())
		return;

	pv_log(INFO,
	       "identity reset request confirmed. Removing credentials...");
	pv_reset_identity();
}

// returns true if the identity reset takes over this login
static bool _on_identity_reset_requested()
{
	struct pantavisor *pv = pv_get_instance();

	pv_log(INFO, "got identity-reset-requested hint");

	if (pv->update) {
		pv_log(WARN,
		       "postponing identity reset request until the update finishes");
		return false;
	}

	// copying the running revision onto itself would remove it
	if (!strcmp(pv->state->rev, IDENTITY_RESET_LOCAL_REV) &&
	    !pv_state_is_done(pv->state)) {
		pv_log(WARN,
		       "ignoring identity reset request because %s is not DONE",
		       IDENTITY_RESET_LOCAL_REV);
		return false;
	}

	// wiping on a local revision that boots in local mode would lose the device
	if (pv_storage_is_revision_local(pv->state->rev) &&
	    pv_is_remote_forced_on_local(pv->state->rev) &&
	    pv_state_is_done(pv->state)) {
		// the wipe stops this client, so it cannot run from its callback
		pv_event_one_shot(_identity_reset_cb);
		return true;
	}

	pv_event_one_shot(_identity_reset_transition_cb);
	return false;
}

void pv_pantahub_on_login(const char *hint)
{
	struct pantavisor *pv = pv_get_instance();
	char parent[PV_DEVICE_ID_MAX_LEN];

	if (!pv)
		return;

	// unclaimed devices go to claim first, which drops the parent if Hub
	// does not report an owner
	if (!pv->unclaimed &&
	    !pv_config_get_parent_creds_id(parent, sizeof(parent))) {
		pv_log(INFO, "identity reset of %s pending confirmation",
		       parent);
		_next_state(PH_STATE_RESET_CONFIRM);
		return;
	}

	if (hint && !strcmp(hint, "identity-reset-requested") &&
	    _on_identity_reset_requested())
		return;

	pv_pantahub_evaluate_state();
}

bool pv_pantahub_is_reporting()
{
	struct pv_pantahub *ph = _get_ph_instance();
	if (!ph)
		return false;

	if (!pv_pantahub_is_online())
		return false;

	return (ph->state == PH_STATE_REPORT);
}

const char *pv_pantahub_status_string()
{
	struct pantavisor *pv = pv_get_instance();

	if (!pv || !pv->remote_mode)
		return "local mode";
	if (pv->unclaimed)
		return "device not claimed";
	if (!pv_pantahub_proto_is_auth())
		return "not logged in";
	if (!pv_pantahub_is_online())
		return "offline";
	return "online";
}

bool pv_pantahub_is_online()
{
	return pv_pantahub_proto_is_online();
}

bool pv_pantahub_got_any_failure()
{
	return pv_pantahub_proto_got_any_failure();
}

bool pv_pantahub_is_progress_queue_empty()
{
	return !pv_pantahub_proto_is_any_progress_request_pending();
}

void pv_pantahub_queue_progress(const char *rev, const char *progress)
{
	// the Hub does not know devmode revisions
	if (pv_storage_is_revision_devmode(rev))
		return;

	if (!pv_pantahub_proto_is_auth()) {
		pv_log(DEBUG,
		       "will not try to put progress as session is not opened yet");
		return;
	}

	pv_pantahub_proto_queue_progress(rev, progress);
}

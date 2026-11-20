/*
 * Copyright (c) 2025 Pantacor Ltd.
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

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "pantahub/pantahub.h"
#include "pantahub/pantahub_logger.h"
#include "pantahub/pantahub_msg.h"
#include "pantahub/pantahub_proto.h"
#include "pantahub/pantahub_struct.h"

#include "event/event_rest.h"

#include "config.h"
#include "metadata.h"
#include "objects.h"
#include "pantavisor.h"
#include "paths.h"
#include "state.h"
#include "storage.h"

#include "update/update.h"

#include "power/wakelock.h"

#include "utils/fs.h"
#include "utils/str.h"
#include "utils/timer.h"

#define MODULE_NAME "pantahub_proto"
#define pv_log(level, msg, ...)                                                \
	vlog(MODULE_NAME, level, "(%s:%d) " msg, __FUNCTION__, __LINE__,       \
	     ##__VA_ARGS__)
#include "log.h"

#define AUTH_JSON_LEN 128
#define BODY_MAX_LEN (1 << 21) // 2MiB

#define UNRESPONSIVE_REQUESTS_MAX 256
#define FORBIDDEN_RELOGIN_WINDOW 60

#define QUERY_PENDING_STEPS                                                    \
	"?progress.status=%7B%22$in%22:%5B%22NEW%22,%22DOWNLOADING%22,%22INPROGRESS%22,%22TESTING%22,%22QUEUED%22%5D%7D"

struct pv_progress {
	char *rev;
	char *body;
};

// per-request context for an in-flight object GET; carries whether this
// attempt asked the Hub to resume from a byte offset, so the response can be
// checked once for whether the Hub actually honored it
struct pv_object_download_ctx {
	const char *id_ref;
	bool sent_range;
	bool checked_response;
};

struct pv_object_transfer {
	const char *id_ref;
	bool active;
	off_t received; // bytes received so far for this object
	struct evhttp_request *req; // set once active, to allow cancelling
	struct pv_object_download_ctx
		*dl_ctx; // done_cb frees it; cancel must too
	struct dl_list list; // struct pv_object_transfer
};

typedef enum {
	PV_OBJECT_SYNC_NEED_HASH,
	PV_OBJECT_SYNC_PENDING,
	PV_OBJECT_SYNC_NEED_PUT,
	PV_OBJECT_SYNC_DONE,
	PV_OBJECT_SYNC_SKIPPED
} pv_object_sync_state_t;

struct pv_object_sync {
	char *id;
	char *name;
	char *puturl;
	off_t size;
	bool active;
	struct evhttp_request *req; // set once active, to allow cancelling
	pv_object_sync_state_t state;
	struct dl_list list; // struct pv_object_sync
};

typedef enum {
	PV_TRAILS_STATUS_UNKNOWN,
	PV_TRAILS_STATUS_UNSYNCED,
	PV_TRAILS_STATUS_SYNCED
} pv_trails_status_t;

struct pv_pantahub_session {
	char *token;
	// 403s make us log in again at most once per window
	struct timer forbidden_relogin;
	bool online;
	short failed_requests;
	bool any_failed_request;

	bool post_device_active;
	bool open_session_active;
	bool get_device_active;
	bool get_usrmeta_active;
	bool set_devmeta_active;
	bool get_trails_status_active;
	bool get_pending_steps_active;
	bool put_progress_active;
	bool get_step_active;
	bool put_identity_reset_confirm_active;

	struct pv_progress *next_progress;

	struct dl_list object_transfer_list; // struct pv_object_transfer

	pv_trails_status_t trails_status;

	bool sync_initialized;
	bool post_trail_active;
	struct evhttp_request *post_trail_req;

	bool post_logs_push_active;
	struct evhttp_request *post_logs_push_req;
	bool post_logs_range_active;
	struct evhttp_request *post_logs_range_req;
	struct dl_list object_sync_list; // struct pv_object_sync
};

static struct pv_pantahub_session session;

// Hub requests since the last summary line
static struct hub_counters {
	int requests;
	int failures;
	uint64_t since_sec;
} counters;

static void _counters_reset(void)
{
	memset(&counters, 0, sizeof(counters));
	counters.since_sec = timer_get_current_time_sec(BOOT_TIMER);
}

static void _count_request(int send_res)
{
	if (!send_res)
		counters.requests++;
}

// any 2xx is a success; a missing response is reported as -1
static void _count_result(int res)
{
	if (res < 200 || res >= 300)
		counters.failures++;
}

// Hub reads devmeta PUTs as a liveness signal, so we keep a predictable floor
// under them while suppressing the ones that carry no news.
static struct devmeta_gate {
	char *acked; // last payload Hub returned 200 for
	char *inflight; // payload of the PUT we are waiting on
	struct timer heartbeat;
} devmeta_gate;

static void _devmeta_gate_arm(void)
{
	timer_start(&devmeta_gate.heartbeat,
		    pv_config_get_int(PH_METADATA_DEVMETA_HEARTBEAT), 0,
		    RELATIV_TIMER);
}

static void _devmeta_gate_reset(void)
{
	free(devmeta_gate.acked);
	devmeta_gate.acked = NULL;
	free(devmeta_gate.inflight);
	devmeta_gate.inflight = NULL;

	_devmeta_gate_arm();
}

static bool _devmeta_gate_pass(const char *json)
{
	// nothing acked yet: Hub has no copy of this session's devmeta
	if (!devmeta_gate.acked)
		return true;

	// a local mutation is holding the device awake until it syncs
	if (pv_wakelock_devmeta_is_pending())
		return true;

	if (timer_current_state(&devmeta_gate.heartbeat).fin)
		return true;

	return pv_metadata_devmeta_significant(devmeta_gate.acked, json);
}

void pv_pantahub_proto_init()
{
	session.token = NULL;
	timer_stop(&session.forbidden_relogin);
	session.online = false;
	session.failed_requests = UNRESPONSIVE_REQUESTS_MAX;
	session.any_failed_request = false;
	_counters_reset();

	session.post_device_active = false;
	session.open_session_active = false;
	session.get_device_active = false;
	session.get_usrmeta_active = false;
	session.set_devmeta_active = false;
	session.get_trails_status_active = false;
	session.get_pending_steps_active = false;
	session.put_progress_active = false;
	session.get_step_active = false;
	session.put_identity_reset_confirm_active = false;

	session.next_progress = NULL;

	_devmeta_gate_reset();

	dl_list_init(&session.object_transfer_list);

	session.trails_status = PV_TRAILS_STATUS_UNKNOWN;

	session.sync_initialized = false;
	session.post_trail_active = false;
	session.post_trail_req = NULL;
	session.post_logs_push_active = false;
	session.post_logs_push_req = NULL;
	session.post_logs_range_active = false;
	session.post_logs_range_req = NULL;
	dl_list_init(&session.object_sync_list);
}

static void _free_object_transfer_list(struct dl_list *l)
{
	struct pv_object_transfer *o, *tmp;

	if (!l)
		return;

	dl_list_for_each_safe(o, tmp, l, struct pv_object_transfer, list)
	{
		dl_list_del(&o->list);
		free(o);
	}
}

static bool _is_object_transfer_list_empty()
{
	return dl_list_empty(&session.object_transfer_list);
}

static void _add_object_transfer(const char *id_ref)
{
	struct pv_object_transfer *o;

	if (!id_ref)
		return;

	o = calloc(1, sizeof(struct pv_object_transfer));
	if (!o)
		return;

	o->id_ref = id_ref;

	dl_list_add_tail(&session.object_transfer_list, &o->list);
}

static int _init_object_transfer_unrecorded()
{
	char **objects = NULL, **o;

	if (!_is_object_transfer_list_empty())
		return 0;

	pv_update_get_unrecorded_objects(&objects);
	if (!objects) {
		pv_log(WARN, "could not retrieve unrecorded objects");
		return -1;
	}

	o = objects;
	while (*o) {
		_add_object_transfer(*o);
		o++;
	}

	if (objects)
		free(objects);

	return 0;
}

static int _init_object_transfer_unavailable()
{
	char **objects = NULL, **o;

	if (!_is_object_transfer_list_empty())
		return 0;

	pv_update_get_unavailable_objects(&objects);
	if (!objects) {
		pv_log(WARN, "could not retrieve unavailable objects");
		return -1;
	}

	o = objects;
	while (*o) {
		_add_object_transfer(*o);
		o++;
	}

	if (objects)
		free(objects);

	return 0;
}

static struct pv_object_transfer *_search_object_transfer(const char *id_ref)
{
	struct pv_object_transfer *o, *tmp;

	if (!id_ref)
		return NULL;

	dl_list_for_each_safe(o, tmp, &session.object_transfer_list,
			      struct pv_object_transfer, list)
	{
		if (id_ref == o->id_ref)
			return o;
	}

	return NULL;
}

static void _remove_object_transfer(const char *id_ref)
{
	struct pv_object_transfer *o;

	if (!id_ref)
		return;

	o = _search_object_transfer(id_ref);
	if (!o)
		return;

	dl_list_del(&o->list);
	free(o);
}

void _free_token()
{
	if (session.token)
		free(session.token);
	session.token = NULL;

	// a new session must resync in full: we cannot know what Hub kept
	_devmeta_gate_reset();

	pv_log(DEBUG, "removed token");
}

static void _cancel_logs(pv_logs_req_t which);

void pv_pantahub_proto_close()
{
	_cancel_logs(PV_LOGS_PUSH);
	_cancel_logs(PV_LOGS_RANGE);
	_free_object_transfer_list(&session.object_transfer_list);
	_free_token();
	pv_pantahub_proto_free_sync();
	_counters_reset();
}

void pv_pantahub_proto_log_summary(const char *status)
{
	uint64_t window =
		timer_get_current_time_sec(BOOT_TIMER) - counters.since_sec;

	if (!counters.requests && !counters.failures) {
		pv_log(DEBUG, "hub: no requests in %llus (%s)",
		       (unsigned long long)window, status);
	} else {
		pv_log(DEBUG, "hub: %d requests, %d failures in %llus (%s)",
		       counters.requests, counters.failures,
		       (unsigned long long)window, status);
	}

	_counters_reset();
}

void pv_pantahub_proto_reset_summary()
{
	_counters_reset();
}

void pv_pantahub_proto_reset_fail()
{
	session.any_failed_request = false;
}

bool pv_pantahub_proto_is_online()
{
	return session.online;
}

bool pv_pantahub_proto_got_any_failure()
{
	return session.any_failed_request;
}

bool pv_pantahub_proto_is_any_progress_request_pending()
{
	return session.put_progress_active || session.next_progress;
}

bool pv_pantahub_proto_is_trails_unknown()
{
	return (session.trails_status == PV_TRAILS_STATUS_UNKNOWN);
}

bool pv_pantahub_proto_is_trails_unsynced()
{
	return (session.trails_status == PV_TRAILS_STATUS_UNSYNCED);
}

static int _send_by_endpoint(enum evhttp_cmd_type op, const char *endpoint,
			     const char *autotok, const char *token,
			     const char *body,
			     void (*cb)(struct evhttp_request *, void *),
			     void *arg, struct evhttp_request **out_req)
{
	int res;

	res = pv_event_rest_send_by_components(op,
					       pv_config_get_str(PH_CREDS_HOST),
					       pv_config_get_int(PH_CREDS_PORT),
					       endpoint, autotok, token, body,
					       NULL, cb, arg, out_req, 0, 0);
	_count_request(res);

	return res;
}

static void _on_request_unresponsive()
{
	char path[PATH_MAX];

	session.any_failed_request = true;

	// this prevents overflow
	if (session.failed_requests < UNRESPONSIVE_REQUESTS_MAX)
		session.failed_requests++;

	// threshold not yet reached
	if (session.failed_requests <=
	    pv_config_get_int(PH_ONLINE_REQUEST_THRESHOLD))
		return;

	if (!pv_pantahub_proto_is_online())
		return;

	pv_log(INFO, "Pantacor Hub client is now offline");
	session.online = false;

	// update devmeta key
	pv_metadata_add_devmeta(DEVMETA_KEY_PH_ONLINE, "0");
}

static void _on_request_responsive()
{
	int fd;
	char path[PATH_MAX];

	if (pv_pantahub_proto_is_online())
		goto out;

	pv_log(INFO, "Pantacor Hub client is now online");
	session.online = true;

	// update devmeta key
	pv_metadata_add_devmeta(DEVMETA_KEY_PH_ONLINE, "1");
out:
	session.failed_requests = 0;
}

static int _recv_buffer_status(struct evhttp_request *req, char **body)
{
	struct pantavisor *pv = pv_get_instance();
	int res;

	res = pv_event_rest_recv_buffer(req, body, BODY_MAX_LEN);
	_count_result(res);
	if (res == -1) {
		pv_log(WARN, "did not get any response");
		_on_request_unresponsive();
		return -1;
	}

	_on_request_responsive();

	if (res == 401) {
		pv_log(WARN, "unauthorized");
		_free_token();
	} else if (res == 403 && !pv->update &&
		   timer_current_state(&session.forbidden_relogin).fin) {
		pv_log(WARN, "forbidden. Logging in again...");
		timer_start(&session.forbidden_relogin,
			    FORBIDDEN_RELOGIN_WINDOW, 0, RELATIV_TIMER);
		_free_token();
	} else if (res == 403 && pv->update) {
		pv_log(DEBUG, "forbidden during update");
	} else if (res != 200) {
		pv_log(WARN, "returned %d", res);
	}

	return res;
}

static int _recv_buffer(struct evhttp_request *req, char **body)
{
	if (_recv_buffer_status(req, body) != 200)
		return -1;

	return 0;
}

static void _forget_unclaimed_creds()
{
	pv_log(INFO, "device '%s' unknown to Hub, registering again",
	       pv_config_get_str(PH_CREDS_ID));

	pv_config_set_creds_id("");
	pv_config_set_creds_prn("");
	pv_config_set_creds_secret("");
	if (pv_config_save_creds())
		pv_log(WARN, "could not remove credentials from disk");
}

static void _recv_post_device_cb(struct evhttp_request *req, void *ctx)
{
	char *body = NULL, parent[PV_DEVICE_ID_MAX_LEN];
	struct pv_device device;
	int res;
	memset(&device, 0, sizeof(device));

	pv_log(TRACE, "run event: cb=%p", (void *)_recv_post_device_cb);

	session.post_device_active = false;

	res = _recv_buffer_status(req, &body);
	if (res != 200) {
		pv_log(WARN, "POST device failed (code=%d; body='%s')", res,
		       body ? body : "");
		if (res == 400 &&
		    !pv_config_get_parent_creds_id(parent, sizeof(parent))) {
			pv_log(WARN, "dropping parent device %s refused by Hub",
			       parent);
			pv_config_remove_parent_creds();
		}
		goto out;
	}
	if (!body) {
		pv_log(WARN, "POST device received empty body");
		goto out;
	}

	if (pv_pantahub_msg_parse_device(body, &device)) {
		pv_log(WARN, "could not parse device");
		goto out;
	}

	if (!device.id) {
		pv_log(WARN, "POST device returned no id");
		goto out;
	}

	if (!device.prn) {
		pv_log(WARN, "POST device returned no prn");
		goto out;
	}

	if (!device.secret) {
		pv_log(WARN, "POST device returned no secret");
		goto out;
	}

	pv_config_set_creds_id(device.id);
	pv_config_set_creds_prn(device.prn);
	pv_config_set_creds_secret(device.secret);
	pv_config_save_creds();

out:
	if (body)
		free(body);
	pv_pantahub_msg_clean_device(&device);
	pv_pantahub_evaluate_state();
}

void pv_pantahub_proto_post_device()
{
	char parent[PV_DEVICE_ID_MAX_LEN], body[128];
	const char *b = NULL;

	pv_log(DEBUG, "registering new device...");

	if (session.post_device_active) {
		pv_log(DEBUG, "post device request pending. skipping...");
		return;
	}

	const char *uri = "/devices/";

	if (!pv_config_get_parent_creds_id(parent, sizeof(parent))) {
		pv_log(INFO, "registering a new identity with parent device %s",
		       parent);
		SNPRINTF_WTRUNC(body, sizeof(body),
				"{\"parent_device_id\":\"%s\"}", parent);
		b = body;
	}

	if (!_send_by_endpoint(EVHTTP_REQ_POST, uri,
			       pv_config_get_str(PH_FACTORY_AUTOTOK), NULL, b,
			       _recv_post_device_cb, NULL, NULL))
		session.post_device_active = true;
}

bool pv_pantahub_proto_is_registered()
{
	const char *id = pv_config_get_str(PH_CREDS_ID);
	const char *prn = pv_config_get_str(PH_CREDS_PRN);
	const char *secret = pv_config_get_str(PH_CREDS_SECRET);

	return id && strlen(id) && prn && strlen(prn) && secret &&
	       strlen(secret);
}

static void _recv_post_auth_cb(struct evhttp_request *req, void *ctx)
{
	char *body = NULL, *hint = NULL;
	int status;
	struct pantavisor *pv = pv_get_instance();

	pv_log(TRACE, "run event: cb=%p", (void *)_recv_post_auth_cb);

	session.open_session_active = 0;

	status = _recv_buffer_status(req, &body);
	if (status != 200) {
		pv_log(WARN, "POST auth failed");
		if (status == 401 && pv->unclaimed)
			_forget_unclaimed_creds();
		goto out;
	}
	if (!body) {
		pv_log(WARN, "POST auth received empty body");
		goto out;
	}

	pv_pantahub_msg_parse_session(body, &session.token, &hint);
	if (!session.token)
		goto out;
	pv_log(DEBUG, "got new token");

out:
	if (body)
		free(body);
	if (session.token)
		pv_pantahub_on_login(hint);
	else
		pv_pantahub_evaluate_state();
	if (hint)
		free(hint);
}

void pv_pantahub_proto_post_auth()
{
	pv_log(DEBUG, "opening new session...");

	if (session.token) {
		pv_log(ERROR, "session must be closed first");
		return;
	}

	if (session.open_session_active) {
		pv_log(DEBUG,
		       "open_session_active = true; skip sending another request...");
		return;
	}

	const char *uri = "/auth/login";

	char *body = pv_pantahub_msg_ser_login_json(
		pv_config_get_str(PH_CREDS_PRN),
		pv_config_get_str(PH_CREDS_SECRET));
	if (!body) {
		pv_log(ERROR, "could not serialize session auth JSON");
		return;
	}

	if (!_send_by_endpoint(EVHTTP_REQ_POST, uri, NULL, NULL, body,
			       _recv_post_auth_cb, NULL, NULL))
		session.open_session_active = 1;

	free(body);
}

bool pv_pantahub_proto_is_auth()
{
	return session.token;
}

static void _recv_put_identity_reset_confirm_cb(struct evhttp_request *req,
						void *ctx)
{
	char *body = NULL;
	int res;

	pv_log(TRACE, "run event: cb=%p",
	       (void *)_recv_put_identity_reset_confirm_cb);

	session.put_identity_reset_confirm_active = 0;

	res = _recv_buffer_status(req, &body);
	switch (res) {
	case 200:
		pv_log(INFO, "identity reset confirmed");
		pv_config_remove_parent_creds();
		break;
	case 401:
	case 408:
	case 429:
		pv_log(WARN, "PUT identity reset confirm failed; will retry");
		// stay in reset confirm unless the session was dropped
		if (session.token)
			goto out;
		break;
	default:
		// any other 4xx is final
		if (res >= 400 && res < 500) {
			pv_log(WARN,
			       "identity reset confirmation refused (code=%d; body='%s')",
			       res, body);
			pv_config_remove_parent_creds();
			break;
		}
		pv_log(WARN, "PUT identity reset confirm failed; will retry");
		if (session.token)
			goto out;
	}

	pv_pantahub_evaluate_state();
out:
	if (body)
		free(body);
}

void pv_pantahub_proto_put_identity_reset_confirm()
{
	char parent[PV_DEVICE_ID_MAX_LEN], uri[256];

	if (!session.token) {
		pv_log(ERROR, "session must be opened first");
		return;
	}

	if (session.put_identity_reset_confirm_active) {
		pv_log(DEBUG,
		       "put_identity_reset_confirm_active = true; skip sending another request...");
		return;
	}

	if (pv_config_get_parent_creds_id(parent, sizeof(parent))) {
		pv_pantahub_evaluate_state();
		return;
	}

	pv_log(DEBUG, "confirming identity reset of %s", parent);

	SNPRINTF_WTRUNC(uri, sizeof(uri), "/devices/%s/identity-lock/confirm",
			parent);

	if (!_send_by_endpoint(EVHTTP_REQ_PUT, uri, NULL, session.token, NULL,
			       _recv_put_identity_reset_confirm_cb, NULL, NULL))
		session.put_identity_reset_confirm_active = 1;
}

void _save_hint(const char *challenge)
{
	char buf[256], path[PATH_MAX];

	pv_paths_pv_file(path, PATH_MAX, DEVICE_ID_FNAME);
	SNPRINTF_WTRUNC(buf, sizeof(buf), "%s\n",
			pv_config_get_str(PH_CREDS_ID));
	if (pv_fs_file_save(path, buf, 0444))
		pv_log(WARN, "could not save file %s: %s", path,
		       strerror(errno));

	if (!challenge)
		return;

	pv_paths_pv_file(path, PATH_MAX, CHALLENGE_FNAME);
	if (strlen(challenge))
		SNPRINTF_WTRUNC(buf, sizeof(buf), "%s\n", challenge);
	else
		buf[0] = '\0';
	if (pv_fs_file_save(path, buf, 0444))
		pv_log(WARN, "could not save file %s: %s", path,
		       strerror(errno));
}

static void _recv_get_device_cb(struct evhttp_request *req, void *ctx)
{
	char *body = NULL, parent[PV_DEVICE_ID_MAX_LEN];
	int status;
	struct pv_device device;
	struct pantavisor *pv = pv_get_instance();
	static char last_challenge[256] = "";

	memset(&device, 0, sizeof(device));

	pv_log(TRACE, "run event: cb=%p", (void *)_recv_get_device_cb);

	session.get_device_active = false;

	status = _recv_buffer_status(req, &body);
	if (status != 200) {
		pv_log(WARN, "GET device failed");
		if (status == 404 && pv->unclaimed) {
			_free_token();
			_forget_unclaimed_creds();
		}
		goto out;
	}
	if (!body) {
		pv_log(WARN, "GET device received empty body");
		goto out;
	}

	if (pv_pantahub_msg_parse_device(body, &device)) {
		pv_log(WARN, "could not parse device");
		goto out;
	}

	if (device.owner && strlen(device.owner)) {
		pv_log(INFO, "device has been claimed, proceeding normally");
		pv->unclaimed = false;
		if (pv_config_save_creds())
			pv_log(WARN, "could not save credentials");
		_save_hint("");
		pv_metadata_add_devmeta(DEVMETA_KEY_PH_CLAIMED, "1");
		_free_token();
		pv_wake_state_machine();
		goto out;
	}
	pv_metadata_add_devmeta(DEVMETA_KEY_PH_CLAIMED, "0");

	if (!pv_config_get_parent_creds_id(parent, sizeof(parent))) {
		pv_log(WARN, "dropping parent device %s of unclaimed device",
		       parent);
		pv_config_remove_parent_creds();
	}

	if (device.challenge) {
		pv_log(DEBUG, "device ID: '%s'", device.id ? device.id : "");
		pv_log(DEBUG, "challenge: '%s'", device.challenge);
		// polled until claimed; log each new challenge once
		if (strcmp(device.challenge, last_challenge)) {
			pv_log(INFO, "device challenge: '%s'",
			       device.challenge);
			snprintf(last_challenge, sizeof(last_challenge), "%s",
				 device.challenge);
		}
		_save_hint(device.challenge);
	}
out:
	if (body)
		free(body);
	pv_pantahub_msg_clean_device(&device);
	pv_pantahub_evaluate_state();
}

void pv_pantahub_proto_get_device()
{
	pv_log(DEBUG, "checking device in Hub");

	if (!session.token) {
		pv_log(ERROR, "session must be opened first");
		return;
	}
	if (session.get_device_active) {
		pv_log(DEBUG,
		       "get_device_active = true; skip sending another request...");
		return;
	}

	char uri[256];
	snprintf(uri, sizeof(uri), "/devices/%s",
		 pv_config_get_str(PH_CREDS_ID));

	if (!_send_by_endpoint(EVHTTP_REQ_GET, uri, NULL, session.token, NULL,
			       _recv_get_device_cb, NULL, NULL))
		session.get_device_active = true;
}

static void _recv_get_usrmeta_cb(struct evhttp_request *req, void *ctx)
{
	pv_log(TRACE, "run event: cb=%p", (void *)_recv_get_usrmeta_cb);

	session.get_usrmeta_active = 0;

	// usrmeta is request-scoped: the roundtrip is done, release either way
	pv_wakelock_release(WL_USRMETA);

	char *body = NULL;
	if (_recv_buffer(req, &body)) {
		pv_log(WARN, "GET usrmeta failed");
		goto out;
	}
	if (!body) {
		pv_log(WARN, "GET usrmeta received empty body");
		goto out;
	}

	pv_metadata_parse_usermeta(body);

	// key changes are logged per key by the metadata layer
	pv_log(TRACE, "usrmeta updated from Hub");
out:
	if (body)
		free(body);
	pv_pantahub_evaluate_state();
}

static void _recv_get_trails_status_cb(struct evhttp_request *req, void *ctx)
{
	char *body = NULL;

	pv_log(TRACE, "run event: cb=%p", (void *)_recv_get_trails_status_cb);

	session.get_trails_status_active = 0;

	if (_recv_buffer(req, &body)) {
		pv_log(WARN, "GET trails_status failed");
		goto out;
	}
	if (!body) {
		pv_log(WARN, "GET trails_status received empty body");
		goto out;
	}

	if (pv_pantahub_msg_parse_trails(body)) {
		pv_log(DEBUG, "device not yet synced with Hub");
		session.trails_status = PV_TRAILS_STATUS_UNSYNCED;
		goto out;
	}

	pv_log(DEBUG, "device is synced with Hub");
	session.trails_status = PV_TRAILS_STATUS_SYNCED;
out:
	if (body)
		free(body);
	pv_pantahub_evaluate_state();
}

void pv_pantahub_proto_get_trails_status()
{
	pv_log(DEBUG, "checking trails available in Hub");

	if (!session.token) {
		pv_log(ERROR, "session must be opened first");
		return;
	}
	if (session.get_trails_status_active) {
		pv_log(DEBUG,
		       "get_usrmeta_active = true; skip sending another request...");
		return;
	}

	char uri[256];
	snprintf(uri, sizeof(uri), "/trails/");

	if (!_send_by_endpoint(EVHTTP_REQ_GET, uri, NULL, session.token, NULL,
			       _recv_get_trails_status_cb, NULL, NULL))
		session.get_trails_status_active = 1;
}

void pv_pantahub_proto_get_usrmeta()
{
	pv_log(TRACE, "requesting usrmeta from Hub");

	if (!session.token) {
		pv_log(ERROR, "session must be opened first");
		return;
	}

	if (session.get_usrmeta_active) {
		pv_log(DEBUG,
		       "get_usrmeta_active = true; skip sending another request...");
		return;
	}

	char uri[256];
	snprintf(uri, sizeof(uri), "/devices/%s/user-meta",
		 pv_config_get_str(PH_CREDS_ID));

	if (!_send_by_endpoint(EVHTTP_REQ_GET, uri, NULL, session.token, NULL,
			       _recv_get_usrmeta_cb, NULL, NULL))
		session.get_usrmeta_active = 1;
}

static void _recv_set_devmeta_cb(struct evhttp_request *req, void *ctx)
{
	pv_log(TRACE, "run event: cb=%p", (void *)_recv_set_devmeta_cb);

	session.set_devmeta_active = 0;

	char *body = NULL;
	if (_recv_buffer(req, &body)) {
		pv_log(WARN, "PUT devmeta failed");
		// the payload never landed; keep comparing against what did
		free(devmeta_gate.inflight);
		devmeta_gate.inflight = NULL;
		// failed: release so an unreachable Hub cannot pin the device
		// awake; buffered on disk and retried later
		pv_wakelock_devmeta_acked(false);
		goto out;
	}

	free(devmeta_gate.acked);
	devmeta_gate.acked = devmeta_gate.inflight;
	devmeta_gate.inflight = NULL;
	_devmeta_gate_arm();

	pv_log(DEBUG, "devmeta updated in Hub");
	// 200: release if caught up, keep held if a newer change landed
	// mid-flight (generation counter decides)
	pv_wakelock_devmeta_acked(true);
out:
	if (body)
		free(body);
	pv_pantahub_evaluate_state();
}

void pv_pantahub_proto_set_devmeta()
{
	pv_log(TRACE, "sending devmeta to Hub");

	if (!session.token) {
		pv_log(ERROR, "session must be opened first");
		return;
	}

	if (session.set_devmeta_active) {
		pv_log(DEBUG,
		       "set_devmeta_active = true; skip sending another request...");
		return;
	}

	char uri[256];
	snprintf(uri, sizeof(uri), "/devices/%s/device-meta",
		 pv_config_get_str(PH_CREDS_ID));

	char *json = pv_metadata_get_device_meta_string();
	if (!json) {
		pv_log(ERROR, "could not get devmeta JSON");
		return;
	}

	if (!_devmeta_gate_pass(json)) {
		pv_log(TRACE,
		       "devmeta unchanged beyond threshold; not sending");
		goto out;
	}

	if (!_send_by_endpoint(EVHTTP_REQ_PUT, uri, NULL, session.token, json,
			       _recv_set_devmeta_cb, NULL, NULL)) {
		session.set_devmeta_active = 1;
		free(devmeta_gate.inflight);
		devmeta_gate.inflight = strdup(json);
		// snapshot the pending generation at PUT send time so a change
		// landing before the 200 is not wrongly cleared
		pv_wakelock_devmeta_sent();
	}

out:
	free(json);
}

static void _recv_get_pending_steps_cb(struct evhttp_request *req, void *ctx)
{
	char *body = NULL, *state_json = NULL;
	struct pv_step step;
	memset(&step, 0, sizeof(step));
	pv_log(TRACE, "run event: cb=%p", (void *)_recv_get_pending_steps_cb);

	session.get_pending_steps_active = 0;

	// the update-check roundtrip completed; release either way
	pv_wakelock_release(WL_UPDATE_CHECK);

	// drive the managed wake window: non-NULL req means it reached Hub
	// (network up); NULL is a connection failure, so the window retries
	pv_wakelock_poll_round_done(req != NULL);

	// if there is an update and its not final we dont process more steps
	if (pv_update_get_rev() && !pv_update_is_final()) {
		pv_log(WARN,
		       "update is still not finished. defering to process new steps from hub ...");
		return;
	}

	if (_recv_buffer(req, &body)) {
		pv_log(WARN, "GET pending steps auth failed");
		goto out;
	}
	if (!body) {
		pv_log(WARN, "GET pending steps received empty body");
		goto out;
	}

	state_json = pv_pantahub_msg_parse_next_step(body);
	if (!state_json)
		goto out;

	pv_pantahub_msg_parse_step(state_json, &step);
	if (!step.rev) {
		pv_log(WARN, "could not parse rev from step");
		goto out;
	}

	pv_pantahub_msg_print_step(&step);
	pv_update_start_install(step.rev, step.progress, step.state,
				pv_pantahub_queue_progress);
out:
	pv_pantahub_msg_clean_step(&step);
	if (state_json)
		free(state_json);
	if (body)
		free(body);
	pv_pantahub_evaluate_state();
}

void pv_pantahub_proto_get_pending_steps()
{
	pv_log(TRACE, "requesting for pending steps from Hub");

	if (!session.token) {
		pv_log(ERROR, "session must be opened first");
		return;
	}

	if (session.get_pending_steps_active) {
		pv_log(DEBUG,
		       "get_pending_steps_active; skip sending another request...");
		return;
	}

	char uri[256];
	snprintf(uri, sizeof(uri), "/trails/%s/steps%s",
		 pv_config_get_str(PH_CREDS_ID), QUERY_PENDING_STEPS);

	if (!_send_by_endpoint(EVHTTP_REQ_GET, uri, NULL, session.token, NULL,
			       _recv_get_pending_steps_cb, NULL, NULL)) {
		session.get_pending_steps_active = 1;
		// keep the device awake for one poll roundtrip; released in
		// _recv_get_pending_steps_cb on success or failure
		pv_wakelock_acquire(WL_UPDATE_CHECK);
	}
}

static void _recv_get_step_status_cb(struct evhttp_request *req, void *ctx)
{
	char *body = NULL, *status = NULL;

	pv_log(TRACE, "run event: cb=%p", (void *)_recv_get_step_status_cb);

	session.get_step_active = false;

	if (_recv_buffer(req, &body)) {
		pv_log(DEBUG, "GET step status failed");
		goto out;
	}
	if (!body) {
		pv_log(DEBUG, "GET step status received empty body");
		goto out;
	}

	status = pv_pantahub_msg_parse_step_progress_status(body);
	if (!status) {
		pv_log(DEBUG, "could not parse step progress status");
		goto out;
	}

	pv_log(DEBUG, "step '%s' status on Hub: %s", pv_update_get_rev(),
	       status);
	if (!pv_str_matches(status, strlen(status), "CANCEL",
			    strlen("CANCEL"))) {
		// only now report download progress: a PUT racing the poll
		// would overwrite a CANCEL that landed since the last tick
		if (pv_update_is_downloading())
			pv_update_report_download_progress();
		goto out;
	}

	pv_log(INFO, "Hub requested cancel of rev '%s'", pv_update_get_rev());
	pv_pantahub_proto_cancel_transfers();
	pv_update_cancel();
out:
	if (status)
		free(status);
	if (body)
		free(body);
	pv_pantahub_evaluate_state();
}

int pv_pantahub_proto_get_step_status(void)
{
	char *rev;

	if (!session.token) {
		pv_log(ERROR, "session must be opened first");
		return -1;
	}

	if (session.get_step_active) {
		pv_log(DEBUG,
		       "get_step_active = true; skip sending another request...");
		return -1;
	}

	rev = pv_update_get_rev();
	if (!rev || pv_storage_is_revision_devmode(rev))
		return -1;

	char uri[256];
	snprintf(uri, sizeof(uri), "/trails/%s/steps/%s",
		 pv_config_get_str(PH_CREDS_ID), rev);

	if (_send_by_endpoint(EVHTTP_REQ_GET, uri, NULL, session.token, NULL,
			      _recv_get_step_status_cb, NULL, NULL))
		return -1;

	session.get_step_active = true;
	return 0;
}

void pv_pantahub_proto_init_object_transfer()
{
	if (!_is_object_transfer_list_empty())
		pv_log(WARN, "object transfer list found not empty");

	_free_object_transfer_list(&session.object_transfer_list);
}

void pv_pantahub_proto_cancel_transfers(void)
{
	struct pv_object_transfer *o, *tmp;

	dl_list_for_each_safe(o, tmp, &session.object_transfer_list,
			      struct pv_object_transfer, list)
	{
		// evhttp_cancel_request() never runs done_cb, so free our own
		// bookkeeping here instead of waiting for it
		if (o->active && o->req)
			pv_event_rest_cancel_request(o->req);
		free(o->dl_ctx);
		dl_list_del(&o->list);
		free(o);
	}
}

static void _recv_get_object_metadata_cb(struct evhttp_request *req, void *ctx)
{
	char *body = NULL;
	int res;
	const char *id_ref = (char *)ctx;

	struct pv_object_metadata object_metadata;
	memset(&object_metadata, 0, sizeof(object_metadata));

	pv_log(TRACE, "run event: cb=%p", (void *)_recv_get_object_metadata_cb);

	_remove_object_transfer(id_ref);

	if (_recv_buffer(req, &body)) {
		pv_log(WARN, "GET object metadata failed");
		goto out;
	}
	if (!body) {
		pv_log(WARN, "GET object metadata received empty body");
		goto out;
	}

	pv_pantahub_msg_parse_object_metadata(body, &object_metadata);
	if (!object_metadata.geturl) {
		pv_log(WARN, "could not parse object metadata");
		goto out;
	}
	pv_pantahub_msg_print_object_metadata(&object_metadata);

	pv_update_set_object_metadata(object_metadata.sha256sum,
				      object_metadata.size,
				      object_metadata.geturl);

	pv_log(DEBUG, "object metadata updated from Hub");
out:
	pv_pantahub_msg_clean_object_metadata(&object_metadata);
	if (body)
		free(body);
	pv_pantahub_evaluate_state();
}

static int _get_object_metadata(const char *id_ref,
				struct evhttp_request **out_req)
{
	pv_log(DEBUG, "requesting object '%s' metadata from Hub", id_ref);

	if (!session.token) {
		pv_log(ERROR, "session must be opened first");
		return -1;
	}

	char uri[256];
	snprintf(uri, sizeof(uri), "/objects/%s", id_ref);

	return _send_by_endpoint(EVHTTP_REQ_GET, uri, NULL, session.token, NULL,
				 _recv_get_object_metadata_cb, (void *)id_ref,
				 out_req);
}

int pv_pantahub_proto_get_objects_metadata()
{
	int ret = -1;
	unsigned int count = 0;
	struct pv_object_transfer *o, *tmp;

	if (_init_object_transfer_unrecorded()) {
		pv_log(WARN,
		       "could not init object transfer list with unrecorded objects");
		return -1;
	}

	dl_list_for_each_safe(o, tmp, &session.object_transfer_list,
			      struct pv_object_transfer, list)
	{
		if (!o->active) {
			if (!_get_object_metadata(o->id_ref, &o->req))
				o->active = true;
		}

		count++;
		if (count >= pv_config_get_int(PH_UPDATER_TRANSFER_MAX_COUNT))
			break;
	}

	return 0;
}

static void _recv_get_object_chunk_cb(struct evhttp_request *req, void *ctx)
{
	char path[PATH_MAX];
	size_t written = 0;
	struct pv_object_download_ctx *dctx =
		(struct pv_object_download_ctx *)ctx;
	struct pv_object_transfer *o;

	pv_log(TRACE, "run event: cb=%p", (void *)_recv_get_object_chunk_cb);

	pv_storage_set_object_download_path(path, PATH_MAX, dctx->id_ref);

	// on the first chunk of the response, check whether the Hub actually
	// honored our Range request; if it didn't (plain 200, or 416 because
	// our on-disk partial no longer lines up), fall back gracefully by
	// discarding the stale partial before this (full) body gets appended
	if (!dctx->checked_response) {
		dctx->checked_response = true;

		int code = evhttp_request_get_response_code(req);
		if (dctx->sent_range && code != 206) {
			pv_log(DEBUG,
			       "object '%s': Hub did not resume (status %d), restarting download from scratch",
			       dctx->id_ref, code);
			pv_fs_path_remove(path, false);
		}
	}

	if (pv_event_rest_recv_chunk_path(req, path, &written))
		return;

	o = _search_object_transfer(dctx->id_ref);
	if (o)
		o->received += written;
	pv_update_add_downloaded((off_t)written);
}

static void _recv_get_object_done_cb(struct evhttp_request *req, void *ctx)
{
	char path[PATH_MAX];
	size_t written = 0;
	int res;
	struct pv_object_download_ctx *dctx =
		(struct pv_object_download_ctx *)ctx;
	const char *id_ref = dctx->id_ref;
	struct pv_object_transfer *o;
	off_t received = 0;

	pv_log(TRACE, "run event: cb=%p", (void *)_recv_get_object_done_cb);

	pv_storage_set_object_download_path(path, PATH_MAX, id_ref);
	res = pv_event_rest_recv_done_path(req, path, &written);
	_count_result(res == 206 ? 200 : res);

	// account the final flush; read received before _remove frees the transfer
	o = _search_object_transfer(id_ref);
	if (o) {
		o->received += written;
		received = o->received;
	}
	pv_update_add_downloaded((off_t)written);

	_remove_object_transfer(id_ref);

	if (res == 401) {
		// token expired mid-transfer: the bytes we have are still
		// good, just re-auth and resume from here next attempt
		pv_log(WARN, "GET object unauthorized");
		_free_token();
		pv_update_add_downloaded(
			-received); // roll back in-flight counter
		goto out_keep;
	}
	if (res != 200 && res != 206) {
		// transient/network failure: keep the partial file so the
		// next attempt can resume with a Range request
		pv_log(WARN, "GET object returned %d, will resume next attempt",
		       res);
		pv_update_add_downloaded(
			-received); // roll back in-flight counter
		goto out_keep;
	}
	pv_log(DEBUG, "object downloaded from Hub (status %d)", res);

	if (pv_update_install_object(path)) {
		// install failed (e.g. checksum mismatch): the bytes we have
		// are actually wrong, so they must not be resumed from
		pv_log(WARN, "object download failed");
		pv_update_add_downloaded(
			-received); // roll back in-flight counter
		goto out_delete;
	}

out_delete:
	pv_fs_path_remove(path, false);
out_keep:
	pv_pantahub_evaluate_state();
	free(dctx);
}

static int _get_object(const char *geturl, const char *id_ref,
		       struct evhttp_request **out_req,
		       struct pv_object_download_ctx **out_ctx)
{
	char path[PATH_MAX];
	off_t existing;
	int res;
	struct pv_object_download_ctx *dctx;

	if (!geturl || !id_ref)
		return -1;

	pv_storage_set_object_download_path(path, PATH_MAX, id_ref);

	// objects are immutable and content-addressed by sha256, so any
	// partial file already at this path (from a prior failed attempt) is
	// always safe to resume from
	existing = pv_fs_path_get_size(path);
	if (existing < 0)
		existing = 0;

	dctx = calloc(1, sizeof(*dctx));
	if (!dctx)
		return -1;
	dctx->id_ref = id_ref;
	dctx->sent_range = (existing > 0);

	if (existing > 0) {
		pv_log(DEBUG,
		       "requesting object '%s' from Hub, resuming from byte %jd",
		       id_ref, (intmax_t)existing);
		pv_update_add_resume(id_ref);
	} else {
		pv_log(DEBUG, "requesting object '%s' from Hub", id_ref);
	}

	res = pv_event_rest_send_by_url(
		EVHTTP_REQ_GET, geturl, _recv_get_object_chunk_cb,
		_recv_get_object_done_cb, (void *)dctx, out_req,
		pv_config_get_int(PH_UPDATER_DOWNLOAD_RATE_LIMIT), existing);
	_count_request(res);
	if (res) {
		free(dctx);
		return -1;
	}

	*out_ctx = dctx;

	return 0;
}

int pv_pantahub_proto_get_objects()
{
	int ret = -1;
	unsigned int count = 0;
	char *geturl;
	struct pv_object_transfer *o, *tmp;

	if (_init_object_transfer_unavailable()) {
		pv_log(WARN,
		       "could not init object transfer list with unavailable objects");
		return -1;
	}

	dl_list_for_each_safe(o, tmp, &session.object_transfer_list,
			      struct pv_object_transfer, list)
	{
		if (!o->active) {
			geturl = pv_update_get_object_geturl(o->id_ref);
			if (!_get_object(geturl, o->id_ref, &o->req,
					 &o->dl_ctx))
				o->active = true;
		}

		count++;
		if (count >= pv_config_get_int(PH_UPDATER_TRANSFER_MAX_COUNT))
			break;
	}

	return 0;
}

static struct pv_progress *_new_progress(const char *rev, const char *progress)
{
	struct pv_progress *p;
	p = calloc(1, sizeof(struct pv_progress));
	if (!p)
		return NULL;

	p->rev = strdup(rev);
	p->body = strdup(progress);

	return p;
}

static void _free_progress(struct pv_progress *p)
{
	if (!p)
		return;

	if (p->rev)
		free(p->rev);
	if (p->body)
		free(p->body);
	free(p);
}

static void _put_progress(const char *rev, const char *progress);

static void _recv_put_progress_cb(struct evhttp_request *req, void *ctx)
{
	pv_log(TRACE, "run event: cb=%p", (void *)_recv_put_progress_cb);

	session.put_progress_active = false;
	if (session.next_progress) {
		// we are done with the current progress, so we send request for queued one
		pv_log(DEBUG, "clearing progress queue");
		_put_progress(session.next_progress->rev,
			      session.next_progress->body);
		_free_progress(session.next_progress);
		session.next_progress = NULL;
	}

	char *body = NULL;
	if (_recv_buffer(req, &body)) {
		pv_log(WARN, "PUT progress failed");
		goto out;
	}

	pv_log(DEBUG, "progress updated in Hub");
out:
	if (body)
		free(body);
	pv_pantahub_evaluate_state();
}

static void _put_progress(const char *rev, const char *progress)
{
	if (!rev || !progress)
		return;

	pv_log(DEBUG, "sending progress to Hub");

	if (!session.token) {
		pv_log(WARN, "session must be opened first");
		return;
	}

	char uri[4096];
	snprintf(uri, sizeof(uri), "/trails/%s/steps/%s/progress",
		 pv_config_get_str(PH_CREDS_ID), rev);

	if (!_send_by_endpoint(EVHTTP_REQ_PUT, uri, NULL, session.token,
			       progress, _recv_put_progress_cb, NULL, NULL))
		session.put_progress_active = true;
}

void pv_pantahub_proto_queue_progress(const char *rev, const char *progress)
{
	struct pv_progress *p;

	if (!rev || !progress)
		return;

	if (!session.put_progress_active) {
		_put_progress(rev, progress);
		// put failed, but we have another progress in queue
		if (!session.put_progress_active && session.next_progress) {
			pv_log(DEBUG, "clearing progress queue");
			_put_progress(session.next_progress->rev,
				      session.next_progress->body);
			_free_progress(session.next_progress);
			session.next_progress = NULL;
		}
	} else {
		pv_log(DEBUG, "queueing progress");
		// discard any queued progress to make room for new one
		_free_progress(session.next_progress);
		session.next_progress = _new_progress(rev, progress);
	}
}

/* --- sync functions --- */

static struct pv_object_sync *_search_object_sync(const char *id)
{
	struct pv_object_sync *o, *tmp;

	dl_list_for_each_safe(o, tmp, &session.object_sync_list,
			      struct pv_object_sync, list)
	{
		if (!strcmp(o->id, id))
			return o;
	}

	return NULL;
}

static void _free_object_sync_list()
{
	struct pv_object_sync *o, *tmp;

	dl_list_for_each_safe(o, tmp, &session.object_sync_list,
			      struct pv_object_sync, list)
	{
		if (o->active && o->req)
			pv_event_rest_cancel_request(o->req);
		dl_list_del(&o->list);
		if (o->id)
			free(o->id);
		if (o->name)
			free(o->name);
		if (o->puturl)
			free(o->puturl);
		free(o);
	}
}

void pv_pantahub_proto_free_sync()
{
	_free_object_sync_list();
	session.sync_initialized = false;
	if (session.post_trail_active && session.post_trail_req)
		pv_event_rest_cancel_request(session.post_trail_req);
	session.post_trail_active = false;
	session.post_trail_req = NULL;
	pv_wakelock_release(WL_SYNC);
}

void pv_pantahub_proto_init_sync()
{
	struct pantavisor *pv;
	struct pv_object *o;
	struct pv_object_sync *s;
	char objpath[PATH_MAX];
	struct stat st;
	char *nv_list;

	if (session.sync_initialized)
		return;

	pv = pv_get_instance();
	if (!pv || !pv->state) {
		pv_log(ERROR, "no pantavisor state available");
		return;
	}

	nv_list = pv_state_get_novalidate_list(pv->state);

	pv_objects_iter_begin(pv->state, o)
	{
		if (_search_object_sync(o->id))
			continue;

		pv_paths_storage_object(objpath, PATH_MAX, o->id);
		if (stat(objpath, &st) < 0) {
			pv_log(WARN, "could not stat object '%s'", o->id);
			continue;
		}

		s = calloc(1, sizeof(struct pv_object_sync));
		if (!s)
			continue;

		s->id = strdup(o->id);
		s->name = strdup(o->name);
		if (!s->id || !s->name) {
			free(s->id);
			free(s->name);
			free(s);
			continue;
		}
		s->size = st.st_size;
		if (pv_state_is_object_validated(pv->state, nv_list, o->name,
						 o->id))
			s->state = PV_OBJECT_SYNC_PENDING;
		else
			s->state = PV_OBJECT_SYNC_NEED_HASH;
		s->active = false;
		s->puturl = NULL;

		dl_list_add_tail(&session.object_sync_list, &s->list);
	}
	pv_objects_iter_end;

	if (nv_list)
		free(nv_list);

	session.sync_initialized = true;
	pv_log(DEBUG, "sync initialized");
}

int pv_pantahub_proto_hash_objects()
{
	struct pv_object_sync *o, *tmp;
	char objpath[PATH_MAX];

	dl_list_for_each_safe(o, tmp, &session.object_sync_list,
			      struct pv_object_sync, list)
	{
		if (o->state != PV_OBJECT_SYNC_NEED_HASH)
			continue;

		pv_paths_storage_object(objpath, PATH_MAX, o->id);
		if (pv_storage_validate_file_checksum(objpath, o->id)) {
			pv_log(INFO,
			       "object '%s' sha256 mismatch, probably writable image, skipping",
			       o->id);
			o->state = PV_OBJECT_SYNC_SKIPPED;
		} else {
			o->state = PV_OBJECT_SYNC_PENDING;
		}

		return 0;
	}

	return 1;
}

static void _recv_post_object_cb(struct evhttp_request *req, void *ctx)
{
	struct pv_object_sync *s = (struct pv_object_sync *)ctx;
	char *body = NULL;
	int res;

	pv_log(TRACE, "run event: cb=%p", (void *)_recv_post_object_cb);

	s->active = false;
	s->req = NULL;

	if (!req) {
		_count_result(-1);
		pv_log(WARN, "POST object '%s': no response", s->id);
		_on_request_unresponsive();
		goto out;
	}

	res = pv_event_rest_recv_buffer(req, &body, BODY_MAX_LEN);
	// the object already being on the Hub is not a failure
	_count_result(res == 409 ? 200 : res);
	if (res == -1) {
		pv_log(WARN, "POST object '%s': no response", s->id);
		_on_request_unresponsive();
		goto out;
	}

	_on_request_responsive();

	if (res == 409) {
		pv_log(INFO, "object '%s' already owned by user, skipping",
		       s->id);
		s->state = PV_OBJECT_SYNC_DONE;
	} else if (res == 200) {
		char *puturl = pv_pantahub_msg_parse_object_puturl(body);
		if (!puturl) {
			pv_log(WARN, "POST object '%s': no puturl in response",
			       s->id);
			goto out;
		}
		if (s->puturl)
			free(s->puturl);
		s->puturl = puturl;
		s->state = PV_OBJECT_SYNC_NEED_PUT;
		pv_log(DEBUG, "object '%s' registered, need PUT", s->id);
	} else if (res == 401) {
		pv_log(WARN, "POST object '%s': unauthorized", s->id);
		_free_token();
	} else {
		pv_log(WARN, "POST object '%s': returned %d, will retry", s->id,
		       res);
	}

out:
	if (body)
		free(body);
	pv_pantahub_evaluate_state();
}

static int _post_object(struct pv_object_sync *o)
{
	char *body;
	int ret;

	body = pv_pantahub_msg_ser_object_json(o->name, o->size, o->id);
	if (!body)
		return -1;

	ret = _send_by_endpoint(EVHTTP_REQ_POST, "/objects/", NULL,
				session.token, body, _recv_post_object_cb, o,
				&o->req);
	free(body);

	return ret;
}

static void _recv_put_object_cb(struct evhttp_request *req, void *ctx)
{
	struct pv_object_sync *s = (struct pv_object_sync *)ctx;
	char *body = NULL;
	int res;

	pv_log(TRACE, "run event: cb=%p", (void *)_recv_put_object_cb);

	s->active = false;
	s->req = NULL;

	if (!req) {
		_count_result(-1);
		pv_log(WARN, "PUT object '%s': no response", s->id);
		_on_request_unresponsive();
		goto out;
	}

	res = pv_event_rest_recv_buffer(req, &body, BODY_MAX_LEN);
	_count_result(res);
	if (res == -1) {
		pv_log(WARN, "PUT object '%s': no response", s->id);
		_on_request_unresponsive();
		goto out;
	}

	_on_request_responsive();

	if (res == 200) {
		pv_log(INFO, "object '%s' uploaded", s->id);
		s->state = PV_OBJECT_SYNC_DONE;
	} else if (res == 401) {
		pv_log(WARN, "PUT object '%s': unauthorized", s->id);
		_free_token();
	} else {
		pv_log(WARN,
		       "PUT object '%s': returned %d, will retry (puturl may have expired)",
		       s->id, res);
		/* reset to PENDING so we re-register and get a fresh puturl */
		s->state = PV_OBJECT_SYNC_PENDING;
		if (s->puturl) {
			free(s->puturl);
			s->puturl = NULL;
		}
	}

out:
	if (body)
		free(body);
	pv_pantahub_evaluate_state();
}

static int _put_object(struct pv_object_sync *o)
{
	char objpath[PATH_MAX];
	int res;

	pv_paths_storage_object(objpath, PATH_MAX, o->id);

	res = pv_event_rest_send_file_by_url(o->puturl, objpath, o->size,
					     _recv_put_object_cb, o, &o->req);
	_count_request(res);

	return res;
}

static int _send_objects(pv_object_sync_state_t state,
			 int (*send)(struct pv_object_sync *))
{
	struct pv_object_sync *o, *tmp;
	unsigned int count = 0;

	if (!session.token) {
		pv_log(ERROR, "session must be opened first");
		return -1;
	}

	dl_list_for_each_safe(o, tmp, &session.object_sync_list,
			      struct pv_object_sync, list)
	{
		if (o->active)
			count++;
	}

	dl_list_for_each_safe(o, tmp, &session.object_sync_list,
			      struct pv_object_sync, list)
	{
		if (count >= (unsigned int)pv_config_get_int(
				     PH_UPDATER_TRANSFER_MAX_COUNT))
			break;

		if (o->active || o->state != state)
			continue;

		if (!send(o)) {
			o->active = true;
			count++;
		}
	}

	return 0;
}

int pv_pantahub_proto_post_objects()
{
	return _send_objects(PV_OBJECT_SYNC_PENDING, _post_object);
}

int pv_pantahub_proto_put_objects()
{
	return _send_objects(PV_OBJECT_SYNC_NEED_PUT, _put_object);
}

static bool _is_any_object_sync(pv_object_sync_state_t state)
{
	struct pv_object_sync *o, *tmp;

	dl_list_for_each_safe(o, tmp, &session.object_sync_list,
			      struct pv_object_sync, list)
	{
		if (o->state == state)
			return true;
	}

	return false;
}

bool pv_pantahub_proto_is_sync_posting()
{
	return !session.sync_initialized ||
	       _is_any_object_sync(PV_OBJECT_SYNC_NEED_HASH) ||
	       _is_any_object_sync(PV_OBJECT_SYNC_PENDING);
}

bool pv_pantahub_proto_is_sync_putting()
{
	return _is_any_object_sync(PV_OBJECT_SYNC_NEED_PUT);
}

static void _recv_post_trail_cb(struct evhttp_request *req, void *ctx)
{
	char *body = NULL;
	int res;

	pv_log(TRACE, "run event: cb=%p", (void *)_recv_post_trail_cb);

	session.post_trail_active = false;
	session.post_trail_req = NULL;

	if (!req) {
		_count_result(-1);
		pv_log(WARN, "POST /trails/: no response");
		_on_request_unresponsive();
		goto out;
	}

	res = pv_event_rest_recv_buffer(req, &body, BODY_MAX_LEN);
	_count_result(res);
	if (res == -1) {
		pv_log(WARN, "POST /trails/: no response");
		_on_request_unresponsive();
		goto out;
	}

	_on_request_responsive();

	if (res == 200) {
		pv_log(INFO, "factory revision pushed to Hub");
		pv_pantahub_proto_free_sync();
		// no need to GET /trails/ again
		session.trails_status = PV_TRAILS_STATUS_SYNCED;
	} else if (res == 401) {
		pv_log(WARN, "POST /trails/: unauthorized");
		_free_token();
	} else {
		pv_log(WARN, "POST /trails/: returned %d, will retry", res);
	}

out:
	if (body)
		free(body);
	pv_pantahub_evaluate_state();
}

void pv_pantahub_proto_post_trail()
{
	struct pantavisor *pv;
	char *json;

	if (!session.token) {
		pv_log(ERROR, "session must be opened first");
		return;
	}

	if (session.post_trail_active) {
		pv_log(DEBUG, "post_trail already active, skipping");
		return;
	}

	pv = pv_get_instance();
	if (!pv || !pv->state) {
		pv_log(ERROR, "no pantavisor state available");
		return;
	}

	json = pv_storage_get_state_json(pv->state->rev);
	if (!json) {
		pv_log(ERROR, "could not read state json");
		return;
	}

	if (!_send_by_endpoint(EVHTTP_REQ_POST, "/trails/", NULL, session.token,
			       json, _recv_post_trail_cb, NULL,
			       &session.post_trail_req)) {
		session.post_trail_active = true;
		pv_log(DEBUG, "POST /trails/ sent");
	}

	free(json);
}

static bool *_logs_active(pv_logs_req_t which)
{
	return which == PV_LOGS_PUSH ? &session.post_logs_push_active :
				       &session.post_logs_range_active;
}

static struct evhttp_request **_logs_req(pv_logs_req_t which)
{
	return which == PV_LOGS_PUSH ? &session.post_logs_push_req :
				       &session.post_logs_range_req;
}

static void _cancel_logs(pv_logs_req_t which)
{
	if (*_logs_active(which) && *_logs_req(which))
		pv_event_rest_cancel_request(*_logs_req(which));
	*_logs_active(which) = false;
	*_logs_req(which) = NULL;
}

static void _recv_post_logs_cb(struct evhttp_request *req, void *ctx)
{
	pv_logs_req_t which = (pv_logs_req_t)(intptr_t)ctx;
	char *body = NULL;
	int res;

	pv_log(TRACE, "run event: cb=%p", (void *)_recv_post_logs_cb);

	*_logs_active(which) = false;
	*_logs_req(which) = NULL;

	res = _recv_buffer_status(req, &body);
	pv_pantahub_logger_on_posted(which, res, body);

	free(body);
	// a 401 or 403 dropped the token: the client has to log in again
	pv_pantahub_evaluate_state();
}

int pv_pantahub_proto_post_logs(pv_logs_req_t which, const char *json)
{
	if (!session.token) {
		pv_log(DEBUG, "session must be opened first");
		return -1;
	}

	if (*_logs_active(which)) {
		pv_log(DEBUG,
		       "POST /logs/ already active; skip sending another");
		return -1;
	}

	if (_send_by_endpoint(EVHTTP_REQ_POST, "/logs/", NULL, session.token,
			      json, _recv_post_logs_cb, (void *)(intptr_t)which,
			      _logs_req(which)))
		return -1;

	*_logs_active(which) = true;

	return 0;
}

bool pv_pantahub_proto_is_posting_logs(pv_logs_req_t which)
{
	return *_logs_active(which);
}

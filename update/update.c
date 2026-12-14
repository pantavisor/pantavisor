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
#include <string.h>

#include "update/update.h"
#include "update/update_progress.h"
#include "update/update_struct.h"

#include "bootloader.h"
#include "metadata.h"
#include "objects.h"
#include "paths.h"
#include "signature.h"
#include "storage.h"

#include "logserver/logserver.h"

#include "power/wakelock.h"

#include "parser/parser.h"

#include "utils/fs.h"
#include "utils/str.h"

#define MODULE_NAME "update"
#define pv_log(level, msg, ...) vlog(MODULE_NAME, level, msg, ##__VA_ARGS__)
#include "log.h"

#define FACTORY_REVISION "0"

static struct pv_update *_get_update_instance()
{
	struct pantavisor *pv = pv_get_instance();
	if (!pv)
		return NULL;

	return pv->update;
}

static void _call_report_cb(const char *rev, const char *progress_str)
{
	if (!progress_str)
		return;

	pv_log(DEBUG, "report progress for rev '%s': '%s'", rev, progress_str);

	// save progress in disk
	pv_storage_set_rev_progress(rev, progress_str);

	struct pv_update *u = _get_update_instance();
	if (!u || !u->report_cb)
		return;

	// the Hub does not know devmode revisions
	if (pv_storage_is_revision_devmode(rev))
		return;

	// send progress to hub
	u->report_cb(rev, progress_str);
}

static struct pv_update *
_update_new(const char *rev, void (*report_cb)(const char *, const char *))
{
	struct pv_update *u = calloc(1, sizeof(struct pv_update));
	if (!u)
		return NULL;

	u->rev = strdup(rev);
	u->transition = PV_SYSTEM_TRANSITION_REBOOT;
	u->report_cb = report_cb;
	pv_update_progress_init(&u->progress, u->rev, _call_report_cb);

	return u;
}

static void _free_update(struct pv_update *update)
{
	if (!update)
		return;

	if (update->rev)
		free(update->rev);
	if (update->progress.msg)
		free(update->progress.msg);
	if (update->progress.logs)
		free(update->progress.logs);
	free(update->progress.logged_msg);
	if (update->state)
		pv_state_free(update->state);

	free(update);
}

static void _reset_object_list_retries(struct pv_update *update)
{
	if (!update)
		return;

	update->object_list_retries = 0;
}

static int _enroll_object_list(struct pv_update *update)
{
	update->object_list_retries++;
	pv_log(DEBUG, "enroll object list retry count %d",
	       update->object_list_retries);

	// if we are listing more than once, we start counting as an update retry
	if (update->object_list_retries > 1) {
		update->progress.retries++;
		pv_log(DEBUG, "update retry count %d",
		       update->progress.retries);

		if (update->progress.retries >
		    pv_config_get_int(PV_REVISION_RETRIES)) {
			pv_log(WARN, "max update retries eached");
			return -1;
		}
	}

	return 0;
}

static void _finish_update_installation()
{
	struct pv_update *u = _get_update_instance();
	if (!u)
		return;

	struct pv_state *s = u->state;
	if (!s)
		return;

	if (pv_state_prepare_run(s)) {
		pv_log(WARN, "could not prepare state to be run");
		pv_update_progress_set(&u->progress,
				       PV_UPDATE_PROGRESS_STATUS_ERROR,
				       PV_UPDATE_PROGRESS_MSG_INTERNAL_ERROR);
		return;
	}

	int bl_rv = pv_bootloader_install_update(u->rev);
	if (bl_rv < 0) {
		pv_log(WARN, "could not set bootloader with new update info");
		pv_update_progress_set(&u->progress,
				       PV_UPDATE_PROGRESS_STATUS_ERROR,
				       PV_UPDATE_PROGRESS_MSG_INTERNAL_ERROR);
		return;
	}

	// a devmode revision that is run again must not fall back right away
	if (pv_storage_is_revision_devmode(u->rev) &&
	    pv_bootloader_rearm_try(u->rev) < 0) {
		pv_update_progress_set(&u->progress,
				       PV_UPDATE_PROGRESS_STATUS_ERROR,
				       PV_UPDATE_PROGRESS_MSG_INTERNAL_ERROR);
		return;
	}

	u->transition = pv_run_update();

	/* Bootloader can force reboot (e.g. pv_rev.txt overflow) */
	if (bl_rv > 0 && u->transition == PV_SYSTEM_TRANSITION_NONREBOOT) {
		pv_log(INFO,
		       "bootloader requests forced reboot for this update");
		pv_issue_reboot();
		u->transition = PV_SYSTEM_TRANSITION_REBOOT;
	}

	switch (u->transition) {
	case PV_SYSTEM_TRANSITION_REBOOT:
		pv_update_progress_set(&u->progress,
				       PV_UPDATE_PROGRESS_STATUS_INPROGRESS,
				       PV_UPDATE_PROGRESS_MSG_REBOOT);
		return;
	case PV_SYSTEM_TRANSITION_NONREBOOT:
		pv_update_progress_set(&u->progress,
				       PV_UPDATE_PROGRESS_STATUS_INPROGRESS,
				       PV_UPDATE_PROGRESS_MSG_TRANSITION);
		return;
	default:
		pv_log(WARN, "invalid transition '%s'",
		       pv_system_transition_str(u->transition));
		break;
	}

	pv_update_progress_set(&u->progress, PV_UPDATE_PROGRESS_STATUS_ERROR,
			       PV_UPDATE_PROGRESS_MSG_INTERNAL_ERROR);
}

void pv_update_start_install(const char *rev, const char *progress_hub,
			     const char *state,
			     void (*report_cb)(const char *, const char *))
{
	int res;
	char *progress_str = NULL;
	struct pantavisor *pv = pv_get_instance();

	if (!rev || !state)
		goto out;

	pv_log(DEBUG, "evaluating whether update from rev '%s' can be started",
	       rev);

	if (pv->update) {
		pv_log(WARN,
		       "trying to start an update but another one is already running");
		goto out;
	}

	struct pv_update *u = _update_new(rev, report_cb);
	if (!u)
		goto out;
	pv->update = u;

	pv_log(DEBUG, "checking existing progress data from disk");

	progress_str = pv_storage_get_rev_progress(rev);
	if (!progress_str && progress_hub) {
		pv_log(DEBUG,
		       "could not get progress from disk, using progress from Hub");
		progress_str = strdup(progress_hub);
		pv_update_progress_parse(progress_str, &u->progress);
	} else if (progress_str) {
		pv_log(DEBUG, "progress from disk found, checking if final");
		pv_update_progress_parse(progress_str, &u->progress);
		if (pv_update_is_final()) {
			pv_log(WARN, "progress already in a final state");
			_call_report_cb(u->rev, progress_str);
			goto out;
		} else {
			pv_log(DEBUG, "progress not final, queueing again");
		}
	} else {
		pv_log(DEBUG,
		       "could not get progress neither from disk nor from Hub, using default");
	}

	pv_log(INFO, "queueing update");
	pv_update_progress_set(&u->progress, PV_UPDATE_PROGRESS_STATUS_QUEUED,
			       PV_UPDATE_PROGRESS_MSG_QUEUED);

	pv_log(INFO, "verifying update");

	u->progress.retries++;

	pv_log(DEBUG, "update retry count %d", u->progress.retries);

	if (u->progress.retries >= pv_config_get_int(PV_REVISION_RETRIES)) {
		pv_log(WARN, "max update retries eached");
		pv_update_progress_set(&u->progress,
				       PV_UPDATE_PROGRESS_STATUS_WONTGO,
				       PV_UPDATE_PROGRESS_MSG_NO_PROCESSING);
		goto out;
	}

	sign_state_res_t sres;
	sres = pv_signature_verify(state);
	if (sres != SIGN_STATE_OK) {
		pv_log(WARN, "signature validation failed: %s",
		       pv_signature_sign_state_str(sres));
		pv_update_progress_set_str(&u->progress,
					   PV_UPDATE_PROGRESS_STATUS_WONTGO,
					   pv_signature_sign_state_str(sres));
		goto out;
	}
	u->state = pv_parser_get_state(state, rev);
	if (!u->state) {
		pv_log(WARN, "state parse failed");
		pv_update_progress_set(&u->progress,
				       PV_UPDATE_PROGRESS_STATUS_WONTGO,
				       PV_UPDATE_PROGRESS_MSG_NO_PARSE);
		goto out;
	}
	_reset_object_list_retries(u);

	pv_log(INFO, "starting update");

	// hold the device awake across download, install and the post-boot
	// test/commit phase; released in pv_update_finish
	pv_wakelock_acquire(WL_UPDATE);
	u->wakelock_held = true;

	pv_logserver_start_update(rev);
	u->logserver_started = true;

	if (pv_storage_install_state_json(state, rev)) {
		pv_update_progress_set(&u->progress,
				       PV_UPDATE_PROGRESS_STATUS_WONTGO,
				       PV_UPDATE_PROGRESS_MSG_INTERNAL_ERROR);
		goto out;
	}

	if (pv_state_are_all_objects_installed(u->state)) {
		pv_log(DEBUG,
		       "all objects already installed: _finish_update_installation");
		_finish_update_installation();
	}
out:
	free(progress_str);
	if (pv_update_is_final())
		pv_update_finish();
}

static void _finish_object_metadata_setting()
{
	off_t update_size, free_size;

	struct pv_update *u = _get_update_instance();
	if (!u)
		return;

	update_size = pv_update_progress_get_size(&u->progress);
	pv_log(INFO, "update size %jd B", update_size);
	free_size = pv_storage_gc_run_needed(update_size);

	if (update_size > free_size) {
		pv_log(WARN, "free space only %jd B", free_size);
		pv_update_progress_set_str(
			&u->progress, PV_UPDATE_PROGRESS_STATUS_WONTGO,
			"Space required %jd B, available %jd B", update_size,
			free_size);
		return;
	}

	_reset_object_list_retries(u);
	pv_update_progress_start_download(&u->progress);
}

void pv_update_get_unrecorded_objects(char ***objects)
{
	struct pv_state *s;
	struct pv_update *u = _get_update_instance();
	if (!u)
		goto out;

	s = u->state;
	if (!s) {
		pv_update_progress_set(&u->progress,
				       PV_UPDATE_PROGRESS_STATUS_ERROR,
				       PV_UPDATE_PROGRESS_MSG_INTERNAL_ERROR);
		goto out;
	}

	if (pv_state_are_all_objects_recorded(s)) {
		pv_log(WARN,
		       "trying to get unrecorded objects, but they are all already recorded");
		*objects = calloc(sizeof(char *), 1);
		_finish_object_metadata_setting();
		goto out;
	}

	if (_enroll_object_list(u)) {
		pv_update_progress_set(&u->progress,
				       PV_UPDATE_PROGRESS_STATUS_WONTGO,
				       PV_UPDATE_PROGRESS_MSG_NO_DOWNLOAD);
		goto out;
	}

	pv_update_progress_start_record(&u->progress);

	*objects = pv_state_get_unrecorded_objects(s);
out:
	if (pv_update_is_final())
		pv_update_finish();
}

void pv_update_set_object_metadata(const char *sha256sum, off_t size,
				   const char *geturl)
{
	off_t free_size = 0;

	struct pv_update *u = _get_update_instance();
	if (!u)
		return;

	struct pv_state *s = u->state;
	if (!s)
		return;

	pv_log(DEBUG,
	       "set object metadata: size=%jd sha256sum='%s' geturl='%s'", size,
	       sha256sum, geturl);

	if (!pv_storage_is_object_installed(sha256sum))
		pv_update_progress_add_size(&u->progress, size);
	else
		pv_log(DEBUG, "object '%s' already installed", sha256sum);

	pv_state_set_object_metadata(s, sha256sum, geturl, size);
	if (!pv_state_are_all_objects_recorded(s))
		goto out;

	pv_log(DEBUG, "every objects metadata recorded");

	_finish_object_metadata_setting();
out:
	if (pv_update_is_final())
		pv_update_finish();
}

void pv_update_get_unavailable_objects(char ***objects)
{
	struct pv_state *s;
	struct pv_update *u = _get_update_instance();
	if (!u)
		goto out;

	s = u->state;
	if (!s) {
		pv_update_progress_set(&u->progress,
				       PV_UPDATE_PROGRESS_STATUS_ERROR,
				       PV_UPDATE_PROGRESS_MSG_INTERNAL_ERROR);
		goto out;
	}

	if (pv_state_are_all_objects_installed(s)) {
		pv_log(DEBUG, "all objects installed; returning empty list");
		// set objects to zero length if all went well (e.g. no error)
		*objects = calloc(sizeof(char *), 1);
		goto out;
	}

	if (_enroll_object_list(u)) {
		pv_update_progress_set(&u->progress,
				       PV_UPDATE_PROGRESS_STATUS_WONTGO,
				       PV_UPDATE_PROGRESS_MSG_NO_DOWNLOAD);
		goto out;
	}

	pv_update_progress_set(&u->progress,
			       PV_UPDATE_PROGRESS_STATUS_DOWNLOADING,
			       PV_UPDATE_PROGRESS_MSG_DOWNLOAD_PROGRESS);

	*objects = pv_state_get_unavailable_objects(s);
out:
	if (pv_update_is_final())
		pv_update_finish();
}

char *pv_update_get_object_geturl(const char *sha256sum)
{
	struct pv_state *s = pv_update_get_state();
	if (!s)
		return NULL;

	return pv_state_get_object_geturl(s, sha256sum);
}

int pv_update_install_object(const char *in_path)
{
	int ret = -1;
	char *sha256sum = NULL;
	struct pv_object *o = NULL;

	struct pv_update *u = _get_update_instance();
	if (!u)
		return -1;

	struct pv_state *s = u->state;
	if (!s)
		return -1;

	sha256sum = pv_storage_calculate_sha256sum(in_path);
	if (!sha256sum) {
		pv_log(WARN, "could not calculate sha256sum of '%s': %s",
		       in_path, strerror(errno));
		goto out;
	}

	o = pv_state_fetch_object_id(s, sha256sum);
	if (!o) {
		pv_log(WARN, "object '%s' could not be found in state",
		       sha256sum);
		goto out;
	}

	if (pv_storage_is_object_installed(sha256sum)) {
		pv_log(WARN, "object '%s' already installed", sha256sum);
		goto out;
	}

	if (pv_storage_install_object(in_path, sha256sum)) {
		pv_log(WARN, "could not install '%s'", sha256sum);
		goto out;
	}

	ret = 0;

	if (!pv_state_are_all_objects_installed(s))
		goto out;

	pv_log(INFO, "all objects installed");
	_finish_update_installation();
out:
	if (sha256sum)
		free(sha256sum);
	if (pv_update_is_final())
		pv_update_finish();
	return ret;
}

void pv_update_add_downloaded(off_t downloaded)
{
	struct pv_update *u = _get_update_instance();
	if (!u)
		return;

	pv_update_progress_add_downloaded(&u->progress, downloaded);
}

void pv_update_add_resume(const char *sha256sum)
{
	struct pv_update *u = _get_update_instance();
	if (!u || !u->state)
		return;

	struct pv_object *o = pv_state_fetch_object_id(u->state, sha256sum);
	if (o)
		o->resumes++;

	pv_update_progress_add_resume(&u->progress);
}

void pv_update_report_download_progress(void)
{
	struct pv_update *u = _get_update_instance();
	if (!u)
		return;

	pv_update_progress_report(&u->progress);
}

void pv_update_pre_install(const char *rev)
{
	char path[PATH_MAX] = { 0 };

	pv_paths_storage_trail_pvr_file(path, PATH_MAX, rev, "");
	pv_fs_mkdir_p(path, 0775);

	// temporary update struct for storing progress NEW
	struct pv_update *u = _update_new(rev, NULL);
	if (!u)
		return;

	pv_update_progress_set(&u->progress, PV_UPDATE_PROGRESS_STATUS_NEW,
			       PV_UPDATE_PROGRESS_MSG_PREPARED);

	_free_update(u);

	pv_log(DEBUG, "pv_update_pre_install successful");
}

void pv_update_post_install(const char *rev)
{
	// temporary update struct for storing progress NEW
	struct pv_update *u = _update_new(rev, NULL);
	if (!u)
		return;

	pv_update_progress_set(&u->progress, PV_UPDATE_PROGRESS_STATUS_NEW,
			       PV_UPDATE_PROGRESS_MSG_INSTALLED);

	_free_update(u);

	pv_log(DEBUG, "pv_update_post_install successful");
}

void pv_update_run(const char *rev)
{
	char *json = NULL;
	struct pantavisor *pv = pv_get_instance();
	if (!pv)
		goto out;

	struct pv_update *u = _update_new(rev, NULL);
	if (!u)
		goto out;
	pv->update = u;

	pv_log(INFO, "loading rev '%s' to be run", rev);

	pv_logserver_start_update(rev);
	u->logserver_started = true;

	json = pv_storage_get_state_json(rev);
	if (!json) {
		pv_log(WARN, "could not read state json");
		pv_update_progress_set(&u->progress,
				       PV_UPDATE_PROGRESS_STATUS_WONTGO,
				       PV_UPDATE_PROGRESS_MSG_NO_STATE_JSON);
		goto out;
	}

	sign_state_res_t sres;
	sres = pv_signature_verify(json);
	if (sres != SIGN_STATE_OK) {
		pv_log(WARN, "signature validation failed: %s",
		       pv_signature_sign_state_str(sres));
		pv_update_progress_set_str(&u->progress,
					   PV_UPDATE_PROGRESS_STATUS_WONTGO,
					   pv_signature_sign_state_str(sres));
		goto out;
	}
	u->state = pv_parser_get_state(json, rev);
	if (!u->state) {
		pv_log(WARN, "state parse failed");
		pv_update_progress_set(&u->progress,
				       PV_UPDATE_PROGRESS_STATUS_WONTGO,
				       PV_UPDATE_PROGRESS_MSG_NO_PARSE);
		goto out;
	}

	pv_log(DEBUG, "pv_update_run successful: _finish_update_installation");
	_finish_update_installation();
out:
	if (json)
		free(json);
	if (pv_update_is_final())
		pv_update_finish();
}

static bool _is_factory(const char *rev)
{
	if (!rev)
		return false;

	return pv_str_matches(rev, strlen(rev), FACTORY_REVISION,
			      strlen(FACTORY_REVISION));
}

int pv_update_resume(void (*report_cb)(const char *, const char *))
{
	char *progress_str;
	const char *rev;
	struct pv_update *u = NULL;
	struct pantavisor *pv = pv_get_instance();
	if (!pv)
		return -1;

	// if update already exists, we came from non-reboot update
	if (pv->update) {
		u = pv->update;
		pv_log(DEBUG,
		       "update with rev '%s' to be resumed after non-reboot transition...",
		       pv->update->rev);
		goto out;
	}

	// we know if we are not coming from a reboot from bootloader
	pv_log(DEBUG, "update_resume: in_progress=%d trying=%d rev=%s try=%s",
	       pv_bootloader_update_in_progress(),
	       pv_bootloader_trying_update(),
	       pv_bootloader_get_rev() ? pv_bootloader_get_rev() : "(null)",
	       pv_bootloader_get_try() ? pv_bootloader_get_try() : "(null)");

	if (pv_bootloader_update_in_progress()) {
		rev = pv_bootloader_get_try();
		if (!rev)
			return -1;
		pv_log(INFO,
		       "loading update data from rev '%s' after reboot...",
		       rev);
	} else {
		rev = pv_bootloader_get_rev();
		if (!rev)
			return -1;
		if (!_is_factory(rev))
			return 0;
		pv_log(INFO, "loading factory revision data...");
	}

	u = _update_new(rev, report_cb);
	if (!u)
		return -1;

	pv->update = u;

	pv_log(DEBUG, "checking existing progress data from disk");
	progress_str = pv_storage_get_rev_progress(rev);
	if (progress_str) {
		pv_update_progress_parse(progress_str, &u->progress);
		free(progress_str);
	}

	pv_log(DEBUG, "update_resume: trying=%d failed=%d done=%d factory=%d",
	       pv_bootloader_trying_update(), pv_update_is_failed(),
	       pv_update_is_done(), _is_factory(rev));

	// if we are currently trying a revision that already failed
	if (pv_bootloader_trying_update() && pv_update_is_failed()) {
		pv_log(INFO, "revision already failed");
		pv_update_finish();
		return -1;
	}

	if (pv_update_is_failed()) {
		pv_log(INFO, "coming from a rolled back revision");
		pv_update_finish();
		return 0;
	}

	// if the revision errored, we might already have what we need to report
	if (pv_update_is_done()) {
		pv_log(DEBUG, "revision already in status DONE");
		pv_update_finish();
		return 0;
	}

	// if not coming from a reboot update and no error from disk
	if (!pv_bootloader_trying_update() && !_is_factory(rev)) {
		pv_log(WARN,
		       "booting up after a rollback with no error info from disk");
		pv_update_progress_set(&u->progress,
				       PV_UPDATE_PROGRESS_STATUS_ERROR,
				       PV_UPDATE_PROGRESS_MSG_ROLLEDBACK);
		/*
		 * Do NOT clear pv_try here. The rolled-back revision
		 * needs to complete its rollback handling (cloud report,
		 * cleanup) first. pv_try will be cleared when the update
		 * is finalized after reporting.
		 */
		pv_update_finish();
		return 0;
	}

	// Defer logserver tracking until we're sure we'll actually run this
	// update (past the DONE/FAILED/ROLLEDBACK early-returns above). Those
	// branches otherwise incur a ~5 s wait in pv_logserver_stop_update
	// while it polls for an update-logs file that was never produced.
	pv_logserver_start_update(rev);
	u->logserver_started = true;
out:
	if (!u)
		return -1;

	// re-hold the update lock through testing (fresh process after a reboot
	// update, or still held on a non-reboot resume); released in finish
	pv_wakelock_acquire(WL_UPDATE);
	u->wakelock_held = true;

	pv_update_progress_set(&u->progress,
			       PV_UPDATE_PROGRESS_STATUS_INPROGRESS,
			       PV_UPDATE_PROGRESS_MSG_TRY);

	return 0;
}

void pv_update_set_factory()
{
	struct pantavisor *pv = pv_get_instance();
	if (!pv)
		return;

	struct pv_update *u = _get_update_instance();
	if (!u)
		return;

	struct pv_state *s = pv->state;
	if (!s)
		return;

	if (!_is_factory(u->rev))
		return;

	pv_update_progress_set(&u->progress, PV_UPDATE_PROGRESS_STATUS_DONE,
			       PV_UPDATE_PROGRESS_MSG_FACTORY);
	pv_state_set_done(s);

	pv_log(INFO, "Pantavisor initialized Factory revision %s.", u->rev);

	pv_update_finish();
}

void pv_update_set_testing()
{
	struct pv_update *u = _get_update_instance();
	if (!u)
		return;

	if (u->transition == PV_SYSTEM_TRANSITION_REBOOT) {
		pv_update_progress_set(&u->progress,
				       PV_UPDATE_PROGRESS_STATUS_TESTING,
				       PV_UPDATE_PROGRESS_MSG_TESTING_REBOOT);
	} else if (u->transition == PV_SYSTEM_TRANSITION_NONREBOOT) {
		pv_update_progress_set(
			&u->progress, PV_UPDATE_PROGRESS_STATUS_TESTING,
			PV_UPDATE_PROGRESS_MSG_TESTING_NONREBOOT);
	} else {
		pv_log(ERROR, "unknown transition %d", u->transition);
		pv_update_progress_set(&u->progress,
				       PV_UPDATE_PROGRESS_STATUS_ERROR,
				       PV_UPDATE_PROGRESS_MSG_INTERNAL_ERROR);
	}
}

void pv_update_set_stability_wait()
{
	struct pv_update *u = _get_update_instance();
	if (!u)
		return;

	pv_update_progress_set(&u->progress, PV_UPDATE_PROGRESS_STATUS_TESTING,
			       PV_UPDATE_PROGRESS_MSG_TESTING_STABILITY_WAIT);
}

void pv_update_set_error_signature(const char *msg)
{
	struct pv_update *u = _get_update_instance();
	if (!u)
		return;

	pv_update_progress_set_str(&u->progress,
				   PV_UPDATE_PROGRESS_STATUS_ERROR, msg);
}

void pv_update_set_error_checksum()
{
	struct pv_update *u = _get_update_instance();
	if (!u)
		return;

	pv_update_progress_set(&u->progress, PV_UPDATE_PROGRESS_STATUS_ERROR,
			       PV_UPDATE_PROGRESS_MSG_BAD_CHECKSUM);
}

void pv_update_set_error_platform()
{
	struct pv_update *u = _get_update_instance();
	if (!u)
		return;

	pv_update_progress_set(&u->progress, PV_UPDATE_PROGRESS_STATUS_ERROR,
			       PV_UPDATE_PROGRESS_MSG_CONTAINER_FAILED);
}

void pv_update_set_error_goal()
{
	struct pv_update *u = _get_update_instance();
	if (!u)
		return;

	pv_update_progress_set(&u->progress, PV_UPDATE_PROGRESS_STATUS_ERROR,
			       PV_UPDATE_PROGRESS_MSG_STATUS_GOAL_FAILED);
}

void pv_update_set_error_hub_reach()
{
	struct pv_update *u = _get_update_instance();
	if (!u)
		return;

	pv_update_progress_set(&u->progress, PV_UPDATE_PROGRESS_STATUS_ERROR,
			       PV_UPDATE_PROGRESS_MSG_HUB_NOT_REACHABLE);
}

void pv_update_set_error_hub_unstable()
{
	struct pv_update *u = _get_update_instance();
	if (!u)
		return;

	pv_update_progress_set(&u->progress, PV_UPDATE_PROGRESS_STATUS_ERROR,
			       PV_UPDATE_PROGRESS_MSG_HUB_NOT_STABLE);
}

void pv_update_set_error_no_state_json()
{
	struct pv_update *u = _get_update_instance();
	if (!u)
		return;

	pv_update_progress_set(&u->progress, PV_UPDATE_PROGRESS_STATUS_ERROR,
			       PV_UPDATE_PROGRESS_MSG_NO_STATE_JSON);
}

void pv_update_set_final()
{
	struct pantavisor *pv = pv_get_instance();
	if (!pv)
		return;

	struct pv_update *u = pv->update;
	if (!u)
		return;

	// a devmode revision stays a try: pv_rev and done keep the last commit
	if (u->transition == PV_SYSTEM_TRANSITION_NONREBOOT ||
	    pv_storage_is_revision_devmode(u->rev)) {
		pv_update_progress_set(&u->progress,
				       PV_UPDATE_PROGRESS_STATUS_UPDATED,
				       PV_UPDATE_PROGRESS_MSG_UPDATED);
		goto out;
	}

	pv_update_progress_set(&u->progress, PV_UPDATE_PROGRESS_STATUS_DONE,
			       PV_UPDATE_PROGRESS_MSG_DONE);
	if (pv_bootloader_pre_commit_update(u->rev)) {
		pv_update_progress_set(&u->progress,
				       PV_UPDATE_PROGRESS_STATUS_ERROR,
				       PV_UPDATE_PROGRESS_MSG_INTERNAL_ERROR);
		pv_log(ERROR, "revision could not be committed to bootloader");
		goto out;
	}
	pv_state_set_done(pv->state);
	pv_bootloader_post_commit_update(u->rev);
out:
	pv_update_finish();
}

int pv_update_devmode_reboot(void)
{
	struct pantavisor *pv = pv_get_instance();
	if (!pv || !pv->state || pv->update ||
	    !pv_storage_is_revision_devmode(pv->state->rev))
		return -1;

	if (pv_bootloader_rearm_try(pv->state->rev) < 0)
		return -1;

	pv_log(WALL, "rebooting into %s", pv->state->rev);
	pv_issue_reboot();
	return 0;
}

void pv_update_finish()
{
	struct pantavisor *pv = pv_get_instance();
	if (!pv)
		return;

	struct pv_update *u = pv->update;
	if (!u)
		return;

	pv_log(INFO, "finishing update");

	// release only if this update acquired it (finish also runs for
	// done/failed/factory revisions that never acquired)
	if (u->wakelock_held) {
		// drain any queued revision in this wake; ordered before the
		// release so the refcount never reaches zero in between
		pv_wakelock_update_finished();
		pv_wakelock_release(WL_UPDATE);
		u->wakelock_held = false;
	}

	/*
	 * Clear pv_try only on the rolled-back boot, after ERROR has been
	 * recorded for the tried revision. Never clear it on the failing
	 * revision itself: the bootloader still needs pv_try across the
	 * upcoming reboot so it can drive the tryboot->fallback logic and
	 * so the rolled-back revision can detect that it came up as a
	 * rollback. pv_bootloader_trying_update() distinguishes the two:
	 * it is true on the failing tryboot (pv_rev == pv_try) and false
	 * on the rolled-back boot (pv_rev = old, pv_try = failed rev).
	 */
	if (pv_update_is_failed() && !pv_bootloader_trying_update())
		pv_bootloader_fail_update();

	if (u->logserver_started)
		pv_logserver_stop_update(u->rev);

	pv_update_progress_reload_logs(&u->progress);

	bool devmode_ready = !pv_update_is_failed() && pv->state &&
			     pv_storage_is_revision_devmode(pv->state->rev);

	_free_update(u);
	pv->update = NULL;

	// devmode is only announced once its try is over and commands are accepted
	if (devmode_ready)
		pv_metadata_add_devmeta(DEVMETA_KEY_PV_DEVMODE, pv->state->rev);
}

static bool _progress_has_status(pv_update_progress_status_t status)
{
	struct pv_update *u = _get_update_instance();
	if (!u)
		return false;

	if (u->progress.status != status)
		return false;

	return true;
}

bool pv_update_is_queued()
{
	return _progress_has_status(PV_UPDATE_PROGRESS_STATUS_QUEUED);
}

bool pv_update_is_downloading()
{
	return _progress_has_status(PV_UPDATE_PROGRESS_STATUS_DOWNLOADING);
}

bool pv_update_is_inprogress()
{
	return _progress_has_status(PV_UPDATE_PROGRESS_STATUS_INPROGRESS);
}

bool pv_update_is_testing()
{
	return _progress_has_status(PV_UPDATE_PROGRESS_STATUS_TESTING);
}

bool pv_update_is_done()
{
	return _progress_has_status(PV_UPDATE_PROGRESS_STATUS_DONE);
}

bool pv_update_is_failed()
{
	return (_progress_has_status(PV_UPDATE_PROGRESS_STATUS_WONTGO) ||
		_progress_has_status(PV_UPDATE_PROGRESS_STATUS_ERROR));
}

bool pv_update_is_final()
{
	return (_progress_has_status(PV_UPDATE_PROGRESS_STATUS_DONE) ||
		_progress_has_status(PV_UPDATE_PROGRESS_STATUS_UPDATED) ||
		_progress_has_status(PV_UPDATE_PROGRESS_STATUS_WONTGO) ||
		_progress_has_status(PV_UPDATE_PROGRESS_STATUS_ERROR) ||
		_progress_has_status(PV_UPDATE_PROGRESS_STATUS_CANCEL));
}

void pv_update_cancel(void)
{
	struct pv_update *u = _get_update_instance();
	if (!u)
		return;

	// Hub cancel is only honored while nothing irreversible has happened
	// yet (bootloader untouched, no containers started)
	if (!pv_update_is_queued() && !pv_update_is_downloading())
		return;

	pv_log(INFO, "cancelling update as requested by Hub owner");
	pv_update_progress_set(&u->progress, PV_UPDATE_PROGRESS_STATUS_CANCEL,
			       PV_UPDATE_PROGRESS_MSG_CANCELLED);

	pv_update_finish();
}

bool pv_update_is_local()
{
	struct pv_update *u = _get_update_instance();
	if (!u)
		return false;

	return pv_storage_is_revision_local(u->rev);
}

bool pv_update_is_rerun()
{
	struct pv_update *u = _get_update_instance();
	if (!u)
		return false;

	return pv_storage_is_rev_done(u->rev);
}

bool pv_update_is_devmode()
{
	struct pv_update *u = _get_update_instance();
	if (!u)
		return false;

	return pv_storage_is_revision_devmode(u->rev);
}

char *pv_update_get_rev()
{
	struct pv_update *u = _get_update_instance();
	if (!u)
		return NULL;

	return u->rev;
}

struct pv_state *pv_update_get_state()
{
	struct pv_update *u = _get_update_instance();
	if (!u)
		return NULL;

	return u->state;
}

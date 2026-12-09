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
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/sysinfo.h>
#include <sys/mman.h>
#include <sys/ioctl.h>
#include <sys/reboot.h>
#include <fcntl.h>
#include <errno.h>
#include <mtd/mtd-user.h>
#include <linux/watchdog.h>

#include "bootloader.h"
#include "config.h"
#include "init.h"
#include "pantavisor.h"
#include "hook/hooks.h"
#include "utils/str.h"

#define MODULE_NAME "bootloader"
#define pv_log(level, msg, ...)                                                \
	vlog(MODULE_NAME, level, "(%s:%d) " msg, __FUNCTION__, __LINE__,       \
	     ##__VA_ARGS__)
#include "log.h"

struct pv_bootloader {
	char *pv_rev;
	char *pv_try;
	char *pv_done;
};

static struct pv_bootloader pv_bootloader;

extern const struct bl_ops uboot_ops;
extern const struct bl_ops grub_ops;
extern const struct bl_ops rpiab_ops;
extern const struct bl_ops ubootab_ops;
extern const struct bl_ops efiab_ops;

const struct bl_ops *ops = 0;

void pv_bootloader_print()
{
	pv_log(DEBUG, "rev=%s;try=%s;done=%s", pv_bootloader.pv_rev,
	       pv_bootloader.pv_try, pv_bootloader.pv_done);
}

const char *pv_bootloader_get_rev()
{
	return pv_bootloader.pv_rev;
}

const char *pv_bootloader_get_try()
{
	return pv_bootloader.pv_try;
}

const char *pv_bootloader_get_done()
{
	return pv_bootloader.pv_done;
}

static int pv_bootloader_set_rev(char *rev)
{
	int len = strlen(rev) + 1;

	if (!ops)
		return -1;

	pv_bootloader.pv_rev =
		realloc(pv_bootloader.pv_rev, len * sizeof(char));
	SNPRINTF_WTRUNC(pv_bootloader.pv_rev, len, "%s", rev);
	pv_bootloader.pv_done =
		realloc(pv_bootloader.pv_done, len * sizeof(char));
	SNPRINTF_WTRUNC(pv_bootloader.pv_done, len, "%s", rev);
	return ops->set_env_key("pv_rev", rev);
}

static int pv_bootloader_set_try(char *rev)
{
	int len = strlen(rev) + 1;

	if (!ops)
		return -1;

	pv_bootloader.pv_try =
		realloc(pv_bootloader.pv_try, len * sizeof(char));
	SNPRINTF_WTRUNC(pv_bootloader.pv_try, len, "%s", rev);
	return ops->set_env_key("pv_try", rev);
}

static int pv_bootloader_unset_try()
{
	if (!ops)
		return -1;

	if (pv_bootloader.pv_try)
		free(pv_bootloader.pv_try);
	pv_bootloader.pv_try = NULL;
	return ops->unset_env_key("pv_try");
}

bool pv_bootloader_update_in_progress()
{
	return (pv_bootloader_get_try() && strlen(pv_bootloader_get_try()));
}

bool pv_bootloader_trying_update()
{
	const char *pv_try = pv_bootloader_get_try();
	if (!pv_try)
		return false;

	return (pv_bootloader_update_in_progress() &&
		!strncmp(pv_bootloader_get_rev(), pv_try,
			 strlen(pv_bootloader_get_rev()) + 1));
}

static int pv_bootloader_run_install_hook(const char *pv_op, const char *rev)
{
	if (!ops || !ops->get_env_key)
		return 0;

	char *stored_rev = ops->get_env_key("pv_rev");
	pv_hooks_set_default_env(pv_op, stored_rev, rev, NULL, 0);

	int ret = pv_hooks_run("system.d", true);
	pv_hooks_unset_default_env(NULL, 0);

	free(stored_rev);

	if (ret < 0) {
		pv_log(ERROR, "hook %s has failed, install update failed",
		       pv_op);
		return -1;
	}

	return ret;
}

int pv_bootloader_install_update(char *rev)
{
	int rv = 0;

	pv_log(INFO,
	       "setting installed revision %s to be started after next reboot",
	       rev);

	if (ops->install_update) {
		rv = pv_bootloader_run_install_hook(
			"system-before-install-update", rev);

		if (rv < 0)
			return -1;

		rv = ops->install_update(rev);
		if (rv < 0) {
			pv_log(ERROR, "could not install update");
			return -1;
		}
		/* rv > 0 means "success but force reboot" */

		rv = pv_bootloader_run_install_hook(
			"system-after-install-update", rev);

		if (rv < 0)
			return -1;

	} else {
		if (pv_bootloader_run_install_hook("system-install-update",
						   rev) < 0)
			return -1;
	}

	if (pv_bootloader_set_try(rev)) {
		pv_log(ERROR, "could not set pv_try");
		return -1;
	}

	return rv;
}

int pv_bootloader_pre_commit_update(char *rev)
{
	if (!ops)
		return -1;

	pv_log(INFO, "preparing revision %s to be commited...", rev);

	if (pv_bootloader_set_rev(rev) || pv_bootloader_unset_try() ||
	    ops->flush_env()) {
		pv_log(ERROR, "could not set pv_rev or unset pvtry");
		return -1;
	}

	return 0;
}

int pv_bootloader_post_commit_update(const char *rev)
{
	if (!ops)
		return -1;

	if (ops->commit_update) {
		if (ops->commit_update()) {
			pv_log(ERROR, "could not finish commiting update");
			return -1;
		}
	}

	pv_log(INFO, "revision %s commited", rev);

	pv_hooks_set_default_env("system-boot-done", rev, "", NULL, 0);
	int ret = pv_hooks_run("system.d", true);
	pv_hooks_unset_default_env(NULL, 0);

	if (ret < 0) {
		pv_log(ERROR, "hook system-boot-done has failed");
		return -1;
	}

	return 0;
}

int pv_bootloader_fail_update()
{
	pv_log(INFO,
	       "setting failed revision %s not to be started after next reboot",
	       pv_bootloader_get_try() ? pv_bootloader_get_try() : "<NA>");

	return pv_bootloader_unset_try();
}

int pv_bootloader_rearm_try(const char *rev)
{
	if (!ops || !rev)
		return -1;

	if (!ops->rearm_try) {
		pv_log(WARN,
		       "this bootloader cannot run %s again after a reboot",
		       rev);
		return -1;
	}

	pv_log(INFO, "arming revision %s to be tried again on next boot", rev);

	if (pv_bootloader_set_try((char *)rev) || ops->flush_env()) {
		pv_log(ERROR, "could not arm pv_try for %s", rev);
		return -1;
	}

	// after setting pv_try: uboot.txt matches keys by prefix, so setting
	// pv_try would drop a pv_trying written before it
	if (ops->rearm_try())
		return -1;

	return 0;
}

void pv_bootloader_remove()
{
	if (ops)
		ops->free();

	if (pv_bootloader.pv_rev)
		free(pv_bootloader.pv_rev);
	if (pv_bootloader.pv_try)
		free(pv_bootloader.pv_try);
	if (pv_bootloader.pv_done)
		free(pv_bootloader.pv_done);
}

static int pv_bl_init()
{
	int ret;

	switch (pv_config_get_bootloader_type()) {
	case BL_UBOOT_PLAIN:
	case BL_UBOOT_PVK:
		ops = &uboot_ops;
		break;
	case BL_RPIAB:
		ops = &rpiab_ops;
		break;
	case BL_GRUB:
		ops = &grub_ops;
		break;
	case BL_UBOOT_AB:
		ops = &ubootab_ops;
		break;
	case BL_EFI_AB:
		ops = &efiab_ops;
		break;
	default:
		pv_log(ERROR, "unknown bootoader type!");
		return -1;
		break;
	}

	ret = ops->init();
	if (ret)
		pv_log(ERROR, "unable to initialize bl controls");

	return ret;
}

static int pv_bl_early_init(struct pv_init *this)
{
	int len;
	char *done = NULL;

	// initialize to factory revision
	len = strlen("0") + 1;
	pv_bootloader.pv_rev = calloc(len, sizeof(char));
	SNPRINTF_WTRUNC(pv_bootloader.pv_rev, len, "0");
	pv_bootloader.pv_try = NULL;
	pv_bootloader.pv_done = strdup(pv_bootloader.pv_rev);

	/*
	 * Parse pv_rev from environment variable (kernel exports cmdline
	 * params as env vars to init) or fall back to cmdline parsing.
	 * Do this before storage read so pv_done has a sane fallback
	 * matching the bootloader-provided revision (e.g. factory rev).
	 */
	const char *env_rev = getenv("pv_rev");
	if (env_rev && strlen(env_rev) > 0) {
		free(pv_bootloader.pv_rev);
		pv_bootloader.pv_rev = strdup(env_rev);
		pv_log(DEBUG, "pv_rev from environment: %s",
		       pv_bootloader.pv_rev);
	} else {
		/* Fallback: parse pv_rev from cmdline */
		struct pantavisor *pv = pv_get_instance();
		if (pv && pv->cmdline) {
			char *buf = strdup(pv->cmdline);
			char *token = strtok(buf, " ");
			const int CMDLINE_OFFSET = 7; /* strlen("pv_rev=") */

			while (token) {
				if (strncmp("pv_rev=", token, CMDLINE_OFFSET) ==
				    0) {
					free(pv_bootloader.pv_rev);
					pv_bootloader.pv_rev =
						strdup(token + CMDLINE_OFFSET);
					pv_log(DEBUG, "pv_rev from cmdline: %s",
					       pv_bootloader.pv_rev);
					break;
				}
				token = strtok(NULL, " ");
			}
			free(buf);
		}
	}

	/* pv_done defaults to cmdline/env pv_rev (e.g. factory revision) */
	free(pv_bootloader.pv_done);
	pv_bootloader.pv_done = strdup(pv_bootloader.pv_rev);

	// init boot env file
	if (pv_bl_init() < 0)
		return -1;

	// get latest pv_try and pv_rev from storage
	pv_bootloader.pv_try = ops->get_env_key("pv_try");

	done = ops->get_env_key("pv_rev");
	if (done) {
		free(pv_bootloader.pv_done);
		pv_bootloader.pv_done = done;
	}

	/*
	 * If bootloader provides validate_state, let it override pv_rev.
	 * This allows bootloaders like rpiab to read from pv_rev.txt.
	 */
	if (ops->validate_state) {
		char *pv_rev_out = NULL;

		pv_bootloader_print();

		if (ops->validate_state(pv_bootloader.pv_try,
					pv_bootloader.pv_done,
					&pv_rev_out) < 0) {
			pv_log(ERROR, "Boot state validation failed");
			if (pv_rev_out)
				free(pv_rev_out);
			return -1;
		}

		if (pv_rev_out) {
			free(pv_bootloader.pv_rev);
			pv_bootloader.pv_rev = pv_rev_out;
		}
	}

	pv_bootloader_print();
	return 0;
}

// Reboot and never return. Used by bootloaders that must restart from
// validate_state during early init (rpiab EEPROM update, efiab ESP switch).
//
// Before calling reboot(), the hardware watchdog is armed with a fixed
// timeout and its fd is left open, so the board still resets if reboot()
// fails or hangs. /dev/watchdog is opened directly instead of through
// pv_wdt_start() because that honours PV_WDT_MODE/PV_WDT_TIMEOUT, and this
// safety net must not be disabled by configuration. If there is no watchdog
// device, the function still never returns: it loops forever.
void pv_bootloader_reboot_or_hang(void)
{
	int wdt_fd = open("/dev/watchdog", O_RDWR | O_CLOEXEC);
	if (wdt_fd >= 0) {
		int timeout = 15;
		ioctl(wdt_fd, WDIOC_SETTIMEOUT, &timeout);
		pv_log(INFO, "Watchdog armed (%ds) as reboot safety net",
		       timeout);
		/* Do NOT close — keeps watchdog ticking */
	} else {
		pv_log(WARN, "Cannot arm watchdog for reboot safety: %s",
		       strerror(errno));
	}

	reboot(RB_AUTOBOOT);

	/* Should not reach here — watchdog will reset if reboot() hangs */
	while (1)
		sleep(1);
}

struct pv_init pv_init_bl = {
	.init_fn = pv_bl_early_init,
	.flags = 0,
};

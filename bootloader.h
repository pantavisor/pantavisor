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
#ifndef PV_BOOTLOADER_H
#define PV_BOOTLOADER_H

#include <stdbool.h>

struct bl_ops {
	void (*free)(void);
	int (*init)(void);

	/* old primitive semantic */
	int (*set_env_key)(char *key, char *value);
	int (*unset_env_key)(char *key);
	char *(*get_env_key)(char *key);
	int (*flush_env)(void);

	/* new semantic */
	int (*install_update)(char *rev);
	int (*commit_update)();
	int (*fail_update)();

	/* make the next boot try pv_try again; optional */
	int (*rearm_try)(void);

	/*
	 * Validate boot state and determine current revision.
	 * Called after pv_try/pv_done are loaded from storage.
	 *
	 * pv_try: stored pv_try value (may be NULL)
	 * pv_done: stored pv_rev/pv_done value
	 * pv_rev_out: output - the revision to use as current (caller frees)
	 *
	 * Returns: 0 on success, -1 on error (causes bootloader init to fail)
	 */
	int (*validate_state)(const char *pv_try, const char *pv_done,
			      char **pv_rev_out);

};

void pv_bootloader_print(void);

const char *pv_bootloader_get_rev(void);
const char *pv_bootloader_get_try(void);
const char *pv_bootloader_get_done(void);

bool pv_bootloader_update_in_progress(void);
bool pv_bootloader_trying_update(void);

int pv_bootloader_install_update(char *rev);
int pv_bootloader_pre_commit_update(char *rev);
int pv_bootloader_post_commit_update(const char *rev);
int pv_bootloader_fail_update(void);
int pv_bootloader_rearm_try(const char *rev);

void pv_bootloader_remove(void);
void pv_bootloader_reboot_or_hang(void);

#endif

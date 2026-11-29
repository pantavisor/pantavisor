/*
 * Copyright (c) 2026 Pantacor Ltd.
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

#include "revname.h"

#include <string.h>

#define STR_(x) #x
#define STR(x) STR_(x)

static bool set_why(const char **why, const char *reason)
{
	if (why)
		*why = reason;
	return false;
}

bool pv_revname_is_local(const char *rev, const char **why)
{
	size_t pre_len = strlen(PREFIX_LOCAL_REV);

	if (!rev || strncmp(rev, PREFIX_LOCAL_REV, pre_len))
		return set_why(why, NULL);

	if (strlen(rev) - pre_len > SIZE_LOCAL_REV)
		return set_why(why, "name longer than " STR(SIZE_LOCAL_REV));

	if (strchr(rev + pre_len, '/'))
		return set_why(why, "name contains more than one '/'");

	return true;
}

bool pv_revname_is_devmode(const char *rev, const char **why)
{
	size_t local_len = strlen(PREFIX_DEVMODE_LOCAL_REV);
	size_t remote_len = strlen(PREFIX_DEVMODE_REMOTE_REV);
	const char *suffix;
	bool remote;

	if (!rev)
		return set_why(why, NULL);

	if (!strncmp(rev, PREFIX_DEVMODE_LOCAL_REV, local_len)) {
		suffix = rev + local_len;
		remote = false;
	} else if (!strncmp(rev, PREFIX_DEVMODE_REMOTE_REV, remote_len)) {
		suffix = rev + remote_len;
		remote = true;
	} else {
		return set_why(why, NULL);
	}

	size_t len = strlen(suffix);
	if (!len || len > SIZE_LOCAL_REV || suffix[0] == '.' ||
	    strchr(suffix, '/'))
		return set_why(why, "bad devmode revision name");

	// a devmode revision on top of a Hub revision names its number
	if (remote && strspn(suffix, "0123456789") != len)
		return set_why(why, "devmode revision needs a revision number");

	return true;
}

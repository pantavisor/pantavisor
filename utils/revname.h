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

#ifndef UTILS_PV_REVNAME_H_
#define UTILS_PV_REVNAME_H_

#include <stdbool.h>

#define PREFIX_LOCAL_REV "locals/"
#define PREFIX_DEVMODE_LOCAL_REV "devmode/l/"
#define PREFIX_DEVMODE_REMOTE_REV "devmode/r/"
#define SIZE_LOCAL_REV 64
#define IDENTITY_RESET_LOCAL_REV PREFIX_LOCAL_REV "identity-reset"

/*
 * Name checks shared by pv-ctrl and pvtx, so both accept the same names.
 * Each returns true for a valid name. On false, *why (if not NULL) is set to
 * the reason, or to NULL when rev simply does not have the prefix.
 */

// locals/<name>
bool pv_revname_is_local(const char *rev, const char **why);
// devmode/l/<name> or devmode/r/<number>
bool pv_revname_is_devmode(const char *rev, const char **why);

#endif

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

#ifndef PV_CTRL_CALLER_H
#define PV_CTRL_CALLER_H

#include <stdbool.h>

struct evhttp_request;
struct pv_platform;

struct pv_ctrl_caller {
	bool is_privileged;
	struct pv_platform *plat;
	int method;
};

// identifies the caller of a new connection, before any request is read
void pv_ctrl_caller_accept(struct evhttp_request *req);
// forgets it once the connection's request is answered
void pv_ctrl_caller_release(struct evhttp_request *req);
void pv_ctrl_caller_free_all(void);
int pv_ctrl_caller_init(struct pv_ctrl_caller *caller,
			struct evhttp_request *req);

#endif

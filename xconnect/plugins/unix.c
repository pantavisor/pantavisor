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
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include "../include/xconnect.h"
#include "proxy_common.h"

#define MODULE_NAME "pvx-unix"

static void unix_on_accept(struct evconnlistener *listener, evutil_socket_t fd,
			   struct sockaddr *address, int socklen, void *arg)
{
	struct pvx_link *link = arg;
	(void)listener;
	(void)address;
	(void)socklen;

	if (!link->name || !link->provider_socket) {
		close(fd);
		return;
	}

	xc_debug("%s: Accepted connection for service %s from pid %d\n",
		 MODULE_NAME, link->name, link->consumer_pid);

	struct pvx_proxy *p = calloc(1, sizeof(*p));
	if (!p) {
		fprintf(stderr, "Could not allocate proxy session\n");
		close(fd);
		return;
	}

	p->on_no_provider = PVX_FAIL_RESET;
	p->half_close = 1;
	pvx_proxy_start(p, link, fd, pvx_proxy_read_cb, pvx_proxy_read_cb);
}

static int unix_on_link_added(struct pvx_link *link)
{
	return pvx_proxy_listen(link, unix_on_accept);
}

struct pvx_plugin pvx_plugin_unix = { .type = "unix",
				      .on_link_added = unix_on_link_added,
				      .on_accept = unix_on_accept };

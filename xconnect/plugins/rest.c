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
#include <strings.h>
#include <errno.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <event2/buffer.h>
#include "../include/xconnect.h"
#include "proxy_common.h"

#define MODULE_NAME "pvx-rest"

// Largest header block of a first request we buffer before giving up.
#define REST_MAX_HEADERS (16 * 1024)

struct rest_session {
	struct pvx_proxy proxy; // first member: the shared teardown frees it all
	char client[128];
	char role[64];
	int injected;
};

// Copy a header value to `dst`, refusing empty, oversized or multi-line ones.
static int rest_header_value(char *dst, size_t size, const char *v)
{
	if (!v || !*v || strlen(v) >= size || strpbrk(v, "\r\n"))
		return -1;
	strcpy(dst, v);
	return 0;
}

static int rest_is_identity_header(const char *line, size_t len)
{
	static const char *const names[] = { "X-PV-Client", "X-PV-Role" };

	for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
		size_t n = strlen(names[i]);
		if (len > n && line[n] == ':' &&
		    !strncasecmp(line, names[i], n))
			return 1;
	}
	return 0;
}

static void rest_write_headers(struct rest_session *s, const char *hdr,
			       size_t len, struct evbuffer *out)
{
	const char *line = hdr;
	const char *end = hdr + len;
	int first = 1;

	while (line < end) {
		const char *eol = memchr(line, '\n', end - line);
		size_t n =
			eol ? (size_t)(eol - line) + 1 : (size_t)(end - line);

		if (first || !rest_is_identity_header(line, n))
			evbuffer_add(out, line, n);
		if (first) {
			evbuffer_add_printf(out, "X-PV-Client: %s\r\n",
					    s->client);
			if (*s->role)
				evbuffer_add_printf(out, "X-PV-Role: %s\r\n",
						    s->role);
			first = 0;
		}
		line += n;
	}
}

static void rest_client_read_cb(struct bufferevent *bev, void *ctx)
{
	struct rest_session *s = ctx;
	struct evbuffer *in = bufferevent_get_input(bev);
	struct evbuffer *out = bufferevent_get_output(s->proxy.be_provider);
	struct evbuffer_ptr eoh;
	size_t hlen;
	char *hdr;

	if (s->injected) {
		pvx_proxy_read_cb(bev, ctx);
		return;
	}

	eoh = evbuffer_search(in, "\r\n\r\n", 4, NULL);
	if (eoh.pos < 0) {
		if (evbuffer_get_length(in) > REST_MAX_HEADERS) {
			fprintf(stderr,
				"%s: %s sent no header block, closing\n",
				MODULE_NAME, s->client);
			pvx_proxy_free(&s->proxy);
		}
		return;
	}

	hlen = (size_t)eoh.pos + 2; // keep the request's last header's CRLF
	hdr = malloc(hlen);
	if (!hdr) {
		pvx_proxy_free(&s->proxy);
		return;
	}
	evbuffer_remove(in, hdr, hlen);
	rest_write_headers(s, hdr, hlen, out);
	free(hdr);
	s->injected = 1;

	// The empty line and anything after it (body, next requests) as is.
	pvx_proxy_read_cb(bev, ctx);
}

static void rest_on_accept(struct evconnlistener *listener, evutil_socket_t fd,
			   struct sockaddr *address, int socklen, void *arg)
{
	struct pvx_link *link = arg;
	struct event_base *base = pvx_get_base();
	char provider_path[256];
	(void)listener;
	(void)address;
	(void)socklen;

	if (!link->name || !link->provider_socket) {
		close(fd);
		return;
	}

	xc_debug(
		"%s: Accepted REST connection for service %s from %s (pid %d)\n",
		MODULE_NAME, link->name,
		link->consumer ? link->consumer : "unknown",
		link->consumer_pid);

	// Build provider socket path - use /proc/pid/root/ to access container namespace
	if (link->provider_pid > 0) {
		snprintf(provider_path, sizeof(provider_path),
			 "/proc/%d/root%s", link->provider_pid,
			 link->provider_socket);
	} else {
		strncpy(provider_path, link->provider_socket,
			sizeof(provider_path) - 1);
		provider_path[sizeof(provider_path) - 1] = '\0';
	}

	struct rest_session *s = calloc(1, sizeof(*s));
	if (!s) {
		fprintf(stderr, "Could not allocate REST proxy session\n");
		close(fd);
		return;
	}
	if (rest_header_value(s->client, sizeof(s->client), link->consumer)) {
		fprintf(stderr,
			"%s: no usable consumer name for %s, refusing\n",
			MODULE_NAME, link->name);
		free(s);
		close(fd);
		return;
	}
	if (rest_header_value(s->role, sizeof(s->role), link->role))
		s->role[0] = '\0';
	struct pvx_proxy *p = &s->proxy;

	// DEFER_CALLBACKS keeps bufferevent_socket_connect() from invoking our
	// event callback re-entrantly on an immediate connect failure (which
	// would free the session while we still use it below), and makes
	// freeing a bufferevent from within its own callback safe.
	p->be_client = bufferevent_socket_new(
		base, fd, BEV_OPT_CLOSE_ON_FREE | BEV_OPT_DEFER_CALLBACKS);
	p->be_provider = bufferevent_socket_new(
		base, -1, BEV_OPT_CLOSE_ON_FREE | BEV_OPT_DEFER_CALLBACKS);

	// Register callbacks before connecting so a deferred error is handled.
	bufferevent_setcb(p->be_client, rest_client_read_cb, NULL,
			  pvx_proxy_event_cb, p);
	bufferevent_setcb(p->be_provider, pvx_proxy_read_cb, NULL,
			  pvx_proxy_event_cb, p);

	struct sockaddr_un sun;
	memset(&sun, 0, sizeof(sun));
	sun.sun_family = AF_UNIX;
	strncpy(sun.sun_path, provider_path, sizeof(sun.sun_path) - 1);

	if (bufferevent_socket_connect(p->be_provider, (struct sockaddr *)&sun,
				       sizeof(sun)) < 0) {
		fprintf(stderr, "Could not connect to provider socket %s\n",
			provider_path);
		pvx_proxy_free(p);
		return;
	}

	bufferevent_enable(p->be_client, EV_READ | EV_WRITE);
	bufferevent_enable(p->be_provider, EV_READ | EV_WRITE);
}

static int rest_on_link_added(struct pvx_link *link)
{
	struct event_base *base = pvx_get_base();
	int fd;

	if (link->consumer_pid > 0) {
		xc_debug("%s: Injecting REST socket %s into pid %d\n",
			 MODULE_NAME, link->consumer_socket,
			 link->consumer_pid);
		fd = pvx_helper_inject_unix_socket(link->consumer_socket,
						   link->consumer_pid);
	} else {
		fd = socket(AF_UNIX, SOCK_STREAM, 0);
		struct sockaddr_un sun;
		memset(&sun, 0, sizeof(sun));
		sun.sun_family = AF_UNIX;
		strncpy(sun.sun_path, link->consumer_socket,
			sizeof(sun.sun_path) - 1);
		unlink(link->consumer_socket);
		bind(fd, (struct sockaddr *)&sun, sizeof(sun));
		listen(fd, 10);
		evutil_make_socket_nonblocking(fd);
	}

	if (fd < 0)
		return -1;

	link->listener =
		evconnlistener_new(base, rest_on_accept, link,
				   LEV_OPT_CLOSE_ON_FREE | LEV_OPT_REUSEABLE,
				   -1, fd);

	if (!link->listener) {
		fprintf(stderr, "Could not create listener for %s\n",
			link->consumer_socket);
		close(fd);
		return -1;
	}

	// Survive fd exhaustion instead of busy-looping on accept().
	pvx_listener_set_emfile_backoff(link->listener);

	return 0;
}

struct pvx_plugin pvx_plugin_rest = { .type = "rest",
				      .on_link_added = rest_on_link_added,
				      .on_accept = rest_on_accept };

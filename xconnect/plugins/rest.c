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
#include <ctype.h>
#include <stdint.h>
#include <errno.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <event2/buffer.h>
#include "../include/xconnect.h"
#include "proxy_common.h"

#define MODULE_NAME "pvx-rest"

// Largest header block or chunk/trailer line we buffer before giving up.
#define REST_MAX_HEADERS (16 * 1024)
#define REST_MAX_LINE 4096

// Where the consumer's byte stream is within the current request.
enum rest_state {
	REST_HEADERS, // waiting for a request's header block
	REST_BODY, // `remaining` bytes of a Content-Length body
	REST_CHUNK_SIZE, // a chunk-size line
	REST_CHUNK_DATA, // `remaining` bytes of chunk data
	REST_CHUNK_END, // the CRLF after chunk data
	REST_TRAILERS, // trailer lines up to the empty line
	REST_UPGRADE_WAIT, // Upgrade/CONNECT sent: hold the consumer until the answer
	REST_PASSTHROUGH, // the provider switched: not HTTP requests any more
};

struct rest_session {
	struct pvx_proxy proxy; // first member: the shared teardown frees it all
	char client[128];
	char role[64];
	enum rest_state state;
	size_t remaining;
	int upgrade; // the request being forwarded asks to switch protocols
	int connect; // ... and it is a CONNECT
	unsigned requests; // requests seen on this connection
};

// How a request's body is delimited, worked out from its original headers.
struct rest_framing {
	int chunked;
	int has_length;
	size_t length;
	int upgrade;
	int connect;
	int close_conn; // has a body
};

// Copy a header value to `dst`, refusing empty, oversized or multi-line ones.
static int rest_header_value(char *dst, size_t size, const char *v)
{
	if (!v || !*v || strlen(v) >= size || strpbrk(v, "\r\n"))
		return -1;
	strcpy(dst, v);
	return 0;
}

// True when the header on `line` is called `name`.
static int rest_header_is(const char *line, size_t len, const char *name)
{
	size_t n = strlen(name);

	return len > n && line[n] == ':' && !strncasecmp(line, name, n);
}

// An RFC 9110 token character, as allowed in a header name.
static int rest_is_tchar(unsigned char c)
{
	return isalnum(c) || (c && strchr("!#$%&'*+-.^_`|~", c));
}

// A header or trailer line without its CRLF: a token name, a colon, no blank
// before it, no folding, no stray CR, LF or NUL.
static int rest_field_ok(const char *l, size_t n)
{
	size_t i = 0;

	while (i < n && l[i] != ':') {
		if (!rest_is_tchar(l[i]))
			return 0;
		i++;
	}
	if (!i || i == n)
		return 0;
	for (; i < n; i++)
		if (l[i] == '\r' || l[i] == '\n' || l[i] == '\0')
			return 0;
	return 1;
}

static int rest_is_identity_header(const char *line, size_t len)
{
	return rest_header_is(line, len, "X-PV-Client") ||
	       rest_header_is(line, len, "X-PV-Role");
}

// Value of the header on `line`, without surrounding blanks and line ending.
static const char *rest_header_text(const char *line, size_t len, size_t *vlen)
{
	const char *v = memchr(line, ':', len) + 1;
	const char *end = line + len;

	while (end > v && (end[-1] == '\n' || end[-1] == '\r' ||
			   end[-1] == ' ' || end[-1] == '\t'))
		end--;
	while (v < end && (*v == ' ' || *v == '\t'))
		v++;
	*vlen = end - v;
	return v;
}

static int rest_parse_length(const char *v, size_t n, size_t *out)
{
	size_t val = 0;

	if (!n || n > 18)
		return -1;
	for (size_t i = 0; i < n; i++) {
		if (v[i] < '0' || v[i] > '9')
			return -1;
		val = val * 10 + (v[i] - '0');
	}
	*out = val;
	return 0;
}

// Read the framing off a header block; -1 when it cannot be told safely.
static int rest_parse_headers(const char *hdr, size_t len,
			      struct rest_framing *f)
{
	const char *line = hdr;
	const char *end = hdr + len;
	int first = 1;
	int connect = 0;
	int have_te = 0;

	memset(f, 0, sizeof(*f));
	while (line < end) {
		const char *eol = memchr(line, '\n', end - line);
		size_t n =
			eol ? (size_t)(eol - line) + 1 : (size_t)(end - line);
		const char *v;
		size_t vlen, val;

		// Every line ends in CRLF: a bare CR or LF is read as a line
		// end by some servers and not by others.
		if (n < 3 || line[n - 2] != '\r' || line[n - 1] != '\n')
			return -1;
		if (first) {
			// request line: METHOD SP target SP version
			if (!memchr(line, ' ', n) ||
			    memchr(line, '\r', n - 2) || memchr(line, '\0', n))
				return -1;
			connect = !strncmp(line, "CONNECT ", 8);
			first = 0;
		} else if (!rest_field_ok(line, n - 2)) {
			return -1;
		} else if (rest_header_is(line, n, "Content-Length")) {
			v = rest_header_text(line, n, &vlen);
			if (rest_parse_length(v, vlen, &val))
				return -1;
			if (f->has_length && f->length != val)
				return -1;
			f->has_length = 1;
			f->length = val;
		} else if (rest_header_is(line, n, "Transfer-Encoding")) {
			v = rest_header_text(line, n, &vlen);
			if (have_te || vlen != 7 ||
			    strncasecmp(v, "chunked", 7))
				return -1;
			have_te = 1;
			f->chunked = 1;
		} else if (rest_header_is(line, n, "Upgrade")) {
			f->upgrade = 1;
		}
		line += n;
	}
	if (f->chunked && f->has_length)
		return -1;
	if (connect)
		f->upgrade = f->connect = 1;
	f->close_conn = f->chunked || f->length;
	return first ? -1 : 0;
}

static void rest_write_headers(struct rest_session *s, const char *hdr,
			       size_t len, int close_conn, int drop_upgrade,
			       struct evbuffer *out)
{
	const char *line = hdr;
	const char *end = hdr + len;
	int first = 1;

	while (line < end) {
		const char *eol = memchr(line, '\n', end - line);
		size_t n =
			eol ? (size_t)(eol - line) + 1 : (size_t)(end - line);

		if (first ||
		    !(rest_is_identity_header(line, n) ||
		      (drop_upgrade && rest_header_is(line, n, "Upgrade")) ||
		      (close_conn && rest_header_is(line, n, "Connection"))))
			evbuffer_add(out, line, n);
		if (first) {
			evbuffer_add_printf(out, "X-PV-Client: %s\r\n",
					    s->client);
			if (*s->role)
				evbuffer_add_printf(out, "X-PV-Role: %s\r\n",
						    s->role);
			// A provider that does not read this body would take it
			// for the next, untagged request.
			if (close_conn)
				evbuffer_add_printf(out,
						    "Connection: close\r\n");
			first = 0;
		}
		line += n;
	}
}

static void rest_close(struct rest_session *s, const char *why)
{
	fprintf(stderr, "%s: %s: %s, closing\n", MODULE_NAME, s->client, why);
	pvx_proxy_free(&s->proxy);
}

// A request has been forwarded in full. After an Upgrade or CONNECT, hold the
// consumer until the provider says whether it switched.
static void rest_request_done(struct rest_session *s)
{
	if (!s->upgrade) {
		s->state = REST_HEADERS;
		return;
	}
	s->state = REST_UPGRADE_WAIT;
	bufferevent_setwatermark(s->proxy.be_client, EV_READ, 0, REST_MAX_LINE);
}

// Move up to `s->remaining` bytes; true once they are all forwarded.
static int rest_forward_counted(struct rest_session *s, struct evbuffer *in,
				struct evbuffer *out)
{
	size_t n = evbuffer_get_length(in);

	if (n > s->remaining)
		n = s->remaining;
	evbuffer_remove_buffer(in, out, n);
	s->remaining -= n;
	return s->remaining == 0;
}

// Rewrite one request's header block and pick the state its body needs.
// Returns 1 when a block was handled, 0 to wait for more data, -1 to close.
static int rest_read_headers(struct rest_session *s, struct evbuffer *in,
			     struct evbuffer *out)
{
	struct evbuffer_ptr eoh = evbuffer_search(in, "\r\n\r\n", 4, NULL);
	struct rest_framing f;
	size_t hlen;
	char *hdr;
	int drop_upgrade = 0;
	int ret;

	if (eoh.pos < 0)
		return evbuffer_get_length(in) > REST_MAX_HEADERS ? -1 : 0;
	if ((size_t)eoh.pos > REST_MAX_HEADERS)
		return -1;

	hlen = (size_t)eoh.pos + 2; // keep the request's last header's CRLF
	hdr = malloc(hlen);
	if (!hdr)
		return -1;
	evbuffer_remove(in, hdr, hlen);
	evbuffer_drain(in, 2); // the empty line, re-added below
	ret = rest_parse_headers(hdr, hlen, &f);
	// Only the first request may switch: an earlier answer could look like 101.
	if (!ret && s->requests++) {
		drop_upgrade = f.upgrade;
		if (f.connect)
			ret = -1;
		f.upgrade = 0;
	}
	if (!ret) {
		rest_write_headers(s, hdr, hlen, f.close_conn, drop_upgrade,
				   out);
		evbuffer_add(out, "\r\n", 2);
	}
	free(hdr);
	if (ret)
		return -1;

	s->upgrade = f.upgrade;
	s->connect = f.connect;
	if (f.chunked) {
		s->state = REST_CHUNK_SIZE;
	} else if (f.has_length && f.length) {
		s->state = REST_BODY;
		s->remaining = f.length;
	} else {
		rest_request_done(s);
	}
	return 1;
}

// A chunk-size line (without CRLF): hex size, then optional ";extensions".
static int rest_parse_chunk_size(const char *l, size_t n, size_t *size)
{
	size_t i = 0, val = 0;

	if (memchr(l, '\n', n) || memchr(l, '\r', n))
		return -1;
	for (; i < n && isxdigit((unsigned char)l[i]); i++) {
		if (val > (SIZE_MAX >> 4))
			return -1;
		val = val * 16 +
		      (l[i] <= '9' ? l[i] - '0' : (l[i] | 0x20) - 'a' + 10);
	}
	if (!i)
		return -1;
	while (i < n && (l[i] == ' ' || l[i] == '\t'))
		i++;
	if (i < n && l[i] != ';')
		return -1;
	*size = val;
	return 0;
}

// Handle one chunk-size or trailer line. 1 done, 0 need more data, -1 close.
static int rest_read_line(struct rest_session *s, struct evbuffer *in,
			  struct evbuffer *out)
{
	struct evbuffer_ptr eol = evbuffer_search(in, "\r\n", 2, NULL);
	char line[REST_MAX_LINE];
	size_t size;

	if (eol.pos < 0)
		return evbuffer_get_length(in) > REST_MAX_LINE ? -1 : 0;
	if ((size_t)eol.pos >= sizeof(line))
		return -1;
	evbuffer_copyout(in, line, eol.pos);

	if (s->state == REST_CHUNK_SIZE) {
		if (rest_parse_chunk_size(line, eol.pos, &size))
			return -1;
		s->state = size ? REST_CHUNK_DATA : REST_TRAILERS;
		s->remaining = size;
	} else if (!eol.pos) {
		// The empty line ends the request.
		rest_request_done(s);
	} else {
		if (!rest_field_ok(line, eol.pos))
			return -1;
		if (rest_is_identity_header(line, eol.pos)) {
			evbuffer_drain(in, eol.pos + 2);
			return 1;
		}
	}
	evbuffer_remove_buffer(in, out, eol.pos + 2);
	return 1;
}

// Forward what the consumer sent. Returns -1 if the session was closed.
static int rest_forward(struct bufferevent *bev, struct rest_session *s)
{
	struct evbuffer *in = bufferevent_get_input(bev);
	struct evbuffer *out = bufferevent_get_output(s->proxy.be_provider);
	char end[2];
	int ret;

	pvx_proxy_touch(&s->proxy);
	while (evbuffer_get_length(in)) {
		switch (s->state) {
		case REST_HEADERS:
			ret = rest_read_headers(s, in, out);
			break;
		case REST_BODY:
			ret = 1;
			if (rest_forward_counted(s, in, out))
				rest_request_done(s);
			break;
		case REST_CHUNK_DATA:
			ret = 1;
			if (rest_forward_counted(s, in, out))
				s->state = REST_CHUNK_END;
			break;
		case REST_CHUNK_END:
			ret = 0;
			if (evbuffer_get_length(in) < 2)
				break;
			evbuffer_copyout(in, end, 2);
			if (end[0] != '\r' || end[1] != '\n') {
				ret = -1;
				break;
			}
			evbuffer_remove_buffer(in, out, 2);
			s->state = REST_CHUNK_SIZE;
			ret = 1;
			break;
		case REST_CHUNK_SIZE:
		case REST_TRAILERS:
			ret = rest_read_line(s, in, out);
			break;
		case REST_UPGRADE_WAIT:
			return 0;
		default:
			evbuffer_add_buffer(out, in);
			return 0;
		}
		if (ret < 0) {
			rest_close(s, "request cannot be framed");
			return -1;
		}
		if (!ret)
			return 0;
	}
	return 0;
}

static void rest_client_read_cb(struct bufferevent *bev, void *ctx)
{
	struct rest_session *s = ctx;

	if (!rest_forward(bev, s))
		pvx_proxy_throttle(&s->proxy, bev);
}

// The provider's reply to an Upgrade or CONNECT request decides whether the
// connection stops being HTTP (101, or 2xx for CONNECT) or carries on.
static void rest_provider_read_cb(struct bufferevent *bev, void *ctx)
{
	struct rest_session *s = ctx;
	struct evbuffer *in = bufferevent_get_input(bev);
	char st[12];
	int code;

	if (s->state != REST_UPGRADE_WAIT) {
		pvx_proxy_read_cb(bev, ctx);
		return;
	}
	if (evbuffer_get_length(in) < sizeof(st)) {
		pvx_proxy_touch(&s->proxy);
		return;
	}
	evbuffer_copyout(in, st, sizeof(st));
	code = (st[9] - '0') * 100 + (st[10] - '0') * 10 + (st[11] - '0');
	if (strncmp(st, "HTTP/1.", 7) || st[8] != ' ' || !isdigit(st[9]) ||
	    !isdigit(st[10]) || !isdigit(st[11]))
		code = 0;

	pvx_proxy_read_cb(bev, ctx);
	if (code == 101 || (s->connect && code / 100 == 2))
		s->state = REST_PASSTHROUGH;
	else
		s->state = REST_HEADERS;
	s->upgrade = 0;
	bufferevent_setwatermark(s->proxy.be_client, EV_READ, 0, 0);
	rest_client_read_cb(s->proxy.be_client, s);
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
	bufferevent_setcb(p->be_provider, rest_provider_read_cb, NULL,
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
		fd = pvx_helper_inject_unix_socket(link);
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
		return fd;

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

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
#include <errno.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <event2/event.h>
#include <event2/buffer.h>
#include <event2/util.h>
#include "../include/xconnect.h"
#include "proxy_common.h"

/*
 * How long a half-open proxy session (one side EOF'd, the other never closing)
 * may sit idle before we reclaim it. The timer is reset on every byte spliced,
 * so an actively streaming response never trips it; it only fires when nothing
 * has flowed for this long, which is what bounds fds against a provider that
 * holds a connection open after its consumer has gone.
 */
#define PVX_PROXY_LINGER_SECS 60

// Stop reading a side while this much waits for the other one, go on below LOW
#define PVX_PROXY_BUFFER_HIGH (1024 * 1024)
#define PVX_PROXY_BUFFER_LOW (256 * 1024)

// Connections of one link that are served at the same time
#define PVX_LINK_SESSIONS_MAX 256

/* How long to pause a listener after running out of file descriptors. */
#define PVX_EMFILE_BACKOFF_SECS 2

// Accepting on the listener of a link. Lives as long as a session of it does
struct pvx_gate {
	struct evconnlistener *listener; // NULL once the link let go of it
	struct event *backoff;
	unsigned sessions;
	int full; // at the limit, not accepting
	int logged; // until the number of sessions has come down again
	char *consumer;
	char *name;
};

static void gate_free_if_unused(struct pvx_gate *g)
{
	if (g->listener || g->sessions)
		return;
	free(g->consumer);
	free(g->name);
	free(g);
}

static void gate_leave(struct pvx_gate *g)
{
	g->sessions--;
	if (g->sessions < PVX_LINK_SESSIONS_MAX * 3 / 4)
		g->logged = 0;
	if (g->full && g->listener) {
		g->full = 0;
		if (!evtimer_pending(g->backoff, NULL))
			evconnlistener_enable(g->listener);
	}
	gate_free_if_unused(g);
}

// Count a session. At the limit further connections wait in the backlog
void pvx_proxy_count(struct pvx_proxy *p, const struct pvx_link *link)
{
	struct pvx_gate *g = link->gate;

	if (!g)
		return;
	p->gate = g;
	if (++g->sessions < PVX_LINK_SESSIONS_MAX)
		return;

	g->full = 1;
	evconnlistener_disable(g->listener);
	if (!g->logged) {
		fprintf(stderr,
			"pvx: link %s/%s has %d connections open, further ones wait\n",
			g->consumer, g->name, PVX_LINK_SESSIONS_MAX);
		g->logged = 1;
	}
}

struct bufferevent *pvx_proxy_peer(const struct pvx_proxy *p,
				   struct bufferevent *bev)
{
	return bev == p->be_client ? p->be_provider : p->be_client;
}

void pvx_proxy_free(struct pvx_proxy *p)
{
	if (!p)
		return;
	if (p->on_free)
		p->on_free(p);
	if (p->linger)
		event_free(p->linger);
	if (p->be_client)
		bufferevent_free(p->be_client);
	if (p->be_provider)
		bufferevent_free(p->be_provider);
	if (p->gate)
		gate_leave(p->gate);
	free(p);
}

static void proxy_linger_cb(evutil_socket_t fd, short what, void *ctx)
{
	(void)fd;
	(void)what;
	// Half-open session went idle past the window: reclaim it.
	pvx_proxy_free(ctx);
}

static void proxy_bump_linger(struct pvx_proxy *p);

// Data that goes out counts too: a slow reader may get nothing new for long
static void proxy_written_cb(struct evbuffer *buf,
			     const struct evbuffer_cb_info *info, void *ctx)
{
	(void)buf;

	if (info->n_deleted)
		proxy_bump_linger(ctx);
}

// Arm (or, if already armed, push back) the idle-linger timer. Called when a
// session becomes half-open and again on every read and write so active
// transfers are never cut short.
static void proxy_bump_linger(struct pvx_proxy *p)
{
	struct timeval tv = { PVX_PROXY_LINGER_SECS, 0 };

	if (!p->linger) {
		struct event_base *base = pvx_get_base();
		if (!base)
			return;
		p->linger = evtimer_new(base, proxy_linger_cb, p);
		if (!p->linger)
			return;
		if (p->be_client)
			evbuffer_add_cb(bufferevent_get_output(p->be_client),
					proxy_written_cb, p);
		if (p->be_provider)
			evbuffer_add_cb(bufferevent_get_output(p->be_provider),
					proxy_written_cb, p);
	}
	evtimer_add(p->linger, &tv);
}

// The slow side has caught up: read from the other one again
static void proxy_drained_cb(struct bufferevent *bev, void *ctx)
{
	struct pvx_proxy *p = ctx;
	struct bufferevent *src = pvx_proxy_peer(p, bev);
	bufferevent_data_cb readcb;
	bufferevent_event_cb eventcb;
	int src_eof = src == p->be_client ? p->client_eof : p->provider_eof;

	bufferevent_getcb(bev, &readcb, NULL, &eventcb, NULL);
	bufferevent_setcb(bev, readcb, NULL, eventcb, ctx);
	bufferevent_setwatermark(bev, EV_WRITE, 0, 0);
	if (!src_eof)
		bufferevent_enable(src, EV_READ);

	if (p->linger)
		proxy_bump_linger(p);
}

void pvx_proxy_throttle(struct pvx_proxy *p, struct bufferevent *src)
{
	struct bufferevent *dst = pvx_proxy_peer(p, src);
	bufferevent_data_cb readcb;
	bufferevent_event_cb eventcb;
	void *arg;

	if (evbuffer_get_length(bufferevent_get_output(dst)) <=
	    PVX_PROXY_BUFFER_HIGH)
		return;

	bufferevent_getcb(dst, &readcb, NULL, &eventcb, &arg);
	bufferevent_setcb(dst, readcb, proxy_drained_cb, eventcb, arg);
	bufferevent_setwatermark(dst, EV_WRITE, PVX_PROXY_BUFFER_LOW, 0);
	bufferevent_disable(src, EV_READ);
}

void pvx_proxy_read_cb(struct bufferevent *bev, void *ctx)
{
	struct pvx_proxy *p = ctx;
	struct bufferevent *other = pvx_proxy_peer(p, bev);

	evbuffer_add_buffer(bufferevent_get_output(other),
			    bufferevent_get_input(bev));
	pvx_proxy_throttle(p, bev);

	// Keep a half-open session alive as long as data keeps moving.
	if (p->linger)
		proxy_bump_linger(p);
}

void pvx_proxy_touch(struct pvx_proxy *p)
{
	if (p->linger)
		proxy_bump_linger(p);
}

static void proxy_pass_eof(struct pvx_proxy *p, struct bufferevent *to);

// What was still waiting for `bev` has been written
static void proxy_flushed_cb(struct bufferevent *bev, void *ctx)
{
	proxy_pass_eof(ctx, bev);
}

// The peer of `to` sends no more: say so to `to`. May free the session
static void proxy_pass_eof(struct pvx_proxy *p, struct bufferevent *to)
{
	bufferevent_data_cb readcb;
	bufferevent_event_cb eventcb;
	void *arg;

	// shutdown() would break the connect, CONNECTED calls again
	if (to == p->be_provider && !p->provider_connected)
		return;

	if (evbuffer_get_length(bufferevent_get_output(to))) {
		bufferevent_getcb(to, &readcb, NULL, &eventcb, &arg);
		bufferevent_setcb(to, readcb, proxy_flushed_cb, eventcb, arg);
		bufferevent_setwatermark(to, EV_WRITE, 0, 0);
		return;
	}

	shutdown(bufferevent_getfd(to), SHUT_WR);
	if (to == p->be_client)
		p->client_shut = 1;
	else
		p->provider_shut = 1;
	if (p->client_shut && p->provider_shut)
		pvx_proxy_free(p);
}

// A TCP address that never answers would hold the session for minutes
#define PVX_PROXY_CONNECT_SECS 10

// Time a consumer has to take the 503 and close
#define PVX_PROXY_503_SECS 5

static void refused_read_cb(struct bufferevent *bev, void *ctx)
{
	struct evbuffer *in = bufferevent_get_input(bev);
	(void)ctx;

	evbuffer_drain(in, evbuffer_get_length(in));
}

// The answer is out. Closing with unread input would reset and lose it
static void refused_write_cb(struct bufferevent *bev, void *ctx)
{
	struct pvx_proxy *p = ctx;

	if (p->client_eof)
		pvx_proxy_free(p);
	else
		shutdown(bufferevent_getfd(bev), SHUT_WR);
}

static void refused_event_cb(struct bufferevent *bev, short events, void *ctx)
{
	struct pvx_proxy *p = ctx;

	// a consumer may stop sending before the answer is out
	if ((events & BEV_EVENT_EOF) &&
	    evbuffer_get_length(bufferevent_get_output(bev))) {
		p->client_eof = 1;
		bufferevent_disable(bev, EV_READ);
		return;
	}
	if (events & (BEV_EVENT_EOF | BEV_EVENT_ERROR | BEV_EVENT_TIMEOUT))
		pvx_proxy_free(p);
}

// Tell the consumer that there is no provider and end the session
static void proxy_no_provider(struct pvx_proxy *p)
{
	struct timeval tv = { PVX_PROXY_503_SECS, 0 };
	struct linger reset = { 1, 0 };

	// the graph may already name a new provider process
	pvx_reconcile_kick();

	if (p->be_provider) {
		bufferevent_free(p->be_provider);
		p->be_provider = NULL;
	}

	if (p->on_no_provider != PVX_FAIL_HTTP) {
		// a reset, so that it does not look like an empty answer
		if (p->on_no_provider == PVX_FAIL_RESET)
			setsockopt(bufferevent_getfd(p->be_client), SOL_SOCKET,
				   SO_LINGER, &reset, sizeof(reset));
		pvx_proxy_free(p);
		return;
	}

	bufferevent_setwatermark(p->be_client, EV_READ | EV_WRITE, 0, 0);
	bufferevent_setcb(p->be_client, refused_read_cb, refused_write_cb,
			  refused_event_cb, p);
	bufferevent_set_timeouts(p->be_client, &tv, &tv);
	evbuffer_add_printf(bufferevent_get_output(p->be_client),
			    "HTTP/1.1 503 Service Unavailable\r\n"
			    "Content-Length: 0\r\n"
			    "Connection: close\r\n\r\n");
	bufferevent_enable(p->be_client,
			   p->client_eof ? EV_WRITE : EV_READ | EV_WRITE);
}

void pvx_proxy_event_cb(struct bufferevent *bev, short events, void *ctx)
{
	struct pvx_proxy *p = ctx;

	if ((events & BEV_EVENT_CONNECTED) && bev == p->be_provider) {
		p->provider_connected = 1;
		bufferevent_set_timeouts(bev, NULL, NULL);
		// the consumer may have finished sending while we connected
		if (p->half_close && p->client_eof) {
			proxy_pass_eof(p, bev);
			return;
		}
	}

	// only connecting to the provider has a time limit
	if (events & (BEV_EVENT_ERROR | BEV_EVENT_TIMEOUT)) {
		// A failing provider likely means a stale link: reconcile soon.
		if (bev == p->be_provider) {
			if (!p->provider_connected && p->on_no_provider) {
				proxy_no_provider(p);
				return;
			}
			pvx_reconcile_kick();
		}
		// A peer errored (e.g. write to a closed consumer): drop the pair.
		pvx_proxy_free(p);
		return;
	}

	if (events & BEV_EVENT_EOF) {
		if (bev == p->be_client)
			p->client_eof = 1;
		else
			p->provider_eof = 1;
		bufferevent_disable(bev, EV_READ);

		if (p->half_close) {
			// the idle timer stays as the backstop
			proxy_bump_linger(p);
			proxy_pass_eof(p, pvx_proxy_peer(p, bev));
			return;
		}

		// Both ends done: the response (if any) has already been spliced
		// to the still-draining side's output, so freeing now is safe.
		if (p->client_eof && p->provider_eof) {
			pvx_proxy_free(p);
			return;
		}

		// One end closed but the other has not. Keep the session so an
		// in-flight response can still flow, but bound the wait so a
		// provider that never EOFs cannot leak fds forever.
		proxy_bump_linger(p);
	}
}

static void listener_reenable_cb(evutil_socket_t fd, short what, void *arg)
{
	struct pvx_gate *g = arg;
	(void)fd;
	(void)what;

	if (!g->full)
		evconnlistener_enable(g->listener);
}

static void listener_error_cb(struct evconnlistener *lev, void *ctx)
{
	struct pvx_link *link = ctx;
	const char *who = (link && link->type) ? link->type : "pvx";
	const char *name = (link && link->name) ? link->name : "?";
	int err = EVUTIL_SOCKET_ERROR();

	if (err == EMFILE || err == ENFILE) {
		struct timeval tv = { PVX_EMFILE_BACKOFF_SECS, 0 };

		fprintf(stderr,
			"pvx-%s: accept() for %s failed: %s; pausing listener for %ds\n",
			who, name, strerror(err), PVX_EMFILE_BACKOFF_SECS);

		evconnlistener_disable(lev);
		if (!link->gate || evtimer_add(link->gate->backoff, &tv) < 0)
			evconnlistener_enable(lev);
		return;
	}

	fprintf(stderr, "pvx-%s: accept() for %s failed: %s\n", who, name,
		strerror(err));
}

void pvx_listener_guard(struct pvx_link *link)
{
	struct pvx_gate *g = calloc(1, sizeof(*g));

	if (!g)
		return;
	g->listener = link->listener;
	g->consumer = strdup(link->consumer);
	g->name = strdup(link->name);
	g->backoff = evtimer_new(pvx_get_base(), listener_reenable_cb, g);
	if (!g->consumer || !g->name || !g->backoff) {
		if (g->backoff)
			event_free(g->backoff);
		g->listener = NULL;
		gate_free_if_unused(g);
		return;
	}
	link->gate = g;
	evconnlistener_set_error_cb(link->listener, listener_error_cb);
}

void pvx_listener_close(struct pvx_link *link)
{
	struct pvx_gate *g = link->gate;

	if (g) {
		// the pending timer must not reach a freed listener
		event_free(g->backoff);
		g->listener = NULL;
		gate_free_if_unused(g);
		link->gate = NULL;
	}
	evconnlistener_free(link->listener);
	link->listener = NULL;
}

int pvx_proxy_listen(struct pvx_link *link, evconnlistener_cb accept_cb)
{
	struct event_base *base = pvx_get_base();

	xc_debug("pvx-%s: Injecting socket %s into pid %d\n", link->type,
		 link->consumer_socket, link->consumer_pid);
	int fd = link->consumer_addr_len ? pvx_helper_inject_tcp_socket(link) :
					   pvx_helper_inject_unix_socket(link);
	if (fd < 0)
		return fd;

	link->listener =
		evconnlistener_new(base, accept_cb, link,
				   LEV_OPT_CLOSE_ON_FREE | LEV_OPT_REUSEABLE,
				   -1, fd);
	if (!link->listener) {
		fprintf(stderr, "Could not create listener for %s\n",
			link->consumer_socket);
		close(fd);
		return -1;
	}

	// Survive fd exhaustion instead of busy-looping on accept().
	pvx_listener_guard(link);

	return 0;
}

static int provider_runs(const struct pvx_link *link)
{
	return link->provider_pid > 0 && link->provider_start &&
	       pvx_helper_pid_start(link->provider_pid) == link->provider_start;
}

// A bufferevent for the provider side and the address to connect it to
static struct bufferevent *provider_bufferevent(const struct pvx_link *link,
						struct sockaddr_storage *addr,
						socklen_t *len)
{
	struct sockaddr_un *sun = (struct sockaddr_un *)addr;
	evutil_socket_t fd = -1;
	int on = 1;

	if (link->provider_addr_len) {
		// made in the provider's namespace, connected from ours
		fd = pvx_helper_netns_socket(link->provider_pid,
					     link->provider_start,
					     link->provider_addr.ss_family);
		if (fd < 0)
			return NULL;
		setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof(on));
		*addr = link->provider_addr;
		*len = link->provider_addr_len;
	} else {
		// the provider's path is reached through its root directory
		memset(addr, 0, sizeof(*addr));
		sun->sun_family = AF_UNIX;
		snprintf(sun->sun_path, sizeof(sun->sun_path),
			 "/proc/%d/root%s", link->provider_pid,
			 link->provider_socket);
		*len = sizeof(*sun);
	}

	struct bufferevent *bev = bufferevent_socket_new(
		pvx_get_base(), fd,
		BEV_OPT_CLOSE_ON_FREE | BEV_OPT_DEFER_CALLBACKS);
	if (!bev && fd >= 0)
		close(fd);
	return bev;
}

void pvx_proxy_start(struct pvx_proxy *p, const struct pvx_link *link,
		     evutil_socket_t fd, bufferevent_data_cb client_read,
		     bufferevent_data_cb provider_read)
{
	struct sockaddr_storage addr;
	socklen_t len;

	// DEFER_CALLBACKS keeps bufferevent_socket_connect() from invoking our
	// event callback re-entrantly on an immediate connect failure (which
	// would free the session while we still use it below), and makes
	// freeing a bufferevent from within its own callback safe.
	p->be_client = bufferevent_socket_new(pvx_get_base(), fd,
					      BEV_OPT_CLOSE_ON_FREE |
						      BEV_OPT_DEFER_CALLBACKS);
	if (!p->be_client) {
		close(fd);
		pvx_proxy_free(p);
		return;
	}
	pvx_proxy_count(p, link);
	bufferevent_setcb(p->be_client, client_read, NULL, pvx_proxy_event_cb,
			  p);

	if (!provider_runs(link)) {
		proxy_no_provider(p);
		return;
	}

	p->be_provider = provider_bufferevent(link, &addr, &len);
	if (!p->be_provider) {
		proxy_no_provider(p);
		return;
	}
	// Register callbacks before connecting so a deferred error is handled.
	bufferevent_setcb(p->be_provider, provider_read, NULL,
			  pvx_proxy_event_cb, p);

	if (link->provider_addr_len) {
		struct timeval tv = { PVX_PROXY_CONNECT_SECS, 0 };

		bufferevent_set_timeouts(p->be_provider, NULL, &tv);
	}

	if (bufferevent_socket_connect(p->be_provider, (struct sockaddr *)&addr,
				       len) < 0) {
		fprintf(stderr, "Could not connect to provider socket %s\n",
			link->provider_socket);
		proxy_no_provider(p);
		return;
	}

	bufferevent_enable(p->be_client, EV_READ | EV_WRITE);
	bufferevent_enable(p->be_provider, EV_READ | EV_WRITE);
}

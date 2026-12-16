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

#include "ctrl_caller.h"
#include "config.h"
#include "pantavisor.h"
#include "platforms.h"
#include "cgroup.h"
#include "state.h"
#include "utils/list.h"

#include <event2/http.h>
#include <event2/bufferevent.h>

#include <stdlib.h>
#include <string.h>

#define MODULE_NAME "ctrl-caller"
#define pv_log(level, msg, ...) vlog(MODULE_NAME, level, msg, ##__VA_ARGS__)
#include "log.h"

// connections and the caller that opened them, until their request is done
struct ctrl_caller_conn {
	int fd;
	char *name;
	struct dl_list lst;
};

static struct dl_list ctrl_callers = DL_LIST_HEAD_INIT(ctrl_callers);

static int _ctrl_caller_get_fd(struct evhttp_request *req)
{
	struct evhttp_connection *con = evhttp_request_get_connection(req);
	if (!con)
		return -1;

	return bufferevent_getfd(evhttp_connection_get_bufferevent(con));
}

static struct ctrl_caller_conn *_ctrl_caller_get(int fd)
{
	struct ctrl_caller_conn *it;
	dl_list_for_each(it, &ctrl_callers, struct ctrl_caller_conn, lst)
	{
		if (it->fd == fd)
			return it;
	}
	return NULL;
}

static void _ctrl_caller_free(struct ctrl_caller_conn *conn)
{
	dl_list_del(&conn->lst);
	free(conn->name);
	free(conn);
}

void pv_ctrl_caller_accept(struct evhttp_request *req)
{
	int fd = _ctrl_caller_get_fd(req);
	if (fd < 0)
		return;

	// left by a connection on this fd that closed before its answer
	struct ctrl_caller_conn *conn = _ctrl_caller_get(fd);
	if (conn)
		_ctrl_caller_free(conn);

	char *name = pv_cgroup_get_peer_name(fd, NULL);
	if (!name) {
		pv_log(WARN, "couldn't identify caller on fd %d", fd);
		return;
	}

	conn = calloc(1, sizeof(*conn));
	if (!conn) {
		pv_log(ERROR, "couldn't allocate caller for fd %d", fd);
		free(name);
		return;
	}

	conn->fd = fd;
	conn->name = name;
	dl_list_add(&ctrl_callers, &conn->lst);
}

void pv_ctrl_caller_release(struct evhttp_request *req)
{
	struct ctrl_caller_conn *conn =
		_ctrl_caller_get(_ctrl_caller_get_fd(req));
	if (conn)
		_ctrl_caller_free(conn);
}

void pv_ctrl_caller_free_all(void)
{
	struct ctrl_caller_conn *it, *tmp;
	dl_list_for_each_safe(it, tmp, &ctrl_callers, struct ctrl_caller_conn,
			      lst)
	{
		_ctrl_caller_free(it);
	}
}

int pv_ctrl_caller_init(struct pv_ctrl_caller *caller,
			struct evhttp_request *req)
{
	int fd = _ctrl_caller_get_fd(req);
	struct ctrl_caller_conn *conn = _ctrl_caller_get(fd);
	if (!conn) {
		pv_log(WARN, "unknown caller on fd %d", fd);
		return -1;
	}

	const char *name = conn->name;

	caller->method = evhttp_request_get_command(req);

	struct pantavisor *pv = pv_get_instance();
	caller->plat = pv_state_fetch_platform(pv->state, name);
	bool is_pv = !strcmp(name, "_pv_");

	if (!caller->plat && !is_pv) {
		pv_log(WARN, "platform %s not found in current state", name);
		return -1;
	}

	if (is_pv)
		caller->is_privileged = true;
	else
		caller->is_privileged =
			pv_platform_has_role(caller->plat, PLAT_ROLE_MGMT);

	return 0;
}

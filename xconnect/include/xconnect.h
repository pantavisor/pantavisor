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
#ifndef PV_XCONNECT_H
#define PV_XCONNECT_H

#include <event2/event.h>
#include <event2/buffer.h>
#include <event2/bufferevent.h>
#include <event2/listener.h>
#include <stdbool.h>
#include <sys/queue.h>
#include <sys/socket.h>

// We use the same list implementation as pantavisor if available
#include "../../utils/list.h"

struct pvx_link {
	char *consumer;
	int consumer_pid;
	char *provider;
	int provider_pid;
	char *name;
	char *type;
	char *role;
	char *interface;
	char *provider_socket;
	char *consumer_socket; // Virtual socket path
	int uid; // hosted-bus role uid for SASL masquerade, -1 if not set
	// set when the consumer socket is a TCP address, length 0 for a path
	struct sockaddr_storage consumer_addr;
	socklen_t consumer_addr_len;
	// the same for the provider socket
	struct sockaddr_storage provider_addr;
	socklen_t provider_addr_len;
	// tells the provider apart from a later process with the same pid
	unsigned long long provider_start;
	bool refused; // cannot be set up as written
	bool default_path; // consumer_socket was not given as a target

	struct pvx_plugin *plugin;
	struct evconnlistener *listener;
	struct pvx_gate *gate; // owned by proxy_common.c
	void *plugin_data;
	bool established; // Track if link setup completed
	unsigned fails; // attempts that failed in a row
	bool seen; // still in the graph on the current reconcile
	// tells the consumer apart from a later process with the same pid
	unsigned long long consumer_start;
	// the socket file placed in the consumer, 0 if none
	unsigned long long socket_dev;
	unsigned long long socket_ino;
	struct dl_list list;
};

struct pvx_plugin {
	const char *type;
	int (*init)(void);
	int (*on_link_added)(struct pvx_link *link);
	int (*on_link_removed)(struct pvx_link *link);

	// Callback when a new client connects to the virtual socket
	void (*on_accept)(struct evconnlistener *listener, evutil_socket_t fd,
			  struct sockaddr *address, int socklen, void *arg);
};

// Verbose per-connection logging, off by default (PV_XCONNECT_DEBUG=1 or SIGUSR2)
extern int pvx_debug;
#define xc_debug(...)                                                          \
	do {                                                                   \
		if (pvx_debug)                                                 \
			printf(__VA_ARGS__);                                   \
	} while (0)

// Core Helpers
struct event_base *pvx_get_base(void);
// Reconcile soon and reset the backoff (e.g. a provider went away)
void pvx_reconcile_kick(void);
// the consumer path holds a file that is not a socket
#define PVX_ERR_NOT_SOCKET (-2)
// the TCP address is taken or not there in the consumer, errno says which
#define PVX_ERR_ADDR (-3)
// Opens what the helpers need once, before the first link
int pvx_helper_init(void);
// Returns the listening fd, -1 or PVX_ERR_NOT_SOCKET
int pvx_helper_inject_unix_socket(struct pvx_link *link);
// Returns the listening fd, -1 or PVX_ERR_ADDR
int pvx_helper_inject_tcp_socket(struct pvx_link *link);
// Reads a "tcp:ADDRESS:PORT" value, 0 on success
int pvx_helper_parse_tcp(const char *value, struct sockaddr_storage *addr,
			 socklen_t *len);
// A TCP socket in the network namespace of the process, -1 on failure
int pvx_helper_netns_socket(int pid, unsigned long long start, int family);
unsigned long long pvx_helper_pid_start(int pid);
void pvx_helper_remove_unix_socket(const struct pvx_link *link);
int pvx_helper_inject_devnode(const char *target_path, int consumer_pid,
			      const char *source_path, int provider_pid);

#endif

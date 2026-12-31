#include <stdio.h>
#include <stdlib.h>
#include <signal.h>
#include <string.h>
#include <errno.h>
#include <limits.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/resource.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <event2/event.h>
#include <event2/bufferevent.h>
#include <event2/buffer.h>
#include <event2/listener.h>
#include <picohttpparser.h>
#include <jsmn/jsmnutil.h>
#include "utils/json.h"

#include "include/xconnect.h"
#include "include/pvx_names.h"

#define PV_CTRL_SOCKET "/run/pantavisor/pv/pv-ctrl"
// Reconcile interval backs off from MIN to MAX while the graph is steady
#define RECONCILE_MIN_SEC 5
#define RECONCILE_MAX_SEC 15
// Repeat a failing link's error only every Nth retry
#define LINK_FAIL_LOG_EVERY 20
// A longer answer from pv-ctrl is not taken for a graph
#define GRAPH_RESPONSE_MAX (1024 * 1024)
#define GRAPH_TIMEOUT_SEC 30

static struct event_base *g_base;
static struct dl_list g_links;
static struct event *g_reconcile_timer;
static bool g_empty; // graph has no links
static int g_interval = RECONCILE_MIN_SEC;
static bool g_unsettled; // a link was added/retried/failed this tick
static bool g_kicked; // reconcile requested by a plugin or signal
static char *g_last_graph;
static struct bufferevent *g_ctrl_bev; // the graph fetch in progress
static char g_fetch_failure[128]; // last one logged, empty after success

int pvx_debug;

extern struct pvx_plugin pvx_plugin_unix;
extern struct pvx_plugin pvx_plugin_rest;
extern struct pvx_plugin pvx_plugin_dbus;
extern struct pvx_plugin pvx_plugin_drm;
extern struct pvx_plugin pvx_plugin_wayland;

static struct pvx_plugin *plugins[] = { &pvx_plugin_unix,    &pvx_plugin_rest,
					&pvx_plugin_dbus,    &pvx_plugin_drm,
					&pvx_plugin_wayland, NULL };

struct event_base *pvx_get_base(void)
{
	return g_base;
}

static struct pvx_plugin *find_plugin(const char *type)
{
	for (int i = 0; plugins[i]; i++) {
		if (!strcmp(plugins[i]->type, type))
			return plugins[i];
	}
	return NULL;
}

// Links are keyed on (consumer, name, target). The target (resolved consumer
// socket) is part of the key so a multi-identity consumer can hold several
// links to the same service name on different sockets (e.g. distinct dbus roles
// on the hosted system bus) without them tearing each other down on reconcile.
static struct pvx_link *find_link(const char *consumer, const char *name,
				  const char *target)
{
	struct pvx_link *link;
	dl_list_for_each(link, &g_links, struct pvx_link, list)
	{
		if (link->consumer && link->name &&
		    !strcmp(link->consumer, consumer) &&
		    !strcmp(link->name, name) &&
		    ((!target && !link->consumer_socket) ||
		     (target && link->consumer_socket &&
		      !strcmp(target, link->consumer_socket))))
			return link;
	}
	return NULL;
}

// Closes what a link holds, the entry itself stays
static void pvx_link_close(struct pvx_link *link)
{
	// Let the plugin release any per-link resources before we drop the
	// listener that owns the (possibly injected) listening socket.
	if (link->plugin && link->plugin->on_link_removed)
		link->plugin->on_link_removed(link);

	// The link owns its listener; freeing it here closes the listening
	// socket and prevents a listener/fd leak when a link is replaced (e.g.
	// on container restart) or retried.
	if (link->listener) {
		evconnlistener_free(link->listener);
		link->listener = NULL;
	}
}

static void pvx_link_free(struct pvx_link *link)
{
	if (!link)
		return;

	pvx_link_close(link);
	free(link->name);
	free(link->consumer);
	free(link->role);
	free(link->provider_socket);
	free(link->interface);
	free(link->consumer_socket);
	free(link->type);
	free(link);
}

// A class link may only use its fixed path in the consumer
static bool class_link_allowed(const char *json, jsmntok_t *itok, int obj_tokc,
			       const struct pvx_link *link)
{
	char path[PATH_MAX];
	char *class_name =
		pv_json_get_value_toplevel(json, "class", itok, obj_tokc);
	bool by_class = class_name != NULL;
	free(class_name);

	if (!by_class)
		return true;
	if (!pvx_service_name_is_plain(link->name))
		return false;

	snprintf(path, sizeof(path), PVX_SERVICES_DIR "/%s.sock", link->name);
	return !strcmp(path, link->consumer_socket);
}

// Why the link cannot be set up as written, NULL if it can
static const char *link_refusal(struct pvx_link *link)
{
	enum pvx_addr_form consumer =
		link->default_path ? PVX_ADDR_PATH :
				     pvx_addr_form(link->consumer_socket);
	enum pvx_addr_form provider = pvx_addr_form(link->provider_socket);

	if (consumer == PVX_ADDR_UNKNOWN || provider == PVX_ADDR_UNKNOWN)
		return "unknown address form";
	if (consumer != PVX_ADDR_TCP && provider != PVX_ADDR_TCP)
		return NULL;
	if (strcmp(link->plugin->type, "unix") &&
	    strcmp(link->plugin->type, "rest"))
		return "this type takes no TCP address";
	if (consumer == PVX_ADDR_TCP &&
	    pvx_helper_parse_tcp(link->consumer_socket, &link->consumer_addr,
				 &link->consumer_addr_len))
		return "not a TCP address";
	if (provider == PVX_ADDR_TCP &&
	    pvx_helper_parse_tcp(link->provider_socket, &link->provider_addr,
				 &link->provider_addr_len))
		return "not a TCP address";
	return NULL;
}

static bool is_loopback(const struct sockaddr_storage *addr)
{
	if (addr->ss_family == AF_INET6)
		return IN6_IS_ADDR_LOOPBACK(
			&((const struct sockaddr_in6 *)addr)->sin6_addr);
	return (ntohl(((const struct sockaddr_in *)addr)->sin_addr.s_addr) >>
		24) == IN_LOOPBACKNET;
}

// A consumer that stopped keeps its pid in the graph
static bool process_gone(int pid, unsigned long long start)
{
	return pid > 0 && pvx_helper_pid_start(pid) != start;
}

static int parse_pid_field(const char *json, const char *key, jsmntok_t *tokv,
			   int tokc)
{
	char *pid_str = pv_json_get_value_toplevel(json, key, tokv, tokc);
	if (!pid_str)
		return 0;

	char *endptr;
	long val = strtol(pid_str, &endptr, 10);
	int pid = (*endptr == '\0' && val > 0 && val <= INT_MAX) ? (int)val : 0;
	free(pid_str);
	return pid;
}

static struct pvx_link *parse_link(const char *json, jsmntok_t *itok,
				   int obj_tokc, struct pvx_plugin *plugin)
{
	struct pvx_link *link = calloc(1, sizeof(*link));
	if (!link)
		return NULL;

	link->consumer =
		pv_json_get_value_toplevel(json, "consumer", itok, obj_tokc);
	link->name = pv_json_get_value_toplevel(json, "name", itok, obj_tokc);
	link->type = pv_json_get_value_toplevel(json, "type", itok, obj_tokc);
	link->role = pv_json_get_value_toplevel(json, "role", itok, obj_tokc);
	link->provider_socket =
		pv_json_get_value_toplevel(json, "socket", itok, obj_tokc);
	link->interface =
		pv_json_get_value_toplevel(json, "interface", itok, obj_tokc);

	// Hosted system-bus links carry the role's resolved uid; the dbus plugin
	// masquerades to it directly instead of an /etc/passwd lookup. Absent for
	// legacy per-provider links, which keep the passwd path (uid stays -1).
	char *uid_str = pv_json_get_value_toplevel(json, "uid", itok, obj_tokc);
	if (uid_str) {
		char *uend;
		long uval = strtol(uid_str, &uend, 10);
		link->uid = (*uend == '\0' && uval >= 0 && uval <= INT_MAX) ?
				    (int)uval :
				    -1;
		free(uid_str);
	} else {
		link->uid = -1;
	}

	if (!link->name || !link->consumer || !link->provider_socket) {
		fprintf(stderr, "Link missing required fields\n");
		pvx_link_free(link);
		return NULL;
	}

	link->consumer_pid =
		parse_pid_field(json, "consumer_pid", itok, obj_tokc);
	link->provider_pid =
		parse_pid_field(json, "provider_pid", itok, obj_tokc);

	char *target =
		pv_json_get_value_toplevel(json, "target", itok, obj_tokc);
	if (target && target[0]) {
		link->consumer_socket = strdup(target);
	} else if (link->interface && link->interface[0]) {
		link->default_path = true;
		link->consumer_socket = strdup(link->interface);
	} else {
		char path[PATH_MAX];
		link->default_path = true;
		snprintf(path, sizeof(path), "/tmp/pvx_%s_%s.sock",
			 link->consumer, link->name);
		link->consumer_socket = strdup(path);
	}
	free(target);

	link->plugin = plugin;
	return link;
}

static void swap_string(char **a, char **b)
{
	char *tmp = *a;

	*a = *b;
	*b = tmp;
}

// The listener of a unix or rest link does not depend on the provider
static bool keeps_listener(const struct pvx_link *link)
{
	return !strcmp(link->plugin->type, "unix") ||
	       !strcmp(link->plugin->type, "rest");
}

static bool update_provider(struct pvx_link *link, struct pvx_link *now)
{
	if (link->plugin != now->plugin || !keeps_listener(link))
		return false;

	printf("Provider of link %s/%s changed (pid %d->%d)\n", link->consumer,
	       link->name, link->provider_pid, now->provider_pid);
	link->provider_pid = now->provider_pid;
	link->provider_start = pvx_helper_pid_start(now->provider_pid);
	// its new services.json may name another socket
	swap_string(&link->provider_socket, &now->provider_socket);
	swap_string(&link->role, &now->role);
	link->provider_addr = now->provider_addr;
	link->provider_addr_len = now->provider_addr_len;
	return true;
}

static void reconcile_link(const char *json, jsmntok_t *itok, int obj_tokc)
{
	char *type = pv_json_get_value_toplevel(json, "type", itok, obj_tokc);
	if (!type)
		return;

	struct pvx_plugin *plugin = find_plugin(type);
	if (!plugin) {
		fprintf(stderr, "No plugin found for type %s\n", type);
		free(type);
		return;
	}
	free(type);

	// Parse first so the key (consumer, name, resolved target) and the new
	// pids are available before we decide whether an existing link stands.
	struct pvx_link *link = parse_link(json, itok, obj_tokc, plugin);
	if (!link)
		return;

	if (!class_link_allowed(json, itok, obj_tokc, link)) {
		xc_debug("Refusing link %s/%s -> %s\n", link->consumer,
			 link->name, link->consumer_socket);
		pvx_link_free(link);
		return;
	}

	struct pvx_link *existing =
		find_link(link->consumer, link->name, link->consumer_socket);

	const char *refusal = link_refusal(link);
	if (refusal) {
		if (existing && existing->refused &&
		    !strcmp(existing->provider_socket, link->provider_socket)) {
			existing->seen = true;
			pvx_link_free(link);
			return;
		}
		if (existing) {
			if (existing->listener)
				pvx_helper_remove_unix_socket(existing);
			dl_list_del(&existing->list);
			pvx_link_free(existing);
		}
		fprintf(stderr, "Refusing link %s/%s (%s -> %s): %s\n",
			link->consumer, link->name, link->consumer_socket,
			link->provider_socket, refusal);
		// listed so that it is reported once
		link->refused = true;
		link->seen = true;
		dl_list_init(&link->list);
		dl_list_add_tail(&g_links, &link->list);
		return;
	}

	// an open listener would keep a stopped consumer's namespace alive.
	// Pid 0 says it stopped, also while the old process is still there
	if (existing && existing->established &&
	    (!link->consumer_pid ||
	     (link->consumer_pid == existing->consumer_pid &&
	      process_gone(existing->consumer_pid, existing->consumer_start)))) {
		printf("Closing link %s/%s: the consumer stopped\n",
		       link->consumer, link->name);
		dl_list_del(&existing->list);
		pvx_link_free(existing);
		existing = NULL;
		g_unsettled = true;
	}

	// a consumer that does not run has no place for the link
	if (!(existing && existing->established) &&
	    !(link->consumer_pid && pvx_helper_pid_start(link->consumer_pid))) {
		xc_debug("Waiting for consumer %s of %s\n", link->consumer,
			 link->name);
		if (existing) {
			dl_list_del(&existing->list);
			pvx_link_free(existing);
		}
		pvx_link_free(link);
		return;
	}

	if (existing && existing->established) {
		// The key survives a container restart, but a restarted peer's pid
		// changes: the old proxy would keep connecting to the dead provider
		// pid and the consumer socket would never be re-injected into the
		// new namespace. Detect the pid change and re-establish; otherwise
		// leave the working link untouched.
		// A reported pid of 0 means "unknown/down" (or a host-side peer);
		// don't tear down a working link until a real, different pid shows.
		bool cpid_changed =
			link->consumer_pid &&
			link->consumer_pid != existing->consumer_pid;
		// a listener that stays also notes that its provider stopped
		bool ppid_changed =
			(link->provider_pid || keeps_listener(existing)) &&
			link->provider_pid != existing->provider_pid;
		if (!cpid_changed && !ppid_changed) {
			// the link stays, but must forget a provider that stopped
			if (!link->provider_pid)
				existing->provider_pid = 0;
			existing->seen = true;
			pvx_link_free(link);
			return;
		}
		g_unsettled = true;
		if (!cpid_changed && update_provider(existing, link)) {
			existing->seen = true;
			pvx_link_free(link);
			return;
		}
		printf("Re-establishing link %s/%s (target %s) after restart (consumer pid %d->%d, provider pid %d->%d)\n",
		       link->consumer, link->name, link->consumer_socket,
		       existing->consumer_pid, link->consumer_pid,
		       existing->provider_pid, link->provider_pid);
		dl_list_del(&existing->list);
		pvx_link_free(existing);
	} else if (existing) {
		g_unsettled = true;
		xc_debug("Retrying link: %s/%s\n", link->consumer, link->name);
		// a new consumer process is reported from the start again
		if (link->consumer_pid == existing->consumer_pid)
			link->fails = existing->fails;
		dl_list_del(&existing->list);
		pvx_link_free(existing);
	}

	dl_list_init(&link->list);
	dl_list_add_tail(&g_links, &link->list);

	if (link->fails)
		xc_debug("Adding link: %s/%s\n", link->consumer, link->name);
	else
		printf("Adding link: %s (pid=%d, %s) -> %s (inject to: %s)\n",
		       link->consumer ? link->consumer : "unknown",
		       link->consumer_pid, link->type, link->provider_socket,
		       link->consumer_socket);

	// a different start time afterwards means the pid was reused meanwhile
	unsigned long long start = pvx_helper_pid_start(link->consumer_pid);
	link->consumer_start = start;
	link->provider_start = pvx_helper_pid_start(link->provider_pid);
	int rc = plugin->on_link_added(link);
	int err = errno;
	const char *reason = "";
	char addr_reason[128];

	if (rc == PVX_ERR_NOT_SOCKET) {
		reason = ": the path exists and is not a socket";
	} else if (rc == PVX_ERR_ADDR) {
		snprintf(addr_reason, sizeof(addr_reason),
			 ": %s is %s in the consumer", link->consumer_socket,
			 err == EADDRINUSE ? "in use" : "not available");
		reason = addr_reason;
	} else if (!rc && (!start ||
			   pvx_helper_pid_start(link->consumer_pid) != start)) {
		reason = ": the consumer process changed";
		rc = -1;
	}

	if (rc < 0) {
		g_unsettled = true;
		// Log the first failure of a link, then only every Nth retry
		if (link->fails++ % LINK_FAIL_LOG_EVERY == 0)
			fprintf(stderr,
				"Failed to add link for %s (attempt %u)%s\n",
				link->name, link->fails, reason);
		// kept in the list, without a listener, for the next retry
		pvx_link_close(link);
		link->seen = true;
	} else {
		g_unsettled = true;
		link->fails = 0;
		link->established = true;
		link->seen = true;
		printf("Link established: %s/%s\n", link->consumer, link->name);
		if (link->consumer_addr_len &&
		    !strcmp(link->plugin->type, "rest") &&
		    !is_loopback(&link->consumer_addr))
			printf("Link %s/%s: whoever can reach %s is presented as %s\n",
			       link->consumer, link->name,
			       link->consumer_socket, link->consumer);
	}
}

static bool same_path(const char *a, const char *b)
{
	char na[PATH_MAX];
	char nb[PATH_MAX];

	if (!pvx_path_normalize(a, na, sizeof(na)) ||
	    !pvx_path_normalize(b, nb, sizeof(nb)))
		return !strcmp(a, b);

	return !strcmp(na, nb);
}

static bool path_in_use(const struct pvx_link *gone)
{
	struct pvx_link *link;
	dl_list_for_each(link, &g_links, struct pvx_link, list)
	{
		if (link->listener && link->seen &&
		    !strcmp(link->consumer, gone->consumer) &&
		    same_path(link->consumer_socket, gone->consumer_socket))
			return true;
	}
	return false;
}

// Drop every link that the graph no longer lists
static void remove_stale_links(void)
{
	struct pvx_link *link, *tmp;
	dl_list_for_each_safe(link, tmp, &g_links, struct pvx_link, list)
	{
		if (link->seen)
			continue;

		g_unsettled = true;
		if (link->established)
			printf("Removing link %s/%s (%s)\n", link->consumer,
			       link->name, link->consumer_socket);
		dl_list_del(&link->list);
		// only links with a listener put a socket in the consumer
		if (link->listener && !path_in_use(link))
			pvx_helper_remove_unix_socket(link);
		pvx_link_free(link);
	}
}

// False if json is not a complete graph, which leaves all links alone
static bool reconcile_graph(const char *json, bool changed)
{
	jsmntok_t *tokv = NULL;
	int tokc;

	if (jsmnutil_parse_json(json, &tokv, &tokc) <= 0 || !tokv) {
		free(tokv);
		return false;
	}

	if (tokv->type != JSMN_ARRAY) {
		free(tokv);
		return false;
	}

	int count = jsmnutil_array_count(json, tokv);
	if (changed)
		printf("Reconciling graph with %d links\n", count);
	else
		xc_debug("Reconciling graph with %d links\n", count);
	if (count == 0)
		g_empty = true;

	jsmntok_t **items = jsmnutil_get_array_toks(json, tokv);
	if (!items) {
		free(tokv);
		return false;
	}

	struct pvx_link *link;
	dl_list_for_each(link, &g_links, struct pvx_link, list)
	{
		link->seen = false;
	}

	for (int i = 0; items[i]; i++) {
		jsmntok_t *itok = items[i];
		int obj_tokc = items[i + 1] ? items[i + 1] - items[i] :
					      (tokv + tokc) - itok;
		reconcile_link(json, itok, obj_tokc);
	}

	remove_stale_links();

	jsmnutil_tokv_free(items);
	free(tokv);
	return true;
}
static void schedule_next(bool reset)
{
	if (reset || g_kicked)
		g_interval = RECONCILE_MIN_SEC;
	else if (g_empty)
		g_interval = RECONCILE_MAX_SEC;
	else
		g_interval = g_interval * 2 > RECONCILE_MAX_SEC ?
				     RECONCILE_MAX_SEC :
				     g_interval * 2;
	g_kicked = false;

	struct timeval tv = { g_interval, 0 };
	evtimer_add(g_reconcile_timer, &tv);
	xc_debug("Next reconcile in %ds\n", g_interval);
}

void pvx_reconcile_kick(void)
{
	// A timer already armed at the minimum must not be pushed out again
	bool backed_off = g_interval > RECONCILE_MIN_SEC;

	g_kicked = true;
	g_interval = RECONCILE_MIN_SEC;

	if (backed_off && g_reconcile_timer &&
	    evtimer_pending(g_reconcile_timer, NULL)) {
		struct timeval tv = { RECONCILE_MIN_SEC, 0 };
		evtimer_add(g_reconcile_timer, &tv);
	}
}

static void fetch_finish(bool reset)
{
	if (g_ctrl_bev)
		bufferevent_free(g_ctrl_bev);
	g_ctrl_bev = NULL;
	schedule_next(reset);
}

static void fetch_fail(const char *why)
{
	// log again only when the reason changes
	if (strncmp(g_fetch_failure, why, sizeof(g_fetch_failure) - 1))
		fprintf(stderr, "Failed to fetch graph: %s\n", why);
	snprintf(g_fetch_failure, sizeof(g_fetch_failure), "%s", why);
	fetch_finish(true);
}

static void handle_response(struct evbuffer *input)
{
	size_t len = evbuffer_get_length(input);
	char *data = malloc(len + 1);
	if (!data) {
		fetch_fail("out of memory");
		return;
	}
	evbuffer_remove(input, data, len);
	data[len] = '\0';

	const char *msg;
	int minor_version, status = 0;
	struct phr_header headers[100];
	size_t msg_len, num_headers = 100;
	int pret = phr_parse_response(data, len, &minor_version, &status, &msg,
				      &msg_len, headers, &num_headers, 0);
	if (pret <= 0 || status != 200) {
		char why[64];
		snprintf(why, sizeof(why),
			 "no usable response: pret=%d, status=%d", pret,
			 status);
		free(data);
		fetch_fail(why);
		return;
	}

	const char *body = data + pret;
	bool changed = !g_last_graph || strcmp(g_last_graph, body);

	g_unsettled = false;
	g_empty = false;
	if (!reconcile_graph(body, changed)) {
		free(data);
		fetch_fail("incomplete or invalid graph");
		return;
	}
	if (g_fetch_failure[0])
		printf("Fetched graph again\n");
	g_fetch_failure[0] = '\0';
	if (changed) {
		free(g_last_graph);
		g_last_graph = strdup(body);
	}
	free(data);
	// A link that settled this tick changes the graph's meaning
	fetch_finish((changed && !g_empty) || g_unsettled);
}

// The response stays in the input buffer until the server closes
static void ctrl_read_cb(struct bufferevent *bev, void *ctx)
{
	if (evbuffer_get_length(bufferevent_get_input(bev)) >
	    GRAPH_RESPONSE_MAX)
		fetch_fail("response too long");
}

static void ctrl_event_cb(struct bufferevent *bev, short events, void *ctx)
{
	if (events & BEV_EVENT_CONNECTED) {
		xc_debug("Connected to pv-ctrl\n");
		evbuffer_add_printf(
			bufferevent_get_output(bev),
			"GET /xconnect-graph HTTP/1.0\r\nHost: localhost\r\n\r\n");
	} else if (events & BEV_EVENT_TIMEOUT) {
		fetch_fail("timed out");
	} else if (events & BEV_EVENT_ERROR) {
		fetch_fail(strerror(errno));
	} else if (events & BEV_EVENT_EOF) {
		handle_response(bufferevent_get_input(bev));
	}
}

static void fetch_graph(void)
{
	struct sockaddr_un sun;
	struct timeval timeout = { GRAPH_TIMEOUT_SEC, 0 };

	memset(&sun, 0, sizeof(sun));
	sun.sun_family = AF_UNIX;
	strncpy(sun.sun_path, PV_CTRL_SOCKET, sizeof(sun.sun_path) - 1);

	g_ctrl_bev = bufferevent_socket_new(g_base, -1, BEV_OPT_CLOSE_ON_FREE);
	if (!g_ctrl_bev) {
		fetch_fail("out of memory");
		return;
	}
	bufferevent_setcb(g_ctrl_bev, ctrl_read_cb, NULL, ctrl_event_cb, NULL);
	bufferevent_set_timeouts(g_ctrl_bev, &timeout, &timeout);
	bufferevent_enable(g_ctrl_bev, EV_READ | EV_WRITE);

	if (bufferevent_socket_connect(g_ctrl_bev, (struct sockaddr *)&sun,
				       sizeof(sun)) < 0)
		fetch_fail("cannot connect to pv-ctrl");
}

static void signal_cb(evutil_socket_t fd, short event, void *arg)
{
	struct event_base *base = arg;
	printf("Caught an interrupt signal; terminating cleanly.\n");
	event_base_loopexit(base, NULL);
}

static void reconcile_timer_cb(evutil_socket_t fd, short event, void *arg)
{
	// The timer is re-armed once the fetch completes, with the new backoff
	xc_debug("Periodic reconciliation check...\n");
	fetch_graph();
}

static void usr1_cb(evutil_socket_t fd, short event, void *arg)
{
	pvx_reconcile_kick();
}

static void usr2_cb(evutil_socket_t fd, short event, void *arg)
{
	pvx_debug = !pvx_debug;
	printf("Debug logging %s\n", pvx_debug ? "enabled" : "disabled");
}

// A session takes two descriptors, the usual soft limit is 1024
static void raise_fd_limit(void)
{
	struct rlimit limit;

	if (getrlimit(RLIMIT_NOFILE, &limit))
		return;
	limit.rlim_cur = limit.rlim_max;
	if (setrlimit(RLIMIT_NOFILE, &limit))
		perror("setrlimit");
}

int main(int argc, char **argv)
{
	struct event *signal_event;
	struct event *term_event;
	struct event *usr1_event;
	struct event *usr2_event;
	const char *dbg = getenv("PV_XCONNECT_DEBUG");

	// Daemon stdout is a pipe: line-buffer so log lines are not split
	setvbuf(stdout, NULL, _IOLBF, 0);
	setvbuf(stderr, NULL, _IONBF, 0);
	pvx_debug = dbg && strcmp(dbg, "0") && dbg[0];

	g_base = event_base_new();
	if (!g_base) {
		fprintf(stderr, "Could not initialize libevent!\n");
		return 1;
	}

	dl_list_init(&g_links);

	if (pvx_helper_init())
		return 1;
	raise_fd_limit();

	signal_event = evsignal_new(g_base, SIGINT, signal_cb, (void *)g_base);
	if (!signal_event || event_add(signal_event, NULL) < 0) {
		fprintf(stderr, "Could not create/add a signal event!\n");
		return 1;
	}

	term_event = evsignal_new(g_base, SIGTERM, signal_cb, (void *)g_base);
	if (!term_event || event_add(term_event, NULL) < 0) {
		fprintf(stderr, "Could not create/add a term event!\n");
		return 1;
	}
	usr1_event = evsignal_new(g_base, SIGUSR1, usr1_cb, NULL);
	usr2_event = evsignal_new(g_base, SIGUSR2, usr2_cb, NULL);
	if (!usr1_event || !usr2_event || event_add(usr1_event, NULL) < 0 ||
	    event_add(usr2_event, NULL) < 0) {
		fprintf(stderr, "Could not create/add usr signal events!\n");
		return 1;
	}
	printf("pv-xconnect starting...\n");

	// Set up periodic reconciliation timer
	g_reconcile_timer = evtimer_new(g_base, reconcile_timer_cb, NULL);
	if (!g_reconcile_timer) {
		fprintf(stderr, "Could not create reconcile timer!\n");
		return 1;
	}
	// Initial graph fetch; its completion arms the timer
	fetch_graph();

	event_base_dispatch(g_base);

	if (g_ctrl_bev)
		bufferevent_free(g_ctrl_bev);
	event_free(g_reconcile_timer);
	event_free(signal_event);
	event_free(term_event);
	event_free(usr1_event);
	event_free(usr2_event);
	free(g_last_graph);
	event_base_free(g_base);

	return 0;
}

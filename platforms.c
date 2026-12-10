/*
 * Copyright (c) 2017-2025 Pantacor Ltd.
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

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dlfcn.h>
#include <signal.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>

#include <sys/types.h>
#include <sys/stat.h>

#include <arpa/inet.h>
#include <linux/limits.h>

#include <sched.h>

#include "pantavisor.h"
#include "platforms.h"
#include "volumes.h"
#include "paths.h"
#include "wdt.h"
#include "drivers.h"
#include "cdi.h"
#include "pvlogger.h"
#include "init.h"
#include "state.h"
#include "parser/parser.h"
#include "logserver/logserver.h"
#include "utils/list.h"
#include "utils/json.h"
#include "utils/str.h"
#include "utils/fs.h"
#include "utils/pvsignals.h"
#include "utils/tsh.h"
#include "utils/system.h"
#include "ipam.h"
#include "wall.h"

#define MODULE_NAME "platforms"
#define pv_log(level, msg, ...)                                                \
	vlog(MODULE_NAME, level, "(%s:%d) " msg, __FUNCTION__, __LINE__,       \
	     ##__VA_ARGS__)
#define pv_log_alert(level, msg, ...)                                          \
	vlog_alert(MODULE_NAME, level, "(%s:%d) " msg, __FUNCTION__, __LINE__, \
		   ##__VA_ARGS__)
#include "log.h"

static const char *syslog[][2] = { { "file", "/var/log/syslog" },
				   { "truncate", "true" },
				   { "maxsize", "2097152" },
				   { "name", NULL },
				   { NULL, NULL }

};

static const char *messages[][2] = { { "file", "/var/log/messages" },
				     { "truncate", "true" },
				     { "maxsize", "2097152" },
				     { "name", NULL },
				     { NULL, NULL } };
static struct pv_logger_config plat_logger_config_syslog = {
	.static_pair = syslog,
	.pair = NULL,
};

static struct pv_logger_config plat_logger_config_messages = {
	.static_pair = messages,
	.pair = NULL,
};

struct pv_cont_ctrl {
	char *type;
	void (*set_loglevel)(int loglevel);
	void (*set_capture)(bool capture);
	// Pre-start hook for the plugin to vet backend-specific config
	// (e.g. the LXC plugin refuses a container that bakes lxc.net.* or
	// lxc.namespace.keep=net while also declaring an IPAM pool). Returns
	// 0 when the config is acceptable, non-zero to refuse the start.
	int (*validate_config)(struct pv_platform *p, const char *conf_file);
	// Optional: enumerate static IPv4 addresses this container's backend
	// config will claim at start time (e.g. lxc.net.N.ipv4.address for
	// the LXC plugin), so IPAM can reserve them from its pool allocator
	// and avoid handing the same address to another container. The
	// callback receives the IPv4 address in host byte order; ctx is
	// passed through.
	void (*enumerate_static_ips)(
		struct pv_platform *p, const char *conf_file,
		void (*cb)(uint32_t ip_host_order, void *ctx), void *ctx);
	int (*start)(struct pv_platform *p, const char *rev, char *conf_file,
		     int logfd, int pipefd);
	void (*stop)(struct pv_platform *p, char *conf_file);
	int (*get_console_fd)(struct pv_platform *p,
			      struct pv_platform_log *log);
};

enum {
	PV_CONT_LXC,
	//	PV_CONT_DOCKER,
	PV_CONT_MAX
};

struct pv_cont_ctrl cont_ctrl[PV_CONT_MAX] = {
	{ "lxc", NULL, NULL, NULL, NULL, NULL, NULL, NULL },
	//	{ "docker", start_docker_platform, stop_docker_platform }
};

const char *pv_platform_status_string(plat_status_t status)
{
	switch (status) {
	case PLAT_NONE:
		return "NONE";
	case PLAT_INSTALLED:
		return "INSTALLED";
	case PLAT_MOUNTED:
		return "MOUNTED";
	case PLAT_STAGED:
		return "STAGED";
	case PLAT_BLOCKED:
		return "BLOCKED";
	case PLAT_STARTING:
		return "STARTING";
	case PLAT_STARTED:
		return "STARTED";
	case PLAT_READY:
		return "READY";
	case PLAT_RECOVERING:
		return "RECOVERING";
	case PLAT_STOPPING:
		return "STOPPING";
	case PLAT_STOPPED:
		return "STOPPED";
	default:
		return "UNKNOWN";
	}

	return "UNKNOWN";
}

static void pv_platform_on_status_goal_reached(struct pv_platform *p)
{
	struct timer_state tstate = timer_current_state(&p->timer_status_goal);
	if (pv_platform_check_goal(p) != PLAT_GOAL_ACHIEVED)
		return;

	if (!tstate.fin) {
		pv_log(INFO,
		       "platform '%s' reached its status goal; took %d secs; %d secs till timeout (of %d)",
		       p->name,
		       p->group->default_status_goal_timeout - tstate.sec,
		       tstate.sec, p->group->default_status_goal_timeout);
	} else {
		pv_log(INFO,
		       "platform '%s' reached its status goal; took %d secs; %d secs over timeout (of %d)",
		       p->name,
		       p->group->default_status_goal_timeout + tstate.sec,
		       tstate.sec, p->group->default_status_goal_timeout);
	}

	/* Start the stability timer now that the goal has been reached.
	 * Only arm it once: subsequent set_status calls (e.g. STARTED→READY)
	 * must not reset it.
	 */
	if (p->auto_recovery.stable_timeout > 0 &&
	    !p->auto_recovery.is_stable &&
	    !p->auto_recovery.timer_stable_armed) {
		timer_start(&p->auto_recovery.timer_stable,
			    p->auto_recovery.stable_timeout, 0, RELATIV_TIMER);
		p->auto_recovery.timer_stable_armed = true;
	}
}

bool pv_platform_track_stability(struct pv_platform *p)
{
	if (p->auto_recovery.stable_timeout <= 0 || p->auto_recovery.is_stable)
		return p->auto_recovery.is_stable;

	if (!p->auto_recovery.timer_stable_armed)
		return false;

	struct timer_state st =
		timer_current_state(&p->auto_recovery.timer_stable);
	if (st.fin) {
		pv_log(INFO,
		       "platform '%s' is now STABLE (survived %d seconds)",
		       p->name, p->auto_recovery.stable_timeout);
		p->auto_recovery.is_stable = true;
	}
	return p->auto_recovery.is_stable;
}

static void pv_platform_unmount_volumes(struct pv_platform *p)
{
	if (!p->state)
		return;

	struct pv_volume *v, *tmp;
	dl_list_for_each_safe(v, tmp, &p->state->volumes, struct pv_volume,
			      list)
	{
		if (v->plat == p)
			pv_volume_unmount(v);
	}
}

/*
 * All transitions to PLAT_STOPPED come through this function, whether from
 * pv_platform_force_stop (intentional kill), pv_platform_check_running
 * (crash detection), or a failed start. When entering STOPPED, we unmount
 * platform volumes so the next start cycle gets clean mounts instead of
 * accumulating overmounts.
 */
static void pv_platform_set_status(struct pv_platform *p, plat_status_t status)
{
	if (p->status.current == status)
		return;

	p->status.current = status;
	pv_log_alert(INFO, "platform '%s' status is now %s", p->name,
		     pv_platform_status_string(status));

	if (status == PLAT_STOPPED) {
		if (p->log_path[0])
			pv_logserver_remove_platform_socket(p->log_path);
		pv_platform_unmount_volumes(p);
	}

	pv_platform_on_status_goal_reached(p);

	pv_group_eval_status(p->group);

	// Status transitions that can change a group's goal state drive the
	// main loop forward — wake it instead of waiting for the next
	// WAIT_INTERVAL tick. STARTED / READY / STAGED achieve start goals;
	// STOPPED surfaces crashes and auto-recovery decisions.
	if (status == PLAT_STARTED || status == PLAT_READY ||
	    status == PLAT_STAGED || status == PLAT_STOPPED)
		pv_wake_state_machine();
}

struct pv_platform *pv_platform_add(struct pv_state *s, char *name)
{
	struct pv_platform *p = calloc(1, sizeof(struct pv_platform));

	if (p) {
		p->name = strdup(name);
		p->init_pid = -1;
		p->automodfw = true;
		p->log.console_tty = -1;
		p->log.console_pt = -1;
		p->log.lxc_pipe[0] = -1;
		p->log.lxc_pipe[1] = -1;
		p->status.current = PLAT_NONE;
		p->status.goal = PLAT_NONE;
		p->roles = PLAT_ROLE_MGMT;
		p->restart_policy = RESTART_NONE;
		p->updated = false;
		p->std_log = pv_config_get_bool(PV_LOG_AUTO_DEVLOG);
		p->state = s;
		p->export = false;
		p->pipefd[0] = -1;
		p->pipefd[1] = -1;
		p->pipefd_listener.fd = -1;
		p->pipefd_listener.ev = NULL;
		memset(p->log_path, 0, sizeof(p->log_path));
		dl_list_init(&p->drivers);
		dl_list_init(&p->services);
		dl_list_init(&p->service_exports);
		dl_list_init(&p->logger_list);
		dl_list_init(&p->logger_configs);
		dl_list_init(&p->list);
		dl_list_add_tail(&s->platforms, &p->list);
	}

	return p;
}

static void pv_platform_empty_logger_list(struct pv_platform *p)
{
	int num_loggers = 0;
	struct pv_log_info *l, *tmp;
	struct dl_list *logger_list = &p->logger_list;

	dl_list_for_each_safe(l, tmp, logger_list, struct pv_log_info, next)
	{
		pv_log(DEBUG, "removing logger %s", l->name);
		dl_list_del(&l->next);
		pv_log_info_free(l);
		num_loggers++;
	}

	pv_log(INFO, "removed %d loggers", num_loggers);
}

static void pv_platform_empty_logger_configs(struct pv_platform *p)
{
	int num_logger_configs = 0;
	struct pv_logger_config *l, *tmp;
	struct dl_list *logger_configs = &p->logger_configs;

	dl_list_for_each_safe(l, tmp, logger_configs, struct pv_logger_config,
			      item_list)
	{
		dl_list_del(&l->item_list);
		pv_logger_config_free(l);
		num_logger_configs++;
	}

	pv_log(INFO, "removed %d logger configs", num_logger_configs);
}

// Who releases an interface's IPAM lease (leases are held by platform name):
// - failed IPAM setup in pv_platform_start: pv_platform_unassign_network
//   releases only the leases this attempt acquired (lease_acquired); a lease
//   reused from an earlier start is kept
// - backend start failure: nobody; the lease is kept so the next start
//   reuses it, and teardown releases it
// - stop (pv_platform_stop) and auto-recovery: nobody; the platform keeps
//   its address across restarts
// - teardown (pv_platform_free): pv_platform_release_leases, only for
//   interfaces with ipv4_address set, i.e. whose IPAM setup published
//   values (this includes a platform whose backend start then failed)
// - pending-state copy (a platform of the same name freed after a
//   non-reboot update): it never started, so ipv4_address is NULL and it
//   releases nothing; the running platform keeps the lease
//
// Release the IPAM leases this platform took when it started. A platform
// that never started holds none, and must not release the lease of a running
// platform of the same name in another state (e.g. the pending state freed
// after a non-reboot update). Leases are released by name, so this runs
// before p->name is freed.
static void pv_platform_release_leases(struct pv_platform *p)
{
	struct pv_platform_network_iface *iface;

	if (!p->name || !p->network || p->network->mode != NET_MODE_POOL)
		return;

	dl_list_for_each(iface, &p->network->interfaces,
			 struct pv_platform_network_iface, list)
	{
		if (iface->pool && iface->ipv4_address)
			pv_ipam_release(iface->pool, p->name);
	}
}

void pv_platform_free(struct pv_platform *p)
{
	char **c;
	struct pv_platform_driver *d, *tmp;

	pv_platform_release_leases(p);

	if (p->name)
		free(p->name);
	if (p->type)
		free(p->type);
	if (p->lifecycle_goal_raw)
		free(p->lifecycle_goal_raw);

	c = p->configs;
	if (c) {
		while (*c) {
			free(*c);
			c++;
		}
		free(p->configs);
	}

	dl_list_for_each_safe(d, tmp, &p->drivers, struct pv_platform_driver,
			      list)
	{
		free(d->match);
		free(d->cdi_spec);
		free(d);
	}
	pv_cdi_edits_free(p->cdi);

	dl_list_empty(&p->drivers);

	if (p->exec)
		free(p->exec);

	struct pv_platform_service *s, *s_tmp;
	dl_list_for_each_safe(s, s_tmp, &p->services,
			      struct pv_platform_service, list)
	{
		if (s->name)
			free(s->name);
		if (s->role)
			free(s->role);
		if (s->interface)
			free(s->interface);
		if (s->target)
			free(s->target);
		free(s);
	}
	dl_list_init(&p->services);

	struct pv_platform_service_export *se, *se_tmp;
	dl_list_for_each_safe(se, se_tmp, &p->service_exports,
			      struct pv_platform_service_export, list)
	{
		if (se->name)
			free(se->name);
		if (se->socket)
			free(se->socket);
		if (se->bus)
			free(se->bus);
		if (se->owns)
			free(se->owns);
		if (se->role)
			free(se->role);
		for (int i = 0; i < se->allow_count; i++)
			free(se->allow[i]);
		free(se->allow);
		free(se);
	}
	dl_list_init(&p->service_exports);

	pv_platform_empty_logger_list(p);
	pv_platform_empty_logger_configs(p);

	if (p->network)
		pv_platform_network_free(p->network);

	free(p);
}

void pv_platform_add_driver(struct pv_platform *p, plat_driver_t type,
			    char *value)
{
	struct pv_platform_driver *d =
		calloc(1, sizeof(struct pv_platform_driver));

	if (d) {
		d->type = type;
		d->match = strdup(value);
		dl_list_init(&d->list);
		dl_list_add_tail(&p->drivers, &d->list);
	}
}

static const char *pv_platforms_role_str(roles_mask_t role)
{
	switch (role) {
	case PLAT_ROLE_MGMT:
		return "mgmt";
	default:
		return "unknown";
	}

	return "unknown";
}

static const char *pv_recovery_type_str(recovery_type_t type)
{
	switch (type) {
	case RECOVERY_NO:
		return "no";
	case RECOVERY_ALWAYS:
		return "always";
	case RECOVERY_ON_FAILURE:
		return "on-failure";
	case RECOVERY_UNLESS_STOPPED:
		return "unless-stopped";
	}

	return "no";
}

const char *pv_platforms_restart_policy_str(restart_policy_t policy)
{
	switch (policy) {
	case RESTART_SYSTEM:
		return "system";
	case RESTART_CONTAINER:
		return "container";
	default:
		return "unknown";
	}

	return "unknown";
}

const char *pv_backoff_policy_str(backoff_policy_t policy, int duration)
{
	static char buf[32];

	switch (policy) {
	case BACKOFF_REBOOT:
		return "reboot";
	case BACKOFF_NEVER:
		return "never";
	case BACKOFF_DURATION:
		if (duration >= 3600 && duration % 3600 == 0)
			snprintf(buf, sizeof(buf), "%dh", duration / 3600);
		else if (duration >= 60 && duration % 60 == 0)
			snprintf(buf, sizeof(buf), "%dmin", duration / 60);
		else
			snprintf(buf, sizeof(buf), "%ds", duration);
		return buf;
	}

	return "reboot";
}

backoff_policy_t pv_parse_backoff_policy(const char *value, int *duration_out)
{
	if (!value || !value[0])
		return BACKOFF_REBOOT;

	if (!strcmp(value, "reboot"))
		return BACKOFF_REBOOT;
	if (!strcmp(value, "never"))
		return BACKOFF_NEVER;

	// Parse duration string: "10min", "30s", "1h"
	char *end = NULL;
	long val = strtol(value, &end, 10);
	if (val <= 0 || !end || end == value)
		return BACKOFF_REBOOT;

	int seconds = (int)val;
	if (!strcmp(end, "h"))
		seconds *= 3600;
	else if (!strcmp(end, "min"))
		seconds *= 60;
	// "s" or no suffix = seconds

	if (duration_out)
		*duration_out = seconds;
	return BACKOFF_DURATION;
}

void pv_platform_add_json(struct pv_json_ser *js, struct pv_platform *p)
{
	char *group = NULL;
	const char *status = pv_platform_status_string(p->status.current);
	const char *status_goal = pv_platform_status_string(p->status.goal);
	int i;

	if (p->group)
		group = p->group->name;

	pv_json_ser_object(js);
	{
		pv_json_ser_key(js, "name");
		pv_json_ser_string(js, p->name);
		pv_json_ser_key(js, "group");
		pv_json_ser_string(js, group);
		pv_json_ser_key(js, "status");
		pv_json_ser_string(js, status);
		pv_json_ser_key(js, "status_goal");
		pv_json_ser_string(js, status_goal);
		pv_json_ser_key(js, "restart_policy");
		pv_json_ser_string(
			js, pv_platforms_restart_policy_str(p->restart_policy));
		pv_json_ser_key(js, "roles");
		pv_json_ser_array(js);
		{
			if (!p->roles)
				goto close_roles;

			if (p->roles >= PLAT_ROLE_SIZE) {
				pv_json_ser_string(js, "unknown");
				goto close_roles;
			}

			for (i = 0; i < PLAT_ROLE_SIZE; i++) {
				if (pv_platform_has_role(p, i))
					pv_json_ser_string(
						js, pv_platforms_role_str(i));
			}
		close_roles:
			pv_json_ser_array_pop(js);
		}

		if (p->auto_recovery.type != RECOVERY_NO) {
			pv_json_ser_key(js, "auto_recovery");
			pv_json_ser_object(js);
			{
				pv_json_ser_key(js, "policy");
				pv_json_ser_string(
					js, pv_recovery_type_str(
						    p->auto_recovery.type));
				pv_json_ser_key(js, "max_retries");
				pv_json_ser_number(
					js, p->auto_recovery.max_retries);
				pv_json_ser_key(js, "current_retries");
				pv_json_ser_number(
					js, p->auto_recovery.current_retries);
				pv_json_ser_key(js, "stable_timeout");
				pv_json_ser_number(
					js, p->auto_recovery.stable_timeout);
				pv_json_ser_key(js, "is_stable");
				pv_json_ser_string(js,
						   p->auto_recovery.is_stable ?
							   "true" :
							   "false");
				pv_json_ser_key(js, "backoff_policy");
				pv_json_ser_string(
					js,
					pv_backoff_policy_str(
						p->auto_recovery.backoff_policy,
						p->auto_recovery
							.backoff_duration));

				pv_json_ser_object_pop(js);
			}
		}

		if (p->start_count && p->init_pid > 0 &&
		    (pv_platform_is_started(p) || pv_platform_is_ready(p))) {
			pv_json_ser_key(js, "pid");
			pv_json_ser_number(js, p->init_pid);
			pv_json_ser_key(js, "started_at");
			pv_json_ser_number(js, (double)p->started_at);
		}

		if (p->start_count) {
			pv_json_ser_key(js, "restarts");
			pv_json_ser_number(js, p->start_count - 1);
		}

		if (p->restart_policy == RESTART_CONTAINER) {
			pv_json_ser_key(js, "user_stopped");
			pv_json_ser_string(js, p->auto_recovery.user_stopped ?
						       "true" :
						       "false");
		}

		pv_json_ser_object_pop(js);
	}
}

static struct pv_cont_ctrl *_pv_platforms_get_ctrl(char *type);

static void _reserve_static_ip_cb(uint32_t ip_host_order, void *ctx)
{
	struct pv_platform *p = (struct pv_platform *)ctx;
	// Callback receives the IP in host byte order; pv_ipam_reserve_static
	// takes network byte order.
	uint32_t ip_net = htonl(ip_host_order);
	pv_ipam_reserve_static(ip_net, p ? p->name : NULL);
}

void pv_platforms_reserve_static_ips(struct pv_state *s)
{
	struct pv_platform *p;
	char path[PATH_MAX], filename[PATH_MAX];

	if (!s)
		return;

	dl_list_for_each(p, &s->platforms, struct pv_platform, list)
	{
		struct pv_cont_ctrl *ctrl;
		char **c = p->configs;

		ctrl = _pv_platforms_get_ctrl(p->type);
		if (!ctrl || !ctrl->enumerate_static_ips)
			continue;

		// Iterate every config file the platform declares and ask the
		// plugin to report any hard-coded IPv4 addresses inside.
		while (c && *c) {
			SNPRINTF_WTRUNC(filename, PATH_MAX, "%s/%s", p->name,
					*c);
			pv_paths_storage_trail_file(path, PATH_MAX, s->rev,
						    filename);
			ctrl->enumerate_static_ips(p, path,
						   _reserve_static_ip_cb, p);
			c++;
		}
	}
}

void pv_platforms_empty(struct pv_state *s)
{
	int num_plats = 0;
	struct pv_platform *p, *tmp;
	struct dl_list *platforms = &s->platforms;

	dl_list_for_each_safe(p, tmp, platforms, struct pv_platform, list)
	{
		pv_log(DEBUG, "removing platform %s", p->name);
		dl_list_del(&p->list);
		pv_platform_free(p);
		num_plats++;
	}

	pv_log(INFO, "removed %d platforms", num_plats);
}

void pv_platforms_remove_not_installed(struct pv_state *s)
{
	struct pv_platform *p, *tmp;
	struct dl_list *platforms = &s->platforms;

	dl_list_for_each_safe(p, tmp, platforms, struct pv_platform, list)
	{
		if (p->status.current != PLAT_NONE)
			continue;

		dl_list_del(&p->list);
		pv_platform_free(p);
	}
}

static struct pv_cont_ctrl *_pv_platforms_get_ctrl(char *type)
{
	int i;

	for (i = 0; i < PV_CONT_MAX; i++)
		if (strcmp(cont_ctrl[i].type, type) == 0)
			return &cont_ctrl[i];

	return NULL;
}

static int load_pv_plugin(struct pv_cont_ctrl *c)
{
	char path[PATH_MAX];
	void *lib;

	pv_paths_lib_plugin(path, PATH_MAX, c->type);
	lib = dlopen(path, RTLD_NOW);
	if (!lib) {
		pv_log(ERROR, "unable to load %s: %s", path, dlerror());
		return 0;
	}

	pv_log(DEBUG, "loaded %s @%p", path, lib);

	// static engines have to define c->start and c->end
	if (c->start == NULL)
		c->start = dlsym(lib, "pv_start_container");

	if (c->stop == NULL)
		c->stop = dlsym(lib, "pv_stop_container");

	if (c->start == NULL || c->stop == NULL)
		return 0;

	if (!c->set_loglevel) {
		c->set_loglevel = dlsym(lib, "pv_set_pv_conf_loglevel_fn");
		if (!c->set_loglevel)
			pv_log(WARN,
			       "could not locate symbol 'pv_set_pv_conf_loglevel_fn");
	}

	if (!c->set_capture) {
		c->set_capture = dlsym(lib, "pv_set_pv_conf_capture_fn");
		if (!c->set_capture)
			pv_log(WARN,
			       "could not locate symbol 'pv_set_pv_conf_capture_fn'");
	}

	if (c->get_console_fd == NULL) {
		c->get_console_fd = dlsym(lib, "pv_console_log_getfd");
		if (c->get_console_fd == NULL)
			pv_log(WARN,
			       "could not locate symbol 'pv_console_log_getfd'");
	}

	if (c->validate_config == NULL) {
		c->validate_config = dlsym(lib, "pv_validate_container_config");
		// Optional hook — plugins without it simply skip pre-start
		// validation. No warning needed.
	}

	if (c->enumerate_static_ips == NULL) {
		c->enumerate_static_ips = dlsym(lib, "pv_enumerate_static_ips");
		// Optional hook — plugins without it simply contribute no
		// reservations to IPAM.
	}

	void (*__pv_get_instance)(void *) = dlsym(lib, "pv_set_pv_instance_fn");
	if (__pv_get_instance)
		__pv_get_instance(pv_get_instance);
	else
		pv_log(ERROR, "Couldn't locate symbol pv_set_pv_instance_fn");

	void (*__pv_paths)(void *, void *, void *, void *, void *, void *,
			   void *, void *, void *, void *, void *, void *,
			   void *, void *, void *) =
		dlsym(lib, "pv_set_pv_paths_fn");
	if (__pv_paths)
		__pv_paths(__log, pv_paths_pv_file, pv_paths_pv_log,
			   pv_paths_pv_log_plat, pv_paths_pv_log_file,
			   pv_paths_pv_usrmeta_key,
			   pv_paths_pv_usrmeta_plat_key,
			   pv_paths_pv_devmeta_key,
			   pv_paths_pv_devmeta_plat_key, pv_paths_lib_hook,
			   pv_paths_volumes_plat_file, pv_paths_configs_file,
			   pv_paths_lib_lxc_rootfs_mount,
			   pv_paths_lib_lxc_lxcpath, pv_paths_lxc_file);
	else
		pv_log(ERROR, "Couldn't locate symbol pv_set_pv_paths_fn");

	return 1;
}

// this should construct the table dynamically
int pv_platforms_init_ctrl()
{
	int loaded = 0;

	// try to find plugins for all registered types
	for (int i = 0; i < PV_CONT_MAX; i++)
		loaded += load_pv_plugin(&cont_ctrl[i]);

	pv_log(DEBUG, "loaded %d plugins correctly", loaded);

	return loaded;
}

static int __start_pvlogger_for_platform(struct pv_platform *platform,
					 struct pv_log_info *log_info)
{
	/*
	 * fork, and set the mount namespace for
	 * pv_logger.
	 * */
	pid_t container_pid = platform->init_pid;
	sigset_t oldmask;

	if (!log_info)
		return -1;

	if (pvsignals_block_chld(&oldmask)) {
		pv_log(ERROR, "failed to block SIGCHLD for starting pvlogger: ",
		       strerror(errno));
		return -1;
	}

	pid_t pid = fork();
	if (pid < 0) {
		return -1;
	}
	if (!pid) {
		pv_system_set_process_name("pv-logger-%s", platform->name);
		char namespace[64];
		int ns_fd = -1;

		signal(SIGCHLD, SIG_DFL);
		if (pvsignals_setmask(&oldmask)) {
			pv_log(ERROR,
			       "Unable to reset sigmask in pvloggger child: %s",
			       strerror(errno));
			_exit(-1);
		}
		/*
		 * lxc_logger will not move
		 * into mount namespace of platform.
		 * */
		if (!log_info->islxc) {
			SNPRINTF_WTRUNC(namespace, sizeof(namespace),
					"/proc/%d/ns/mnt", container_pid);
			pv_log(DEBUG, "Opening file %s", namespace);
			ns_fd = open(namespace, 0);
			if (ns_fd < 0) {
				pv_log(ERROR,
				       "Unable to open namespace file: %s",
				       strerror(errno));
				_exit(-1);
			}
			if (setns(ns_fd, 0)) {
				perror("Unable to set Mount namespace\n");
				_exit(-1);
			}
		}
		start_pvlogger(log_info, (log_info->islxc ? log_info->name :
							    platform->name));
		_exit(0);
	}
	log_info->logger_pid = pid;
	if (pvsignals_setmask(&oldmask)) {
		pv_log(ERROR, "Unable to reset sigmask in pvloggger parent %s",
		       strerror(errno));
		return -1;
	}
	return pid;
}

static void pv_setup_platform_log(struct pv_log_info *info,
				  struct pv_logger_config *logger_config)
{
	const char *logfile = NULL;

	if (!info)
		return;
	/*
	 * We would read the config data from platform,
	 * and set this up.
	 * */
	logfile = pv_log_get_config_item(
		logger_config,
		"file"); /*Defaults to /var/log/messages in pvlogger*/
	info->logfile = (logfile ? strdup(logfile) : NULL);
}

static struct pv_log_info *
pv_add_platform_logger(struct pv_platform *platform,
		       struct pv_logger_config *logger_config)
{
	struct pv_log_info *log_info = NULL;

	log_info = pv_new_log(false, logger_config, platform->name);
	if (log_info) {
		pv_setup_platform_log(log_info, logger_config);
		dl_list_init(&log_info->next);
		dl_list_add(&platform->logger_list, &log_info->next);
	}
	return log_info;
}

void pv_platforms_add_all_loggers(struct pv_state *s)
{
	struct pv_platform *p, *tmp;
	struct dl_list *platforms = NULL, *configs = NULL;
	struct pv_logger_config *item_config, *tmp_config;
	bool plat_needs_default_logger;

	platforms = &s->platforms;
	dl_list_for_each_safe(p, tmp, platforms, struct pv_platform, list)
	{
		configs = &p->logger_configs;
		plat_needs_default_logger = true;
		/*
		 * First add all the loggers in the list.
		 * This will probably in a loop on the platform
		 * config data.
		 * */
		dl_list_for_each_safe(item_config, tmp_config, configs,
				      struct pv_logger_config, item_list)
		{
			if (pv_add_platform_logger(p, item_config))
				plat_needs_default_logger = false;
			/*
			 * logger config item isn't required anymore
			 * */
			dl_list_del(&item_config->item_list);
			pv_logger_config_free(item_config);
		}

		if (plat_needs_default_logger) {
			char logger_name[64] = { 0 };
			/*
			 * The name key is at index 3
			 * */
			SNPRINTF_WTRUNC(logger_name, sizeof(logger_name),
					"%s-pvlogger-syslog", p->name);
			plat_logger_config_syslog.static_pair[3][1] =
				logger_name;
			pv_add_platform_logger(p, &plat_logger_config_syslog);
			SNPRINTF_WTRUNC(logger_name, sizeof(logger_name),
					"%s-pvlogger-messages", p->name);
			plat_logger_config_messages.static_pair[3][1] =
				logger_name;
			pv_add_platform_logger(p, &plat_logger_config_messages);
		}
	}
}

static int start_pvlogger_for_platform(struct pv_platform *platform)
{
	struct pv_log_info *log_info = NULL, *tmp;
	struct dl_list *loggers = &platform->logger_list;
	pid_t logger_pid = -1;

	/*
	 * This includes the ones for lxc.
	 * */
	dl_list_for_each_safe(log_info, tmp, loggers, struct pv_log_info, next)
	{
		log_info->platform = platform;
		logger_pid = __start_pvlogger_for_platform(platform, log_info);
		/*
		 * So this logger didn't succeeded,
		 * */
		if (logger_pid < 0) {
			pv_log(WARN, "Logger %s was not started",
			       (log_info->name ? log_info->name : "pvlogger"));
		} else {
			pv_log(DEBUG,
			       "started pv_logger for platform %s"
			       "(name=%s) with pid = %d",
			       platform->name, log_info->name, logger_pid);
		}
	}

	return logger_pid;
}

void pv_platform_unload_drivers(struct pv_platform *p, char *namematch,
				plat_driver_t typematch)
{
	struct pv_platform_driver *d, *tmp;

	if (!p)
		return;

	if (dl_list_empty(&p->drivers)) {
		pv_log(DEBUG, "no drivers for platform '%s'", p->name);
		return;
	}

	dl_list_for_each_safe(d, tmp, &p->drivers, struct pv_platform_driver,
			      list)
	{
		if (!(d->type & typematch))
			continue;

		// namematch NULL means: all drivers of platform
		if (namematch && strcmp(namematch, d->match))
			continue;

		if (pv_drivers_state(d->match) == MOD_LOADED) {
			int n = pv_drivers_unload(d->match);
			pv_log(DEBUG, "unloaded %d drivers", n);
		}
	}
}

// Modules load before the spec: it stats device nodes the modules create.
// A required driver that fails either way refuses the start; optional only logs.
static int pv_platform_load_driver(struct pv_platform *p,
				   struct pv_platform_driver *d)
{
	bool known = pv_drivers_has(p->state, d->match);
	int cdi;

	// manual drivers are loaded on request while the container runs, too
	// late for anything a spec adds
	if (d->type == DRIVER_MANUAL)
		return pv_drivers_load(d->match) < 0 ? -1 : 0;

	if (known && pv_drivers_load(d->match) < 0) {
		pv_log(d->type == DRIVER_OPTIONAL ? WARN : ERROR,
		       "unable to load the modules of driver '%s'", d->match);
		return -1;
	}

	cdi = pv_cdi_add_driver(p, d);
	if (!known && cdi > 0) {
		pv_log(d->type == DRIVER_OPTIONAL ? WARN : ERROR,
		       "driver '%s' is neither in bsp/drivers.json nor a CDI spec",
		       d->match);
		return -1;
	}
	return cdi < 0 ? -1 : 0;
}

int pv_platform_load_drivers(struct pv_platform *p, char *namematch,
			     plat_driver_t typematch)
{
	struct pv_platform_driver *d, *tmp;

	if (!p)
		return 0;

	// a (re)start resolves the specs again: the BSP may have changed
	if (!namematch && (typematch & (DRIVER_REQUIRED | DRIVER_OPTIONAL))) {
		pv_cdi_edits_free(p->cdi);
		p->cdi = NULL;
		dl_list_for_each(d, &p->drivers, struct pv_platform_driver,
				 list)
		{
			free(d->cdi_spec);
			d->cdi_spec = NULL;
		}
	}

	if (dl_list_empty(&p->drivers)) {
		pv_log(DEBUG, "no drivers for platform '%s'", p->name);
		return 0;
	}

	dl_list_for_each_safe(d, tmp, &p->drivers, struct pv_platform_driver,
			      list)
	{
		if (!(d->type & typematch))
			continue;

		// namematch NULL means: all drivers of platform
		if (namematch && strcmp(namematch, d->match))
			continue;

		if (pv_platform_load_driver(p, d) &&
		    d->type != DRIVER_OPTIONAL) {
			pv_log(ERROR, "unable to load %s driver '%s'",
			       pv_drivers_type_str(d->type), d->match);
			return -1;
		}
		pv_log(DEBUG, "plat=%s type=%d, loaded=%s, match='%s'", p->name,
		       d->type, pv_drivers_state_str(d->match), d->match);
	}

	if (pv_cdi_write_hooks(p)) {
		pv_log(ERROR, "cannot set up the CDI hooks of platform '%s'",
		       p->name);
		return -1;
	}

	return 0;
}

static void pv_platform_remove_config_overlay(const char *plat)
{
	char path[PATH_MAX];
	pv_paths_configs_file(path, PATH_MAX, plat);
	pv_fs_path_remove(path, true);
}

static int pv_platform_setup_config_overlay(const char *plat)
{
	struct pantavisor *pv = pv_get_instance();
	char srcpath[PATH_MAX];
	pv_paths_storage_trail_config_file(srcpath, PATH_MAX, pv->state->rev,
					   plat);
	if (!pv_fs_path_exist(srcpath))
		return 0;

	char dstpath[PATH_MAX];
	pv_paths_configs_file(dstpath, PATH_MAX, plat);
	pv_fs_path_remove(dstpath, true);
	pv_fs_mkdir_p(dstpath, 0755);

	char cmd[PATH_MAX];
	SNPRINTF_WTRUNC(cmd, sizeof(cmd), "/bin/cp -aL %s/* %s/", srcpath,
			dstpath);
	pv_log(INFO, "setting up '%s' config overlay: %s", plat, cmd);

	system(cmd);

	return 0;
}

static void pv_platform_subscribe_fd(int fd, const char *plat, const char *src)
{
	if (fd < 0) {
		pv_log(WARN, "could not subscribe %s:%s (fd = %d)", plat, src,
		       fd);
		return;
	}
	if (pv_logserver_subscribe_fd(fd, plat, src, INFO) < 0)
		pv_log(WARN,
		       "could not subscribe %s:%s (fd = %d) logserver return < 0",
		       plat, src, fd);
	pv_log(DEBUG, "platform subscribed %s:%s (fd = %d)", plat, src, fd);
}

static void _read_platform_pipefd_cb(int fd, short event, void *arg)
{
	pv_log(TRACE, "run event: cb=%p", (void *)_read_platform_pipefd_cb);

	const struct pv_cont_ctrl *ctrl;
	struct pv_platform *p = (struct pv_platform *)arg;
	if (!p) {
		pv_log(WARN, "could not get platform struct from event arg");
		return;
	}

	while (read(p->pipefd[0], &p->init_pid, sizeof(pid_t)) < 0 &&
	       errno == EINTR)
		;
	/* Stop libevent listening before closing the fd. Otherwise EPOLL_CTL_DEL
	 * cannot be issued on a still-valid fd, the registration leaks into the
	 * epoll set, the kernel reuses the fd number for an unrelated file
	 * (squashfs loop, socketpair, pipe), and the stale EV_PERSIST entry
	 * keeps firing EPOLLHUP/EPOLLERR every iteration — pv-main-loop pegs
	 * at ~25% CPU per leaked listener. */
	pv_event_socket_ignore(&p->pipefd_listener);
	close(p->pipefd[0]);
	p->pipefd[0] = -1;

	if (p->init_pid <= 0) {
		pv_log(WARN, "could not start platform '%s'", p->name);
		pv_platform_set_status(p, PLAT_STOPPED);
		return;
	}

	if (pv_config_get_bool(PV_LOG_LOGGERS))
		if (start_pvlogger_for_platform(p) < 0)
			pv_log(ERROR,
			       "could not start pv_logger for platform %s",
			       p->name);

	ctrl = _pv_platforms_get_ctrl(p->type);
	if (!ctrl || !ctrl->get_console_fd ||
	    ctrl->get_console_fd(p, &p->log) == -1) {
		pv_log(WARN, "could not get a valid console log fd for %s",
		       p->name);
	} else {
		pv_platform_subscribe_fd(p->log.console_pt, p->name,
					 PV_PLATFORM_LXC_CONSOLE_LOG);
	}

	pv_log(DEBUG, "started platform '%s' with pid %d", p->name,
	       p->init_pid);
	struct timespec up;
	clock_gettime(CLOCK_BOOTTIME, &up);
	p->started_at = up.tv_sec;
	p->start_count++;
	pv_platform_set_status(p, PLAT_STARTED);
}

// Take the pool address of one interface (its static IP, or the next free
// one in the pool) and publish the address, gateway, bridge and MAC into
// iface. iface->lease_acquired says whether this call added the lease or
// reused one kept from an earlier start. Every value is built before any is
// published, so on failure (logged) iface's values are left untouched; the
// caller releases the lease only if this attempt acquired it, and then clears
// the interface.
static int pv_platform_assign_iface(struct pv_platform *p,
				    struct pv_platform_network_iface *iface)
{
	struct pv_ip_pool *pool = pv_ipam_find_pool(iface->pool);
	struct pv_ip_lease *lease;
	char *ip, *gw, *bridge = NULL, *mac;
	bool acquired = false;

	if (!pool) {
		pv_log(ERROR,
		       "platform '%s' references unknown pool '%s', refusing to start",
		       p->name, iface->pool);
		return -1;
	}

	if (iface->static_ip) {
		if (pv_ipam_reserve(iface->pool, p->name, iface->static_ip,
				    &acquired)) {
			pv_log(ERROR,
			       "failed to reserve static IP %s for platform '%s' in pool '%s', refusing to start",
			       iface->static_ip, p->name, iface->pool);
			return -1;
		}
		// published with the pool's prefix, so the backend never guesses one
		ip = pv_ipam_static_cidr(iface->pool, p->name);
	} else {
		ip = pv_ipam_allocate(iface->pool, p->name, &acquired);
	}
	// set by reserve or allocate only once they hold the lease
	iface->lease_acquired = acquired;

	gw = pv_ipam_ip_to_str(pool->gateway);
	if (pool->bridge)
		bridge = strdup(pool->bridge);
	lease = pv_ipam_get_lease(iface->pool, p->name);
	if (iface->static_mac)
		mac = strdup(iface->static_mac);
	else
		mac = lease ? pv_ipam_generate_mac(lease->ip) : NULL;

	if (!ip || !gw || (pool->bridge && !bridge) || !mac) {
		pv_log(ERROR,
		       "could not set up the address of interface '%s' of platform '%s' in pool '%s', refusing to start",
		       iface->name ? iface->name : "?", p->name, iface->pool);
		free(ip);
		free(gw);
		free(bridge);
		free(mac);
		return -1;
	}

	// Drop the values of an earlier start of this platform
	pv_platform_network_iface_clear(iface);
	iface->ipv4_address = ip;
	iface->ipv4_gateway = gw;
	iface->bridge = bridge;
	iface->mac_address = mac;

	pv_log(INFO, "platform '%s' IP %s MAC %s on bridge %s", p->name, ip,
	       mac, bridge ? bridge : "none");
	return 0;
}

// Undo a failed start attempt: release only the leases this attempt
// acquired and clear their interfaces. A lease reused from an earlier start
// is kept with the values that describe it, so a failed restart never hands
// the platform's address to another container.
static void pv_platform_unassign_network(struct pv_platform *p)
{
	struct pv_platform_network_iface *iface;

	dl_list_for_each(iface, &p->network->interfaces,
			 struct pv_platform_network_iface, list)
	{
		if (!iface->pool || !iface->lease_acquired)
			continue;
		// lease_acquired is set only once the lease is held
		if (!pv_ipam_get_lease(iface->pool, p->name))
			pv_log(ERROR,
			       "platform '%s' acquired no lease in pool '%s' to release",
			       p->name, iface->pool);
		pv_ipam_release(iface->pool, p->name);
		pv_platform_network_iface_clear(iface);
		iface->lease_acquired = false;
	}
}

// Take the pool address of every pool interface of the platform. Returns 0,
// or -1 (logged) after undoing what this attempt acquired.
static int pv_platform_assign_network(struct pv_platform *p)
{
	struct pv_platform_network_iface *iface;
	const char *shared;

	if (!p->network || p->network->mode != NET_MODE_POOL)
		return 0;

	// One lease per container per pool: two interfaces in one pool would
	// share its address and MAC
	shared = pv_platform_network_shared_pool(p->network);
	if (shared) {
		pv_log(ERROR,
		       "platform '%s' has two interfaces in pool '%s', refusing to start",
		       p->name, shared);
		return -1;
	}

	dl_list_for_each(iface, &p->network->interfaces,
			 struct pv_platform_network_iface, list)
	{
		iface->lease_acquired = false;
	}

	dl_list_for_each(iface, &p->network->interfaces,
			 struct pv_platform_network_iface, list)
	{
		if (iface->pool && pv_platform_assign_iface(p, iface)) {
			pv_platform_unassign_network(p);
			return -1;
		}
	}

	return 0;
}

int pv_platform_start(struct pv_platform *p)
{
	struct pantavisor *pv = pv_get_instance();
	struct pv_state *s = pv->state;
	char path[PATH_MAX], filename[PATH_MAX];
	const struct pv_cont_ctrl *ctrl;
	char **c = p->configs;

	if (!p->group) {
		pv_log(ERROR, "platform '%s' does not belong to any group",
		       p->name);
		return -1;
	}

	pv_wdt_kick();

	if (pv_platform_setup_config_overlay(p->name)) {
		pv_log(ERROR, "platform '%s' config overlay failed", p->name);
		return -1;
	}

	if (pv_state_spec(pv->state) == SPEC_SYSTEM1)
		SNPRINTF_WTRUNC(filename, PATH_MAX, "%s/%s", p->name, *c);
	else
		SNPRINTF_WTRUNC(filename, PATH_MAX, "%s", *c);

	if (pipe2(p->log.lxc_pipe, O_NONBLOCK | O_CLOEXEC) != 0) {
		pv_log(WARN, "could not create the log pipe: %s(%d)",
		       strerror(errno), errno);
	} else {
		pv_platform_subscribe_fd(p->log.lxc_pipe[0], p->name,
					 PV_PLATFORM_LXC_LOG);
	}

	ctrl = _pv_platforms_get_ctrl(p->type);
	if (!ctrl) {
		pv_log(ERROR,
		       "no plugin for platform type '%s' (platform '%s')",
		       p->type, p->name);
		return -1;
	}

	// update plugin with current config
	if (ctrl->set_loglevel) {
		ctrl->set_loglevel(pv_config_get_int(PV_LXC_LOG_LEVEL));
	} else {
		pv_log(WARN,
		       "plugin '%s' has no set_loglevel — cannot configure log level",
		       p->type);
	}
	if (ctrl->set_capture) {
		ctrl->set_capture(pv_config_get_bool(PV_LOG_CAPTURE));
	} else {
		pv_log(WARN,
		       "plugin '%s' has no set_capture — cannot configure capture",
		       p->type);
	}

	pv_paths_storage_trail_file(path, PATH_MAX, s->rev, filename);

	// Give the backend plugin a chance to veto the start on backend-
	// specific config problems (e.g. the LXC plugin refuses an IPAM
	// pool-using container that also bakes lxc.net.* / keep=net).
	if (ctrl->validate_config && ctrl->validate_config(p, path) != 0) {
		pv_log(ERROR,
		       "platform '%s' refused by backend pre-start validation",
		       p->name);
		return -1;
	}

	// to be able to receive pid from lxc fork
	if (pipe2(p->pipefd, O_NONBLOCK | O_CLOEXEC)) {
		pv_log(ERROR, "could not create pipe for platform '%s",
		       p->name);
		pv_platform_stop(p);
		return -1;
	}
	pv_event_socket_listen(&p->pipefd_listener, p->pipefd[0],
			       _read_platform_pipefd_cb, (void *)p);

	pv_log(DEBUG, "setting status goal timer of %d secs for platform '%s'",
	       p->group->default_status_goal_timeout, p->name);
	timer_start(&p->timer_status_goal,
		    p->group->default_status_goal_timeout, 0, RELATIV_TIMER);

	// Allocate IPAM network resources if platform uses pool-based networking
	if (pv_platform_assign_network(p)) {
		pv_log(ERROR,
		       "platform '%s' failed IPAM network validation, triggering rollback if in try-boot",
		       p->name);
		pv_platform_stop(p);
		return -1;
	}

	pv_log(DEBUG, "starting platform '%s'", p->name);

	// A backend failure keeps the IPAM leases on purpose: the next start
	// reuses them and platform teardown releases them
	if (ctrl->start(p, s->rev, path, p->log.lxc_pipe[1], p->pipefd[1])) {
		pv_log(ERROR, "could not start platform '%s'", p->name);
		return -1;
	}
	close(p->pipefd[1]);
	p->pipefd[1] = -1;

	pv_platform_set_status(p, PLAT_STARTING);

	return 0;
}

static int pv_platform_stop_loggers(struct pv_platform *p)
{
	int num_loggers = 0, exited = 0;
	struct pv_log_info *l, *tmp;
	struct dl_list *logger_list = &p->logger_list;

	pv_log(DEBUG, "stopping loggers attached to platform %s", p->name);

	// send SIGTERM to logger attached to platform
	dl_list_for_each_safe(l, tmp, logger_list, struct pv_log_info, next)
	{
		if (l->logger_pid > 0) {
			kill(l->logger_pid, SIGTERM);
			pv_log(DEBUG, "sent SIGTERM to logger '%s' with pid %d",
			       l->name, l->logger_pid);
			num_loggers++;
		}
	}

	// check logger processes have ended
	for (int i = 0; i < 5; i++) {
		exited = 0;
		logger_list = &p->logger_list;
		dl_list_for_each_safe(l, tmp, logger_list, struct pv_log_info,
				      next)
		{
			if (kill(l->logger_pid, 0))
				exited++;
		}
		if (exited == num_loggers)
			break;
		sleep(1);
	}

	// force kill logger processes
	if (exited != num_loggers) {
		logger_list = &p->logger_list;
		dl_list_for_each_safe(l, tmp, logger_list, struct pv_log_info,
				      next)
		{
			if (!kill(l->logger_pid, 0)) {
				kill(l->logger_pid, SIGKILL);
				pv_log(WARN,
				       "sent SIGKILL to logger '%s' with pid %d",
				       l->name, l->logger_pid);
			}
		}
	}

	return num_loggers;
}

static void pv_platform_close_logs_fd(struct pv_platform *p)
{
	pv_logserver_unsubscribe_fd(p->name, PV_PLATFORM_LXC_CONSOLE_LOG);
	pv_logserver_unsubscribe_fd(p->name, PV_PLATFORM_LXC_LOG);

	if (p->log.console_tty > -1) {
		close(p->log.console_tty);
		p->log.console_tty = -1;
	}

	if (p->log.console_pt > -1) {
		close(p->log.console_pt);
		p->log.console_pt = -1;
	}

	if (p->log.lxc_pipe[0] > -1) {
		close(p->log.lxc_pipe[0]);
		p->log.lxc_pipe[0] = -1;
	}

	if (p->log.lxc_pipe[1] > -1) {
		close(p->log.lxc_pipe[1]);
		p->log.lxc_pipe[1] = -1;
	}
}

int pv_platform_stop(struct pv_platform *p)
{
	const struct pv_cont_ctrl *ctrl;

	pv_platform_stop_loggers(p);
	pv_platform_close_logs_fd(p);

	if (p->pipefd[0] > -1)
		close(p->pipefd[0]);
	if (p->pipefd[1] > -1)
		close(p->pipefd[1]);
	pv_event_socket_ignore(&p->pipefd_listener);

	if (p->init_pid <= 0)
		return -1;

	pv_log(DEBUG, "leniently stopping platform '%s'", p->name);
	ctrl = _pv_platforms_get_ctrl(p->type);
	if (ctrl && ctrl->stop)
		ctrl->stop(p, NULL);
	else
		pv_log(ERROR, "no plugin for platform type '%s'", p->type);
	pv_platform_set_status(p, PLAT_STOPPING);

	// Grace period for lenient stop — force-stop after 5 seconds
	timer_start(&p->timer_status_goal, 5, 0, RELATIV_TIMER);

	pv_platform_remove_config_overlay(p->name);

	return 0;
}

void pv_platform_stop_with_callback(struct pv_platform *p,
				    pv_platform_stopped_cb cb, void *opaque)
{
	p->on_stopped = cb;
	p->on_stopped_opaque = opaque;
	pv_platform_stop(p);
}

void pv_platform_force_stop(struct pv_platform *p)
{
	pv_log(DEBUG, "force stopping platform '%s'", p->name);

	// Kill and drain the cgroup before STOPPED unmounts the volumes,
	// otherwise the rootfs is still busy (dm-verity close fails).
	if (p->init_pid > 0) {
		kill(p->init_pid, SIGKILL);
		pv_cgroup_destroy(p->name);
	}

	pv_platform_set_status(p, PLAT_STOPPED);
}

void pv_platform_set_installed(struct pv_platform *p)
{
	pv_platform_set_status(p, PLAT_INSTALLED);
}

void pv_platform_set_mounted(struct pv_platform *p)
{
	pv_platform_set_status(p, PLAT_MOUNTED);
}

void pv_platform_set_staged(struct pv_platform *p)
{
	pv_platform_set_status(p, PLAT_STAGED);
}

void pv_platform_set_blocked(struct pv_platform *p)
{
	pv_platform_set_status(p, PLAT_BLOCKED);
}

void pv_platform_set_recovering(struct pv_platform *p)
{
	pv_platform_set_status(p, PLAT_RECOVERING);
}

int pv_platform_set_ready(struct pv_platform *p)
{
	if (p->status.goal != PLAT_READY)
		return -1;

	pv_platform_set_status(p, PLAT_READY);
	return 0;
}

void pv_platform_set_updated(struct pv_platform *p)
{
	p->updated = true;
}

bool pv_platform_check_running(struct pv_platform *p)
{
	bool running;

	if (p->init_pid <= 0)
		return false;

	running = !kill(p->init_pid, 0);
	if (!running) {
		if ((p->status.current != PLAT_STOPPED) &&
		    (p->status.current != PLAT_STARTING)) {
			pv_platform_set_status(p, PLAT_STOPPED);
		}
	}

	return running;
}

bool pv_platform_is_installed(struct pv_platform *p)
{
	return (p->status.current == PLAT_INSTALLED);
}

bool pv_platform_is_staged(struct pv_platform *p)
{
	return (p->status.current == PLAT_STAGED);
}

bool pv_platform_is_blocked(struct pv_platform *p)
{
	return (p->status.current == PLAT_BLOCKED);
}

bool pv_platform_is_starting(struct pv_platform *p)
{
	return (p->status.current == PLAT_STARTING);
}

bool pv_platform_is_started(struct pv_platform *p)
{
	return (p->status.current == PLAT_STARTED);
}

bool pv_platform_is_ready(struct pv_platform *p)
{
	return (p->status.current == PLAT_READY);
}

bool pv_platform_is_recovering(struct pv_platform *p)
{
	return (p->status.current == PLAT_RECOVERING);
}

bool pv_platform_is_stopping(struct pv_platform *p)
{
	return (p->status.current == PLAT_STOPPING);
}

bool pv_platform_is_stopped(struct pv_platform *p)
{
	return (p->status.current == PLAT_STOPPED);
}

bool pv_platform_is_updated(struct pv_platform *p)
{
	return p->updated;
}

void pv_platform_set_status_goal(struct pv_platform *p, plat_status_t goal)
{
	p->status.goal = goal;
}

plat_goal_state_t pv_platform_check_goal(struct pv_platform *p)
{
	if (p->status.current == p->status.goal)
		return PLAT_GOAL_ACHIEVED;
	else if (p->status.current < PLAT_STARTING)
		return PLAT_GOAL_UNACHIEVED;
	else if (p->status.current >= p->status.goal)
		return PLAT_GOAL_NONE;

	struct timer_state tstate = timer_current_state(&p->timer_status_goal);
	if (tstate.fin) {
		pv_log(ERROR,
		       "platform '%s' status goal timed out after waiting for more than %d secs",
		       p->name, p->group->default_status_goal_timeout);
		return PLAT_GOAL_TIMEDOUT;
	}

	return PLAT_GOAL_UNACHIEVED;
}

void pv_platform_set_restart_policy(struct pv_platform *p,
				    restart_policy_t policy)
{
	p->restart_policy = policy;
}

void pv_platform_set_role(struct pv_platform *p, roles_mask_t role)
{
	p->roles |= role;
}

void pv_platform_unset_role(struct pv_platform *p, roles_mask_t role)
{
	p->roles &= ~role;
}

bool pv_platform_has_role(struct pv_platform *p, roles_mask_t role)
{
	return p->roles & role;
}

void pv_platform_set_std_log(struct pv_platform *p, bool std_log_support)
{
	if (!p)
		return;

	p->std_log = std_log_support;
}

bool pv_platform_support_std_log(struct pv_platform *p)
{
	if (!p)
		return false;

	return p->std_log;
}

static int pv_platforms_early_init(struct pv_init *this)
{
	struct pantavisor *pv = NULL;

	pv = pv_get_instance();
	// init platform controllers
	if (!pv_platforms_init_ctrl()) {
		pv_log(ERROR, "unable to load any container runtime plugin");
		return -1;
	}
	return 0;
}

struct pv_init pv_init_platform = {
	.init_fn = pv_platforms_early_init,
	.flags = 0,
};

struct pv_platform_ref *pv_platform_ref_new(struct pv_platform *p)
{
	struct pv_platform_ref *pr;

	pr = calloc(1, sizeof(struct pv_platform_ref));
	if (pr) {
		pr->ref = p;
	}

	return pr;
}

void pv_platform_ref_free(struct pv_platform_ref *pr)
{
	free(pr);
}

void pv_platform_add_service(struct pv_platform *p, plat_service_t type,
			     service_type_t svc_type, char *name, char *role,
			     char *interface, char *target)
{
	struct pv_platform_service *s =
		calloc(1, sizeof(struct pv_platform_service));
	if (!s)
		return;

	s->type = type;
	s->svc_type = svc_type;
	if (name)
		s->name = strdup(name);
	if (role)
		s->role = strdup(role);
	if (interface)
		s->interface = strdup(interface);
	if (target)
		s->target = strdup(target);
	dl_list_init(&s->list);
	dl_list_add_tail(&p->services, &s->list);
}

void pv_platform_add_service_export(struct pv_platform *p,
				    service_type_t svc_type, char *name,
				    char *socket)
{
	struct pv_platform_service_export *se =
		calloc(1, sizeof(struct pv_platform_service_export));
	if (!se)
		return;

	se->svc_type = svc_type;
	if (name)
		se->name = strdup(name);
	if (socket)
		se->socket = strdup(socket);
	dl_list_init(&se->list);
	dl_list_add_tail(&p->service_exports, &se->list);
}

void pv_platform_add_service_owns(struct pv_platform *p,
				  service_type_t svc_type, const char *bus,
				  const char *owns, const char *role,
				  char **allow, int allow_count)
{
	struct pv_platform_service_export *se =
		calloc(1, sizeof(struct pv_platform_service_export));
	if (!se)
		return;

	se->svc_type = svc_type;
	if (bus)
		se->bus = strdup(bus);
	if (owns)
		se->owns = strdup(owns);
	if (role)
		se->role = strdup(role);
	if (allow_count > 0 && allow) {
		se->allow = calloc(allow_count, sizeof(char *));
		if (se->allow) {
			for (int i = 0; i < allow_count; i++)
				se->allow[i] =
					allow[i] ? strdup(allow[i]) : NULL;
			se->allow_count = allow_count;
		}
	}
	dl_list_init(&se->list);
	dl_list_add_tail(&p->service_exports, &se->list);
}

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
#include <stdio.h>
#include <dirent.h>
#include <errno.h>
#include <string.h>
#include <strings.h>
#include <arpa/inet.h>
#include <libgen.h>
#include <unistd.h>
#include <inttypes.h>
#include <fcntl.h>
#include <sys/utsname.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <signal.h>
#include <lxc/lxccontainer.h>
#include <lxc/pv_export.h>
#include <limits.h>
#include <unistd.h>
#include <stdbool.h>

#include "utils/fs.h"
#include "cgroup.h"
#include "pv_lxc.h"
#include "utils/list.h"
#include "pvlogger.h"
#include "state.h"
#include "platforms.h"
#include "pantavisor.h"
#include "paths.h"
#include "utils/pvsignals.h"
#include "utils/system.h"
#include "ipam.h"
#include "logserver/logserver.h"

#define PV_VLOG __vlog
#include "utils/tsh.h"

#define MODULE_NAME "pv_lxc"
#define pv_log(level, msg, ...)                                                \
	vlog(MODULE_NAME, level, "(%s:%d) " msg, __FUNCTION__, __LINE__,       \
	     ##__VA_ARGS__)
#include "log.h"

struct pv_lxc_conf {
	int loglevel;
	bool capture;
};

static struct pv_lxc_conf pv_conf = { .loglevel = 2, .capture = true };

static struct lxc_log pv_lxc_log = { .level = "DEBUG",
				     .prefix = "init",
				     .name = NULL,
				     .lxcpath = NULL,
				     .file = NULL,
				     .quiet = false };

struct pantavisor *(*__pv_get_instance)(void) = NULL;

void (*__vlog)(char *module, int level, const char *fmt, ...) = NULL;
void (*__pv_paths_pv_file)(char *, size_t, const char *) = NULL;
void (*__pv_paths_pv_log)(char *, size_t, const char *) = NULL;
void (*__pv_paths_pv_log_plat)(char *, size_t, const char *,
			       const char *) = NULL;
void (*__pv_paths_pv_log_file)(char *, size_t, const char *, const char *,
			       const char *) = NULL;
void (*__pv_paths_pv_usrmeta_key)(char *, size_t, const char *) = NULL;
void (*__pv_paths_pv_usrmeta_plat_key)(char *, size_t, const char *,
				       const char *) = NULL;
void (*__pv_paths_pv_devmeta_key)(char *, size_t, const char *) = NULL;
void (*__pv_paths_pv_devmeta_plat_key)(char *, size_t, const char *,
				       const char *) = NULL;
void (*__pv_paths_lib_hook)(char *, size_t, const char *) = NULL;
void (*__pv_paths_volumes_plat_file)(char *, size_t, const char *,
				     const char *) = NULL;
void (*__pv_paths_configs_file)(char *, size_t, const char *) = NULL;
void (*__pv_paths_lib_lxc_rootfs_mount)(char *, size_t) = NULL;
void (*__pv_paths_lib_lxc_lxcpath)(char *, size_t) = NULL;
void (*__pv_paths_lxc_file)(char *, size_t, const char *) = NULL;

void pv_set_pv_instance_fn(void *fn_pv_get_instance)
{
	__pv_get_instance = fn_pv_get_instance;
}

void pv_set_pv_paths_fn(
	void *fn_vlog, void *fn_pv_paths_pv_file, void *fn_pv_paths_pv_log,
	void *fn_pv_paths_pv_log_plat, void *fn_pv_paths_pv_log_file,
	void *fn_pv_paths_pv_usrmeta_key, void *fn_pv_paths_pv_usrmeta_plat_key,
	void *fn_pv_paths_pv_devmeta_key, void *fn_pv_paths_pv_devmeta_plat_key,
	void *fn_pv_paths_lib_hook, void *fn_pv_paths_volumes_plat_file,
	void *fn_pv_paths_configs_file, void *fn_pv_paths_lib_lxc_rootfs_mount,
	void *fn_pv_paths_lib_lxc_lxcpath, void *fn_pv_paths_lxc_file)
{
	__vlog = fn_vlog;
	__pv_paths_pv_file = fn_pv_paths_pv_file;
	__pv_paths_pv_log = fn_pv_paths_pv_log;
	__pv_paths_pv_log_plat = fn_pv_paths_pv_log_plat;
	__pv_paths_pv_log_file = fn_pv_paths_pv_log_file;
	__pv_paths_pv_usrmeta_key = fn_pv_paths_pv_usrmeta_key;
	__pv_paths_pv_usrmeta_plat_key = fn_pv_paths_pv_usrmeta_plat_key;
	__pv_paths_pv_devmeta_key = fn_pv_paths_pv_devmeta_key;
	__pv_paths_pv_devmeta_plat_key = fn_pv_paths_pv_devmeta_plat_key;
	__pv_paths_lib_hook = fn_pv_paths_lib_hook;
	__pv_paths_volumes_plat_file = fn_pv_paths_volumes_plat_file;
	__pv_paths_configs_file = fn_pv_paths_configs_file;
	__pv_paths_lib_lxc_rootfs_mount = fn_pv_paths_lib_lxc_rootfs_mount;
	__pv_paths_lib_lxc_lxcpath = fn_pv_paths_lib_lxc_lxcpath;
	__pv_paths_lxc_file = fn_pv_paths_lxc_file;
}

void pv_set_pv_conf_loglevel_fn(int loglevel)
{
	pv_conf.loglevel = loglevel;
}

void pv_set_pv_conf_capture_fn(bool capture)
{
	pv_conf.capture = capture;
}

static void pv_free_lxc_log(struct pv_log_info *pv_log_i)
{
	free_member(pv_log_i, name);
	free_member(pv_log_i, logfile);
}

static int pv_setup_lxc_log(struct pv_log_info *pv_log_i, const char *plat_name,
			    struct lxc_container *c, const char *key)
{
	char logfile[PATH_MAX] = { 0 };
	char default_prefix[PATH_MAX] = { 0 };

	c->get_config_item(c, key, logfile, PATH_MAX);
	/*
	 * Anything under the revision directory will
	 * automatically be picked up by pusher service.
	 * So no need to create a pvlogger process if the
	 * log files are created in the revision directory.
	 */
	__pv_paths_pv_log(default_prefix, PATH_MAX,
			  __pv_get_instance()->state->rev);
	/*
	 * If lxc.log.file or lxc.console.logfile isn't set or
	 * it has the same location from where PH helper can post
	 * it then we don't require a pvlogger in such a case.
	 */
	if (!strlen(logfile) ||
	    strncmp(default_prefix, logfile, strlen(default_prefix)) == 0)
		return -1;

	pv_log_i->logfile = strdup(logfile);
	/*
	 * This is the default truncate size.
	 * Caller can change this before logging starts.
	 */
	pv_log_i->truncate_size = (2 * 1024 * 1024);
	return 0;
}

// explicit dir keys only when PID 1 is outside the base cgroup; LXC 4+ needs both
static void pv_setup_lxc_container_cgroup(struct lxc_container *c)
{
	char container_dir[PATH_MAX], monitor_dir[PATH_MAX];
	const char *version = lxc_get_version();

	if (pv_get_instance()->cgroupv == CGROUP_UNIFIED && version &&
	    atoi(version) >= 4) {
		int ret = pv_cgroup_v2_lxc_dirs(c->name, container_dir,
						monitor_dir, PATH_MAX);

		if (ret < 0) {
			pv_log(WARN,
			       "container '%s': could not work out its cgroup paths",
			       c->name);
		} else if (ret > 0) {
			c->set_config_item(c, "lxc.cgroup.dir.container",
					   container_dir);
			c->set_config_item(c, "lxc.cgroup.dir.monitor",
					   monitor_dir);
		}
		return;
	}

	if (pv_config_get_system_init_mode() == IM_APPENGINE) {
		c->set_config_item(c, "lxc.cgroup.relative", "1");
	}
}

enum cgroup_line_kind {
	CGROUP_LINE_OTHER,
	CGROUP_LINE_V1,
	CGROUP_LINE_V2,
};

static char *pv_trim(char *s)
{
	char *end;

	while (*s == ' ' || *s == '\t')
		s++;
	end = s + strlen(s);
	while (end > s && (end[-1] == ' ' || end[-1] == '\t' ||
			   end[-1] == '\n' || end[-1] == '\r'))
		end--;
	*end = '\0';

	return s;
}

// cgroup.dir and cgroup.relative work on both versions, so they are not counted
static enum cgroup_line_kind pv_cgroup_line_kind(const char *key)
{
	const char *rest;

	if (!strncmp(key, "lxc.cgroup2.", strlen("lxc.cgroup2.")))
		return CGROUP_LINE_V2;

	if (strncmp(key, "lxc.cgroup.", strlen("lxc.cgroup.")))
		return CGROUP_LINE_OTHER;

	rest = key + strlen("lxc.cgroup.");
	if (!strcmp(rest, "dir") || !strncmp(rest, "dir.", strlen("dir.")) ||
	    !strcmp(rest, "relative"))
		return CGROUP_LINE_OTHER;

	return CGROUP_LINE_V1;
}

static bool pv_cgroup_line_is_allow_all(const char *key, const char *value)
{
	return (!strcmp(key, "lxc.cgroup.devices.allow") ||
		!strcmp(key, "lxc.cgroup2.devices.allow")) &&
	       !strcmp(value, "a");
}

// the signed original stays untouched, LXC loads the filtered copy
static int pv_filter_cgroup_lines(struct pv_platform *p, const char *conf_file,
				  char *out, size_t out_size)
{
	FILE *in, *outf;
	char *line = NULL;
	size_t cap = 0;
	int removed = 0, kept = 0;
	enum cgroup_line_kind running;
	struct pantavisor *pv = __pv_get_instance();

	snprintf(out, out_size, "%s", conf_file);

	if (pv->cgroupv == CGROUP_UNIFIED)
		running = CGROUP_LINE_V2;
	else if (pv->cgroupv == CGROUP_LEGACY || pv->cgroupv == CGROUP_HYBRID)
		running = CGROUP_LINE_V1;
	else
		return 0;

	in = fopen(conf_file, "r");
	if (!in)
		return 0;

	// no container sees this directory, it only holds effective configs
	__pv_paths_lxc_file(out, out_size, p->name);
	char *dir = strdup(out);
	if (dir) {
		pv_fs_mkdir_p(dirname(dir), 0700);
		free(dir);
	}
	outf = fopen(out, "w");
	if (!outf) {
		pv_log(WARN, "could not write %s: %s, using the original", out,
		       strerror(errno));
		snprintf(out, out_size, "%s", conf_file);
		fclose(in);
		return 0;
	}

	while (getline(&line, &cap, in) > 0) {
		char *eq, *key, *value = NULL, *copy = strdup(line);
		enum cgroup_line_kind kind = CGROUP_LINE_OTHER;

		if (!copy)
			break;
		key = pv_trim(copy);
		eq = (*key == '#') ? NULL : strchr(key, '=');
		if (eq) {
			*eq = '\0';
			value = pv_trim(eq + 1);
			key = pv_trim(key);
			kind = pv_cgroup_line_kind(key);
		}

		if (kind == CGROUP_LINE_OTHER || kind == running) {
			fputs(line, outf);
			if (kind == running)
				kept++;
		} else if (pv_cgroup_line_is_allow_all(key, value)) {
			pv_log(WARN,
			       "container '%s': '%s = a' is not needed and was removed, a container without device lines gets every device its parent allows",
			       p->name, key);
		} else {
			pv_log(INFO,
			       "container '%s': removed '%s = %s', it is for cgroup %s",
			       p->name, key, value,
			       running == CGROUP_LINE_V2 ? "v1" : "v2");
			removed++;
		}
		free(copy);
	}
	free(line);
	fclose(in);
	fclose(outf);

	if (removed && !kept) {
		pv_log(ERROR,
		       "container '%s' has no cgroup %s lines after removing %d cgroup %s lines, refusing to start it without limits",
		       p->name, running == CGROUP_LINE_V2 ? "v2" : "v1",
		       removed, running == CGROUP_LINE_V2 ? "v1" : "v2");
		unlink(out);
		return -1;
	}

	return 0;
}

static char *inschr(char *path, int n, char chr, char *seed)
{
	int sl = strlen(seed);
	int pl = strlen(path);
	// does not fit in?
	if (pl + sl + 2 >= n)
		return NULL;

	char *i = strchr(path, chr);
	if (!i)
		return NULL;
	char *tn = strdup(i);
	// we count the new : here
	int tnl = strlen(tn);

	// move last part to the new place
	memcpy(i + sl + 1, tn, tnl);
	free(tn);

	// insert seed
	memcpy(i + 1, seed, sl);

	// mark the end, after length of original+seed+':'
	*(path + pl + sl + 1) = 0;

	return path;
}

// Backend pre-start validation hook. Called from platforms.c (via the
// pv_cont_ctrl::validate_config dispatch) before any IPAM allocation.
//
// Policy: a container that declares an IPAM pool (p->network->mode ==
// NET_MODE_POOL) must not bake lxc.net.* entries into its
// lxc.container.conf. Pantavisor owns the container's network namespace
// when IPAM is in use and injects its own lxc.net.0.* at start time;
// silently overwriting a user-baked lxc.net.0 risks leaving orphan
// attributes from the previous type (e.g. a stray
// lxc.net.0.macvlan.mode when we switch to veth). The defensive
// policy is to refuse the start and ask the user to remove the
// conflict.
//
// `lxc.namespace.keep = net` is NOT a conflict here — pvr's default
// lxc.container.conf template includes it, and pantavisor's network
// setup strips 'net' from the keep list at runtime when it injects a
// veth interface. We only flag user-baked lxc.net.* entries.
//
// Returns 0 on success, -1 to refuse the start.
int pv_validate_container_config(struct pv_platform *p, const char *conf_file)
{
	FILE *f;
	char line[512];
	bool has_net = false;

	if (!p || !conf_file)
		return 0;

	if (!p->network || p->network->mode != NET_MODE_POOL)
		return 0;

	f = fopen(conf_file, "r");
	if (!f) {
		// Can't read config: let c->load_config surface the real error
		// in the normal start path. Don't block here.
		return 0;
	}

	while (fgets(line, sizeof(line), f)) {
		char *s = line;
		while (*s == ' ' || *s == '\t')
			s++;
		if (*s == '#' || *s == '\n' || *s == '\r' || *s == '\0')
			continue;

		if (strncmp(s, "lxc.net.", 8) == 0) {
			has_net = true;
			break;
		}
	}
	fclose(f);

	if (has_net) {
		pv_log(ERROR,
		       "platform '%s' declares an IPAM pool but its lxc.container.conf already contains lxc.net.* entries — pantavisor will not overwrite them. Remove the baked lxc.net.* config, or drop the PV_NETWORK_POOL reference.",
		       p->name);
		return -1;
	}

	return 0;
}

// Enumerate static IPv4 addresses this container's baked lxc.container.conf
// will claim at start time. For each `lxc.net.N.ipv4.address = X.Y.Z.W[/M]`
// line we parse the address and deliver it to the caller via `cb` in host
// byte order so IPAM can reserve it.
//
// Called from platforms.c during IPAM setup, once per container, before
// any pool-using container has tried to allocate. Exported via dlsym as
// `pv_enumerate_static_ips` and wired into the cont_ctrl table.
void pv_enumerate_static_ips(struct pv_platform *p, const char *conf_file,
			     void (*cb)(uint32_t ip_host_order, void *ctx),
			     void *ctx)
{
	FILE *f;
	char line[512];

	if (!conf_file || !cb)
		return;

	f = fopen(conf_file, "r");
	if (!f)
		return;

	while (fgets(line, sizeof(line), f)) {
		char *s = line;
		while (*s == ' ' || *s == '\t')
			s++;
		if (*s == '#' || *s == '\n' || *s == '\r' || *s == '\0')
			continue;

		if (strncmp(s, "lxc.net.", 8) != 0)
			continue;

		// Look for ...ipv4.address after the lxc.net.N prefix.
		char *key_end = strchr(s, '=');
		if (!key_end)
			continue;
		// Terminate the key side for strstr.
		*key_end = '\0';
		bool is_ipv4_addr = strstr(s, ".ipv4.address") != NULL;
		*key_end = '=';
		if (!is_ipv4_addr)
			continue;

		// Value starts after '='. Trim whitespace and strip any CIDR
		// suffix / trailing comment / whitespace.
		char *v = key_end + 1;
		while (*v == ' ' || *v == '\t')
			v++;
		char *end = v;
		while (*end && *end != '/' && *end != ' ' && *end != '\t' &&
		       *end != '\r' && *end != '\n' && *end != '#')
			end++;
		*end = '\0';
		if (*v == '\0')
			continue;

		// Skip the DHCP sentinels LXC accepts.
		if (!strcasecmp(v, "auto") || !strcasecmp(v, "dhcp"))
			continue;

		struct in_addr addr;
		if (inet_pton(AF_INET, v, &addr) != 1)
			continue;

		cb(ntohl(addr.s_addr), ctx);
	}
	fclose(f);
}

static void pv_setup_lxc_network(struct lxc_container *c, struct pv_platform *p)
{
	struct pv_platform_network_iface *iface;
	int idx = 0;
	char key[64], value[256];

	if (!p->network || p->network->mode != NET_MODE_POOL)
		return;

	// Set hostname if configured
	if (p->network->hostname) {
		c->set_config_item(c, "lxc.uts.name", p->network->hostname);
		pv_log(DEBUG, "set container hostname to '%s'",
		       p->network->hostname);
	}

	// Configure each network interface
	dl_list_for_each(iface, &p->network->interfaces,
			 struct pv_platform_network_iface, list)
	{
		if (!iface->ipv4_address || !iface->bridge) {
			pv_log(WARN, "skipping interface without IP or bridge");
			continue;
		}

		// Set interface type to veth
		snprintf(key, sizeof(key), "lxc.net.%d.type", idx);
		c->set_config_item(c, key, "veth");

		// Link to bridge
		snprintf(key, sizeof(key), "lxc.net.%d.link", idx);
		c->set_config_item(c, key, iface->bridge);

		// Set container-side interface name
		snprintf(key, sizeof(key), "lxc.net.%d.name", idx);
		c->set_config_item(c, key, iface->name ? iface->name : "eth0");

		// Set IPv4 address
		snprintf(key, sizeof(key), "lxc.net.%d.ipv4.address", idx);
		c->set_config_item(c, key, iface->ipv4_address);

		// Set gateway
		if (iface->ipv4_gateway) {
			snprintf(key, sizeof(key), "lxc.net.%d.ipv4.gateway",
				 idx);
			c->set_config_item(c, key, iface->ipv4_gateway);
		}

		// Set MAC address if available
		if (iface->mac_address) {
			snprintf(key, sizeof(key), "lxc.net.%d.hwaddr", idx);
			c->set_config_item(c, key, iface->mac_address);
		}

		// Bring interface up
		snprintf(key, sizeof(key), "lxc.net.%d.flags", idx);
		c->set_config_item(c, key, "up");

		pv_log(INFO, "configured net.%d: type=veth link=%s ip=%s gw=%s",
		       idx, iface->bridge, iface->ipv4_address,
		       iface->ipv4_gateway ? iface->ipv4_gateway : "none");

		idx++;
	}

	// If we configured any interfaces, we need to remove 'net' from namespace.keep
	// The container will get its own network namespace
	if (idx > 0) {
		// Check current namespace.keep setting and remove 'net' if present
		char ns_keep[256] = { 0 };
		c->get_config_item(c, "lxc.namespace.keep", ns_keep,
				   sizeof(ns_keep));

		if (strlen(ns_keep) > 0) {
			// Remove 'net' from the list (values separated by newlines)
			char new_ns_keep[256] = { 0 };
			char *saveptr = NULL;
			char *tok = strtok_r(ns_keep, " \t\n", &saveptr);
			while (tok) {
				if (strcmp(tok, "net") != 0) {
					if (strlen(new_ns_keep) > 0)
						strcat(new_ns_keep, "\n");
					strcat(new_ns_keep, tok);
				}
				tok = strtok_r(NULL, " \t\n", &saveptr);
			}
			// Clear and set each namespace individually
			c->clear_config_item(c, "lxc.namespace.keep");
			char *ns_saveptr = NULL;
			char *ns = strtok_r(new_ns_keep, "\n", &ns_saveptr);
			while (ns) {
				c->set_config_item(c, "lxc.namespace.keep", ns);
				ns = strtok_r(NULL, "\n", &ns_saveptr);
			}
			pv_log(DEBUG,
			       "updated lxc.namespace.keep (removed 'net')");
		}
	}
}

static void cdi_set(struct lxc_container *c, const char *key, const char *val)
{
	if (!c->set_config_item(c, key, val))
		pv_log(ERROR, "could not set %s = %s", key, val);
}

// Apply what the CDI specs of the container's drivers add, resolved by the
// core to host paths and hook commands
static void pv_setup_lxc_cdi(struct pv_platform *p, struct lxc_container *c)
{
	struct pv_cdi_mount *m;
	struct pv_cdi_device *d;
	struct pv_cdi_env *v;
	char entry[PATH_MAX * 2];
	const char *allow_key;
	int stage;

	if (!p->cdi)
		return;

	dl_list_for_each(m, &p->cdi->mounts, struct pv_cdi_mount, list)
	{
		snprintf(entry, sizeof(entry),
			 "%s %s none bind,ro,nosuid,create=%s 0 0", m->host,
			 m->container + 1, m->dir ? "dir" : "file");
		cdi_set(c, "lxc.mount.entry", entry);
	}

	allow_key = pv_get_instance()->cgroupv == CGROUP_UNIFIED ?
			    "lxc.cgroup2.devices.allow" :
			    "lxc.cgroup.devices.allow";
	dl_list_for_each(d, &p->cdi->devices, struct pv_cdi_device, list)
	{
		snprintf(entry, sizeof(entry),
			 "%s %s none bind,create=file 0 0", d->host,
			 d->path + 1);
		cdi_set(c, "lxc.mount.entry", entry);
		snprintf(entry, sizeof(entry), "%c %u:%u %s", d->type, d->major,
			 d->minor, d->perms);
		cdi_set(c, allow_key, entry);
	}

	dl_list_for_each(v, &p->cdi->env, struct pv_cdi_env, list)
		cdi_set(c, "lxc.environment", v->kv);

	for (stage = 0; stage < PV_CDI_STAGE_MAX; stage++) {
		if (p->cdi->hook_cmd[stage])
			cdi_set(c, pv_cdi_stage_lxc_key(stage),
				p->cdi->hook_cmd[stage]);
	}
}

static void pv_setup_lxc_container(struct lxc_container *c,
				   struct pv_platform *p, const char *rev)
{
	int fd, ret;
	struct utsname uts;
	struct stat st;
	char tmp_cmd[] = "/tmp/cmdline-XXXXXX";
	char path[PATH_MAX], entry[PATH_MAX * 2], seed[PATH_MAX];
	char log_level[32];
	c->want_daemonize(c, true);
	c->want_close_all_fds(c, true);
	__pv_paths_lib_lxc_rootfs_mount(path, PATH_MAX);
	c->set_config_item(c, "lxc.rootfs.mount", path);
	if (!c->get_config_item(c, "lxc.uts.name", NULL, 0)) {
		c->set_config_item(c, "lxc.uts.name", p->name);
	}
	pv_log(DEBUG, "checking lxc.rootfs.mount for auto creation 1 %s",
	       p->name);

	__pv_paths_configs_file(seed, PATH_MAX, p->name);

	// setting lxc.rootfs.path strips the bdev_type from the value
	// so we have to add it here first
	c->get_config_item(c, "lxc.rootfs.bdev_type", path, PATH_MAX);
	ret = strlen(path);
	path[ret] = ':';
	path[ret + 1] = 0;
	c->get_config_item(c, "lxc.rootfs.path", path + strlen(path),
			   PATH_MAX - strlen(path) - 1);

	ret = stat(seed, &st);
	if (!ret && !inschr(path, PATH_MAX, ':', seed)) {
		pv_log(WARN,
		       "failed to setup configoverlay in lxc.rootfs.path %s + %s",
		       path, seed);
	} else if (!ret) {
		pv_log(DEBUG, "setup config overlay in lxc.rootfs.path %s + %s",
		       path, seed);
		c->set_config_item(c, "lxc.rootfs.path", path);
	} else {
		pv_log(DEBUG,
		       "config overlay does not exist; not changing rootfs.path %s",
		       path);
	}

	if (p->devmode_inlay && !strncmp(path, "overlayfs:", 10)) {
		__pv_paths_volumes_plat_file(seed, PATH_MAX, p->name,
					     DEVMODE_INLAY_DNAME);
		if (!inschr(path, PATH_MAX, ':', seed)) {
			pv_log(WARN, "failed to add devmode inlay %s to %s",
			       seed, path);
		} else {
			c->set_config_item(c, "lxc.rootfs.path", path);
		}
	} else if (p->devmode_inlay) {
		pv_log(WARN, "rootfs of %s is not an overlay; no devmode inlay",
		       p->name);
	}

	if (c->get_config_item(c, "lxc.log.level", NULL, 0)) {
		snprintf(log_level, sizeof(log_level), "%d", pv_conf.loglevel);
		c->set_config_item(c, "lxc.log.level", log_level);
	}
	pv_setup_lxc_container_cgroup(c);
	// role specific lxc config
	if (p->roles & PLAT_ROLE_MGMT) {
		__pv_paths_pv_file(path, PATH_MAX, "");
		snprintf(entry, sizeof(entry),
			 "%s %s none bind,ro,create=dir 0 0", path,
			 PLATFORM_PV_PATH + 1);
		c->set_config_item(c, "lxc.mount.entry", entry);

		__pv_paths_pv_log(path, PATH_MAX, "");
		snprintf(entry, sizeof(entry),
			 "%s %s none bind,ro,create=dir 0 0", path,
			 PLATFORM_LOGS_PATH + 1);
		c->set_config_item(c, "lxc.mount.entry", entry);

		__pv_paths_pv_usrmeta_key(path, PATH_MAX, "");
		snprintf(entry, sizeof(entry),
			 "%s %s none bind,ro,create=dir 0 0", path,
			 PLATFORM_USER_META_PATH + 1);
		c->set_config_item(c, "lxc.mount.entry", entry);

		__pv_paths_pv_devmeta_key(path, PATH_MAX, "");
		snprintf(entry, sizeof(entry),
			 "%s %s none bind,ro,create=dir 0 0", path,
			 PLATFORM_DEVICE_META_PATH + 1);
		c->set_config_item(c, "lxc.mount.entry", entry);

		// read-only; rslave: filesystems mounted in the shared folder
		// later show up here too, nothing mounted here goes back; the pv
		// directory is read-only inside, so the target must exist
		if (p->devmode_inlay) {
			char host_dir[PATH_MAX];

			snprintf(entry, sizeof(entry), "%s", DEVMODE_DNAME);
			__pv_paths_pv_file(host_dir, PATH_MAX, entry);
			pv_fs_mkdir_p(host_dir, 0755);

			snprintf(entry, sizeof(entry),
				 "%s %s none rbind,ro,rslave 0 0", host_dir,
				 PLATFORM_DEVMODE_PATH + 1);
			c->set_config_item(c, "lxc.mount.entry", entry);
		}
	} else {
		__pv_paths_pv_file(path, PATH_MAX, LOGCTRL_FNAME);
		snprintf(entry, sizeof(entry),
			 "%s %s none bind,rw,create=file 0 0", path,
			 PLATFORM_LOG_CTRL_PATH + 1);
		c->set_config_item(c, "lxc.mount.entry", entry);

		__pv_paths_pv_file(path, PATH_MAX, PVCTRL_FNAME);
		snprintf(entry, sizeof(entry),
			 "%s %s none bind,rw,create=file 0 0", path,
			 PLATFORM_PVCTRL_SOCKET_PATH + 1);
		c->set_config_item(c, "lxc.mount.entry", entry);

		__pv_paths_pv_log_plat(path, PATH_MAX, rev, p->name);
		snprintf(entry, sizeof(entry),
			 "%s %s none bind,ro,origin=mkdir,create=dir 0 0", path,
			 PLATFORM_LOGS_PATH + 1);
		c->set_config_item(c, "lxc.mount.entry", entry);

		__pv_paths_pv_usrmeta_plat_key(path, PATH_MAX, p->name, "");
		snprintf(entry, sizeof(entry),
			 "%s %s none bind,ro,origin=mkdir,create=dir 0 0", path,
			 PLATFORM_USER_META_PATH + 1);
		c->set_config_item(c, "lxc.mount.entry", entry);

		__pv_paths_pv_devmeta_plat_key(path, PATH_MAX, p->name, "");
		snprintf(entry, sizeof(entry),
			 "%s %s none bind,ro,origin=mkdir,create=dir 0 0", path,
			 PLATFORM_DEVICE_META_PATH + 1);
		c->set_config_item(c, "lxc.mount.entry", entry);
	}
	if (p->automodfw && stat("/lib/firmware", &st) == 0)
		c->set_config_item(c, "lxc.mount.entry",
				   "/lib/firmware"
				   " lib/firmware none bind,ro,create=dir"
				   " 0 0");
	ret = uname(&uts);
	// FIXME: Implement modules volume and use that instead
	if (p->automodfw && stat("/lib/modules", &st) == 0 && !ret) {
		snprintf(path, PATH_MAX, "/lib/modules/%s", uts.release);

		if (stat(path, &st) == 0) {
			sprintf(entry,
				"%s "
				"lib/modules/%s "
				"none bind,ro,create=dir 0 0",
				path, uts.release);
			c->set_config_item(c, "lxc.mount.entry", entry);
		}
	}
	pv_setup_lxc_cdi(p, c);
	// Strip consoles from kernel cmdline
	mkstemp(tmp_cmd);
	fd = open("/proc/cmdline", O_RDONLY);
	if (fd >= 0) {
		char *buf = calloc(1024, sizeof(char));
		char *new = calloc(1024, sizeof(char));
		read(fd, buf, 1024);
		char *tok = strtok(buf, " ");
		while (tok) {
			if (strncmp("console=", tok, 8) == 0) {
				tok = strtok(NULL, " ");
				continue;
			}
			strcat(new, tok);
			strcat(new, " ");
			tok = strtok(NULL, " ");
		}
		close(fd);
		fd = open(tmp_cmd, O_CREAT | O_RDWR | O_SYNC, 0644);
		if (fd >= 0) {
			write(fd, new, strlen(new));
			close(fd);
		}
		free(new);
		free(buf);
	}
	// override container=lxc environment of pid 1
	if (p->group)
		sprintf(entry, "pv-%s", p->group->name);
	else
		sprintf(entry, "pv-unknown");
	c->set_container_type(c, entry);

	/*
	 * Enable mount hooks
	 */
	DIR *d;
	struct dirent *dir;
	__pv_paths_lib_hook(path, PATH_MAX, "");
	d = opendir(path);
	if (!d)
		return;

	const char *export_hook = "export.sh";

	while ((dir = readdir(d)) != NULL) {
		if (!strcmp(dir->d_name, ".") || !strcmp(dir->d_name, ".."))
			continue;

		if (!p->export &&
		    !strncmp(export_hook, dir->d_name, strlen(export_hook)))
			continue;

		__pv_paths_lib_hook(path, PATH_MAX, dir->d_name);
		c->set_config_item(c, "lxc.hook.mount", path);
	}
	closedir(d);

	// Configure IPAM network if platform has pool-based networking
	pv_setup_lxc_network(c, p);
}

static void pv_setup_default_log(struct pv_platform *p, struct lxc_container *c,
				 const char *logger_key)
{
	struct pv_logger_config *item_config;
	struct dl_list *config_head = &p->logger_configs;
	bool found = false;

	/*
	 * Check for logger_key as console and if terminal
	 * was requested in the lxc.conf.
	 * We don't require to add the lxc console config otherwise
	 * that would also start logger on non-existent file resulting
	 * in unnecessary logger messages.
	 */
	if (strncmp("console", logger_key, strlen("console")) == 0) {
		char *console_path = calloc(PATH_MAX, sizeof(char));
		bool do_nothing = false;

		if (console_path) {
			c->get_config_item(c, "lxc.console.path", console_path,
					   PATH_MAX);
			if (strlen(console_path) &&
			    strcmp("none", console_path) == 0) {
				do_nothing = true;
			}
			free(console_path);
			if (do_nothing)
				return;
		}
	}
	dl_list_for_each(item_config, config_head, struct pv_logger_config,
			 item_list)
	{
		int i = 0;
		found = false;
		while (item_config->pair[i][0]) {
			if (!strncmp(item_config->pair[i][0], logger_key,
				     strlen(logger_key))) {
				found = true;
				break;
			}
			i++;
		}
		if (found)
			break;
	}
	/*
	 * Add a new logger_config item
	 */
	if (!found) {
		struct pv_logger_config *new_config =
			(struct pv_logger_config *)calloc(1,
							  sizeof(*new_config));
		const int config_count = 2;
		int j = 0;

		if (!new_config)
			return;
		new_config->pair = (const char ***)calloc(2, sizeof(char *));
		if (!new_config->pair)
			goto out_config;

		for (j = 0; j < config_count; j++) {
			new_config->pair[j] =
				(const char **)calloc(2, sizeof(char *));
			if (!new_config->pair[j])
				goto out_pair;
		}

		new_config->pair[0][0] = strdup(logger_key);
		new_config->pair[0][1] = strdup("enable");
		dl_list_add(&p->logger_configs, &new_config->item_list);
		return;
	out_pair:
		while (j) {
			j--;
			free(new_config->pair[j]);
		}
	out_config:
		free(new_config);
	}
}

static int pv_mount_log_socket(struct pv_platform *p, struct lxc_container *c)
{
	char entry[PATH_MAX * 2] = { 0 };

	pv_log(DEBUG, "mounting %s as /dev/log", p->log_path);

	if (!p->log_path[0]) {
		pv_log(WARN, "no log socket path for %s, skipping mount",
		       p->name);
		return -1;
	}

	if (!pv_fs_path_exist_timeout(p->log_path, 5))
		pv_log(WARN,
		       "log socket %s for %s not ready, "
		       "/dev/log may be missing",
		       p->log_path, p->name);

	snprintf(entry, sizeof(entry),
		 "%s dev/log none bind,rw,optional,create=file 0 0",
		 p->log_path);

	if (!c->set_config_item(c, "lxc.mount.entry", entry)) {
		pv_log(WARN, "couldn't mount log socket %s as /dev/log",
		       p->log_path);
		return -1;
	}

	return 0;
}

int pv_start_container(struct pv_platform *p, const char *rev, char *conf_file,
		       int logfd, int pipefd)
{
	int err;
	struct lxc_container *c = NULL;
	char *dname;
	char path[PATH_MAX];
	pid_t init_pid = -1;
	pid_t child_pid = -1;
	sigset_t oldmask;
	char load_file[PATH_MAX];

	if (pv_filter_cgroup_lines(p, conf_file, load_file, PATH_MAX))
		return -1;

	// Go to LXC config dir for platform
	dname = strdup(conf_file);
	dname = dirname(dname);
	chdir(dname);
	free(dname);
	__pv_paths_lib_lxc_lxcpath(path, PATH_MAX);
	pv_fs_mkdir_p(path, 0755);

	pv_log(DEBUG, "starting LXC container '%s'", p->name);

	if (pipefd <= 0) {
		pv_log(WARN, "could not get pipefd from container data");
		return -1;
	}

	if (p->std_log &&
	    pv_logserver_create_platform_socket(p->name, p->log_path) < 0)
		pv_log(WARN, "couldn't create log socket for %s", p->name);

	if (pvsignals_block_chld(&oldmask)) {
		pv_log(ERROR,
		       "failed to block SIGCHLD for starting pantavisor: ",
		       strerror(errno));
		goto out_failure;
	}

	child_pid = fork();

	if (child_pid < 0) {
		if (pvsignals_setmask(&oldmask)) {
			pv_log(ERROR,
			       "unable to reset sigmask of pantavisor fork in failed fork: %s",
			       strerror(errno));
		}
		goto out_failure;
	}

	else if (child_pid) { /*Parent*/
		if (pvsignals_setmask(&oldmask)) {
			pv_log(ERROR,
			       "unable to reset sigmask of pantavisor fork in parent: %s",
			       strerror(errno));
			goto out_failure;
		}
	} else {
		// child process
		pv_system_set_process_name("pv-platform-%s", p->name);

		signal(SIGCHLD, SIG_DFL);
		if (pvsignals_setmask(&oldmask)) {
			pv_log(ERROR,
			       "unable to reset sigmask of pantavisor fork in child %s",
			       strerror(errno));
			goto out_container_init;
		}

		/*
		 * We need this for getting the revision..
		 */
		if (!__pv_get_instance) {
			pv_log(ERROR,
			       "could not get pv struct for LXC container '%s'",
			       p->name);
			goto out_container_init;
		}

		if (pv_conf.capture) {
			lxc_log_init(&pv_lxc_log);
			lxc_log_set_alternative_output(logfd);
		}
		__pv_paths_lib_lxc_lxcpath(path, PATH_MAX);

		c = lxc_container_new(p->name, path);
		if (!c) {
			pv_log(ERROR, "starting LXC container '%s' failed",
			       p->name);
			_exit(0);
		}

		c->clear_config(c);

		if (!c->load_config(c, load_file)) {
			pv_log(ERROR,
			       "load config for LXC container '%s' failed",
			       p->name);
			lxc_container_put(c);
			_exit(0);
		}

		pv_setup_lxc_container(c, p, rev);

		if (p->exec)
			c->set_config_item(c, "lxc.init.cmd", p->exec);

		if (p->std_log)
			pv_mount_log_socket(p, c);

		c->save_config(c, NULL);

		err = c->start(c, 0, NULL) ? 0 : 1;

		chdir("/");
		if (err && (c->error_num != 1)) {
			pv_log(ERROR, "could not start LXC container '%s'",
			       p->name);
			goto out_container_init;
		}

		init_pid = c->init_pid(c);
		pv_log(DEBUG, "started LXC container '%s' with pid %d", p->name,
		       init_pid);
	out_container_init:
		while (write(pipefd, &init_pid, sizeof(pid_t)) < 0 &&
		       errno == EINTR)
			;
		lxc_container_put(c);
		_exit(0);
	}

	chdir("/");
	return 0;
out_failure:
	chdir("/");
	if (p->log_path[0])
		pv_logserver_remove_platform_socket(p->log_path);
	return -1;
}

// cannot fail if data is valid
void pv_stop_container(struct pv_platform *p, char *conf_file)
{
	bool s;
	char path[PATH_MAX];
	struct lxc_container *c = NULL;

	pv_log(DEBUG, "stopping LXC container '%s'", p->name);

	__pv_paths_lib_lxc_lxcpath(path, PATH_MAX);
	c = lxc_container_new(p->name, path);
	if (!c) {
		pv_log(ERROR, "failed to take control of LXC container '%s'",
		       p->name);
		return;
	}

	s = c->shutdown(c, 0);
	lxc_container_put(c);

	return;
}

int pv_console_log_getfd(struct pv_platform *p, struct pv_platform_log *log)
{
	struct lxc_container *c = NULL;
	int tty = 0;
	char path[PATH_MAX];

	__pv_paths_lib_lxc_lxcpath(path, PATH_MAX);
	c = lxc_container_new(p->name, path);
	if (!c) {
		pv_log(ERROR, "failed to take control of LXC container '%s'",
		       p->name);
		return -1;
	}

	log->console_tty = c->console_getfd(c, &tty, &log->console_pt);
	lxc_container_put(c);

	int flags = fcntl(log->console_pt, F_GETFL, 0);
	fcntl(log->console_pt, F_SETFL, flags | O_NONBLOCK);

	return (log->console_pt < 0 || log->console_tty < 0) ? -1 : 0;
}

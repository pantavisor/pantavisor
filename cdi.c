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
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <sys/stat.h>
#include <sys/sysmacros.h>

#include "cdi.h"
#include "json.h"
#include "paths.h"
#include "platforms.h"
#include "state.h"
#include "volumes.h"
#include "utils/fs.h"
#include "utils/str.h"

#define MODULE_NAME "cdi"
#define pv_log(level, msg, ...) vlog(MODULE_NAME, level, msg, ##__VA_ARGS__)
#include "log.h"

#define CDI_SPEC_MAX (1024 * 1024)

static const char *const stage_names[PV_CDI_STAGE_MAX] = {
	[PV_CDI_CREATE_RUNTIME] = "createRuntime",
	[PV_CDI_CREATE_CONTAINER] = "createContainer",
	[PV_CDI_POSTSTOP] = "poststop",
};

struct cdi_spec {
	char *buf;
	jsmntok_t *tokv;
	jsmntok_t *end;
};

static void cdi_spec_free(struct cdi_spec *spec)
{
	free(spec->buf);
	free(spec->tokv);
	spec->buf = NULL;
	spec->tokv = NULL;
}

// Not a spec unless it parses and has cdiVersion and kind: the top level of
// firmware.squashfs may hold vendor JSON that happens to share the name
static int cdi_spec_load(const char *path, struct cdi_spec *spec)
{
	jsmntok_t *t;
	int tokc;

	memset(spec, 0, sizeof(*spec));
	spec->buf = pv_fs_file_load(path, CDI_SPEC_MAX);
	if (!spec->buf)
		return -1;
	if (jsmnutil_parse_json(spec->buf, &spec->tokv, &tokc) < 1 ||
	    spec->tokv->type != JSMN_OBJECT)
		goto err;
	spec->end = spec->tokv + tokc;

	t = pv_json_tok_member(spec->buf, spec->tokv, spec->end, "cdiVersion");
	if (!t || t->type != JSMN_STRING)
		goto err;
	t = pv_json_tok_member(spec->buf, spec->tokv, spec->end, "kind");
	if (!t || t->type != JSMN_STRING)
		goto err;
	return 0;
err:
	pv_log(DEBUG, "%s is not a CDI spec", path);
	cdi_spec_free(spec);
	return -1;
}

static bool cdi_name_valid(const char *name)
{
	return name && *name && name[0] != '.' && !strchr(name, '/');
}

// Search root i: 0 is the initramfs (""), then firmware, modules and the
// "volumes" of bsp/run.json in order. Returns -1 past the last root and 0 for
// a root that is not there, such as a BSP without firmware.
static int cdi_root(struct pv_state *s, int i, char *buf, size_t size)
{
	const char *name, *cut;
	struct pv_volume *v;
	int nvols = 0;

	buf[0] = '\0';
	if (i == 0)
		return 1;

	while (s->bsp.volumes && s->bsp.volumes[nvols])
		nvols++;
	if (i == 1)
		name = s->bsp.firmware;
	else if (i == 2)
		name = s->bsp.modules;
	else if (i - 3 < nvols)
		name = s->bsp.volumes[i - 3];
	else
		return -1;
	if (!name)
		return 0;

	dl_list_for_each(v, &s->volumes, struct pv_volume, list)
	{
		if (v->plat || !v->mounted || strcmp(v->name, name))
			continue;
		// pv_volume_mount drops the "<handler>:" prefix too
		cut = strchr(v->name, ':');
		pv_paths_volumes_plat_file(buf, size, "bsp",
					   cut ? cut + 1 : v->name);
		return 1;
	}
	return 0;
}

// The initramfs and the BSP volumes are built and updated as one BSP, so a
// spec on two of them is a build mistake, not an override: refuse it rather
// than guess which one is meant.
int pv_cdi_find(struct pv_state *s, const char *name, char **path_out,
		char **root)
{
	char rootdir[PATH_MAX], path[PATH_MAX + NAME_MAX + 8];
	char *found = NULL;
	struct cdi_spec spec;
	int i, r;

	*path_out = NULL;
	*root = NULL;
	if (!s || !cdi_name_valid(name))
		return 1;

	for (i = 0; (r = cdi_root(s, i, rootdir, sizeof(rootdir))) >= 0; i++) {
		if (!r)
			continue;
		if (rootdir[0])
			snprintf(path, sizeof(path), "%s/%s.json", rootdir,
				 name);
		else
			pv_paths_lib_cdi_spec(path, sizeof(path), name);
		if (!pv_fs_path_exist(path) || cdi_spec_load(path, &spec))
			continue;
		cdi_spec_free(&spec);
		if (found) {
			pv_log(ERROR, "driver %s has two specs, %s and %s",
			       name, found, path);
			free(found);
			free(*root);
			*root = NULL;
			return -1;
		}
		found = strdup(path);
		*root = strdup(rootdir);
	}
	if (!found)
		return 1;
	*path_out = found;
	return 0;
}

static char *tok_strdup(const char *buf, jsmntok_t *t)
{
	return strndup(buf + t->start, t->end - t->start);
}

// Both ends of a mount go into an lxc.mount.entry line, which splits on
// whitespace. JSON escapes are not decoded, so a backslash is refused rather
// than passed on literally.
static bool cdi_path_valid(const char *path)
{
	const char *c;

	if (path[0] != '/' || strlen(path) >= PATH_MAX / 2)
		return false;
	for (c = path; *c; c++)
		if (isspace((unsigned char)*c) || *c == '\\')
			return false;
	for (c = path; c; c = strchr(c + 1, '/'))
		if (!strncmp(c, "/..", 3) && (c[3] == '/' || !c[3]))
			return false;
	return true;
}

static bool cdi_str_valid(const char *str)
{
	return !strpbrk(str, "\\\n");
}

static char *cdi_member_str(const char *buf, jsmntok_t *obj, jsmntok_t *end,
			    const char *key)
{
	jsmntok_t *t = pv_json_tok_member(buf, obj, end, key);

	if (!t || t->type != JSMN_STRING)
		return NULL;
	return tok_strdup(buf, t);
}

static char **cdi_member_strv(const char *buf, jsmntok_t *obj, jsmntok_t *end,
			      const char *key, bool *bad)
{
	jsmntok_t *arr = pv_json_tok_member(buf, obj, end, key), *t;
	char **v;
	int i;

	if (!arr)
		return calloc(1, sizeof(char *));
	if (arr->type != JSMN_ARRAY) {
		*bad = true;
		return NULL;
	}
	v = calloc(arr->size + 1, sizeof(char *));
	if (!v) {
		*bad = true;
		return NULL;
	}
	t = arr + 1;
	for (i = 0; i < arr->size && t < end; i++) {
		if (t->type != JSMN_STRING) {
			*bad = true;
			break;
		}
		v[i] = tok_strdup(buf, t);
		if (!v[i] || !cdi_str_valid(v[i])) {
			*bad = true;
			break;
		}
		t = pv_json_tok_next(t, end);
	}
	return v;
}

static void strv_free(char **v)
{
	for (char **p = v; p && *p; p++)
		free(*p);
	free(v);
}

struct pv_cdi_edits *pv_cdi_edits_new(void)
{
	struct pv_cdi_edits *e = calloc(1, sizeof(*e));

	if (!e)
		return NULL;
	dl_list_init(&e->mounts);
	dl_list_init(&e->devices);
	dl_list_init(&e->env);
	dl_list_init(&e->hooks);
	return e;
}

void pv_cdi_edits_free(struct pv_cdi_edits *e)
{
	struct pv_cdi_mount *m, *mt;
	struct pv_cdi_device *d, *dt;
	struct pv_cdi_env *v, *vt;
	struct pv_cdi_hook *h, *ht;
	int i;

	if (!e)
		return;
	dl_list_for_each_safe(m, mt, &e->mounts, struct pv_cdi_mount, list)
	{
		dl_list_del(&m->list);
		free(m->host);
		free(m->container);
		free(m);
	}
	dl_list_for_each_safe(d, dt, &e->devices, struct pv_cdi_device, list)
	{
		dl_list_del(&d->list);
		free(d->host);
		free(d->path);
		free(d);
	}
	dl_list_for_each_safe(v, vt, &e->env, struct pv_cdi_env, list)
	{
		dl_list_del(&v->list);
		free(v->kv);
		free(v);
	}
	dl_list_for_each_safe(h, ht, &e->hooks, struct pv_cdi_hook, list)
	{
		dl_list_del(&h->list);
		free(h->path);
		strv_free(h->args);
		strv_free(h->env);
		free(h);
	}
	for (i = 0; i < PV_CDI_STAGE_MAX; i++)
		free(e->hook_cmd[i]);
	free(e);
}

struct cdi_ctx {
	const char *driver;
	const char *spec;
	const char *root;
	bool required;
	const char *buf;
	jsmntok_t *end;
	struct pv_cdi_edits *out;
};

static int cdi_add_mounts(struct cdi_ctx *c, jsmntok_t *arr)
{
	char host[PATH_MAX];
	char *hpath = NULL, *cpath = NULL;
	struct pv_cdi_mount *m;
	struct stat st;
	jsmntok_t *t;
	int i;

	if (arr->type != JSMN_ARRAY)
		return -1;
	t = arr + 1;
	for (i = 0; i < arr->size && t < c->end; i++) {
		hpath = cdi_member_str(c->buf, t, c->end, "hostPath");
		cpath = cdi_member_str(c->buf, t, c->end, "containerPath");
		if (!hpath || !cpath || !cdi_path_valid(hpath) ||
		    !cdi_path_valid(cpath) || !strcmp(cpath, "/")) {
			pv_log(ERROR, "%s: mount %d needs valid paths", c->spec,
			       i);
			goto err;
		}
		if ((size_t)snprintf(host, sizeof(host), "%s%s", c->root,
				     hpath) >= sizeof(host) ||
		    stat(host, &st)) {
			pv_log(ERROR, "%s: mount source %s is missing", c->spec,
			       host);
			goto err;
		}
		m = calloc(1, sizeof(*m));
		if (!m)
			goto err;
		m->host = strdup(host);
		m->container = cpath;
		m->dir = S_ISDIR(st.st_mode);
		cpath = NULL;
		dl_list_add_tail(&c->out->mounts, &m->list);
		free(hpath);
		hpath = NULL;
		t = pv_json_tok_next(t, c->end);
	}
	return 0;
err:
	free(hpath);
	free(cpath);
	return -1;
}

// A node the board lacks is skipped for an optional driver; a required one fails
static int cdi_add_devices(struct cdi_ctx *c, jsmntok_t *arr)
{
	char *path, *host, *perms;
	struct pv_cdi_device *d;
	struct stat st;
	jsmntok_t *t;
	int i;

	if (arr->type != JSMN_ARRAY)
		return -1;
	t = arr + 1;
	for (i = 0; i < arr->size && t < c->end; i++) {
		path = cdi_member_str(c->buf, t, c->end, "path");
		host = cdi_member_str(c->buf, t, c->end, "hostPath");
		perms = cdi_member_str(c->buf, t, c->end, "permissions");
		if (!host && path)
			host = strdup(path);
		if (!path || !host || strncmp(path, "/dev/", 5) ||
		    strncmp(host, "/dev/", 5) || !cdi_path_valid(path) ||
		    !cdi_path_valid(host) ||
		    (perms &&
		     (!*perms || strspn(perms, "rwm") != strlen(perms) ||
		      strlen(perms) > 3))) {
			pv_log(ERROR, "%s: device node %d is not valid",
			       c->spec, i);
			free(path);
			free(host);
			free(perms);
			return -1;
		}
		if (stat(host, &st) ||
		    (!S_ISCHR(st.st_mode) && !S_ISBLK(st.st_mode))) {
			if (c->required) {
				pv_log(ERROR, "driver %s: no device node %s",
				       c->driver, host);
				free(path);
				free(host);
				free(perms);
				return -1;
			}
			pv_log(WARN,
			       "driver %s: no device node %s, skipping it",
			       c->driver, host);
			free(path);
			free(host);
			free(perms);
			t = pv_json_tok_next(t, c->end);
			continue;
		}
		d = calloc(1, sizeof(*d));
		if (!d) {
			free(path);
			free(host);
			free(perms);
			return -1;
		}
		d->path = path;
		d->host = host;
		d->type = S_ISCHR(st.st_mode) ? 'c' : 'b';
		d->major = major(st.st_rdev);
		d->minor = minor(st.st_rdev);
		snprintf(d->perms, sizeof(d->perms), "%s",
			 perms ? perms : "rwm");
		free(perms);
		dl_list_add_tail(&c->out->devices, &d->list);
		t = pv_json_tok_next(t, c->end);
	}
	return 0;
}

static int cdi_add_env(struct cdi_ctx *c, jsmntok_t *arr)
{
	struct pv_cdi_env *v;
	jsmntok_t *t;
	char *kv;
	int i;

	if (arr->type != JSMN_ARRAY)
		return -1;
	t = arr + 1;
	for (i = 0; i < arr->size && t < c->end; i++) {
		if (t->type != JSMN_STRING)
			return -1;
		kv = tok_strdup(c->buf, t);
		if (!kv || !strchr(kv, '=') || kv[0] == '=' ||
		    !cdi_str_valid(kv)) {
			pv_log(ERROR, "%s: env %d is not KEY=VALUE", c->spec,
			       i);
			free(kv);
			return -1;
		}
		v = calloc(1, sizeof(*v));
		if (!v) {
			free(kv);
			return -1;
		}
		v->kv = kv;
		dl_list_add_tail(&c->out->env, &v->list);
		t = pv_json_tok_next(t, c->end);
	}
	return 0;
}

static int cdi_stage(const char *name)
{
	for (int i = 0; i < PV_CDI_STAGE_MAX; i++)
		if (!strcmp(name, stage_names[i]))
			return i;
	return -1;
}

// A timeout is a positive whole number of seconds
static bool cdi_timeout(const char *buf, jsmntok_t *t, int *out)
{
	char tmp[16], *end;
	long v;

	if (t->type != JSMN_PRIMITIVE || t->end - t->start >= (int)sizeof(tmp))
		return false;
	snprintf(tmp, sizeof(tmp), "%.*s", t->end - t->start, buf + t->start);
	if (strspn(tmp, "0123456789") != strlen(tmp) || !*tmp)
		return false;
	errno = 0;
	v = strtol(tmp, &end, 10);
	if (errno || *end || v <= 0 || v > INT_MAX)
		return false;
	*out = v;
	return true;
}

static int cdi_add_hooks(struct cdi_ctx *c, jsmntok_t *arr)
{
	char host[PATH_MAX];
	char *name = NULL, *path = NULL;
	struct pv_cdi_hook *h;
	jsmntok_t *t, *to;
	bool bad = false;
	int i, stage;

	if (arr->type != JSMN_ARRAY)
		return -1;
	t = arr + 1;
	for (i = 0; i < arr->size && t < c->end; i++) {
		name = cdi_member_str(c->buf, t, c->end, "hookName");
		path = cdi_member_str(c->buf, t, c->end, "path");
		if (!name || !path || !cdi_path_valid(path)) {
			pv_log(ERROR, "%s: hook %d needs hookName and path",
			       c->spec, i);
			goto err;
		}
		stage = cdi_stage(name);
		if (stage < 0) {
			pv_log(ERROR,
			       "%s: hook %d: stage %s cannot run from LXC",
			       c->spec, i, name);
			goto err;
		}
		if ((size_t)snprintf(host, sizeof(host), "%s%s", c->root,
				     path) >= sizeof(host) ||
		    !pv_fs_path_exist(host)) {
			pv_log(ERROR, "%s: hook %s is missing", c->spec, host);
			goto err;
		}
		h = calloc(1, sizeof(*h));
		if (!h)
			goto err;
		h->stage = stage;
		h->required = c->required;
		h->path = strdup(host);
		h->args = cdi_member_strv(c->buf, t, c->end, "args", &bad);
		h->env = cdi_member_strv(c->buf, t, c->end, "env", &bad);
		to = pv_json_tok_member(c->buf, t, c->end, "timeout");
		if (to && !cdi_timeout(c->buf, to, &h->timeout)) {
			pv_log(ERROR, "%s: hook %d has a bad timeout", c->spec,
			       i);
			dl_list_add_tail(&c->out->hooks, &h->list);
			goto err;
		}
		dl_list_add_tail(&c->out->hooks, &h->list);
		if (bad || !h->path || !h->args || !h->env) {
			pv_log(ERROR, "%s: hook %d has bad args or env",
			       c->spec, i);
			goto err;
		}
		free(name);
		free(path);
		name = path = NULL;
		t = pv_json_tok_next(t, c->end);
	}
	return 0;
err:
	free(name);
	free(path);
	return -1;
}

static int cdi_add_edits(struct cdi_ctx *c, jsmntok_t *edits)
{
	jsmntok_t *t;

	if (edits->type != JSMN_OBJECT)
		return -1;
	t = pv_json_tok_member(c->buf, edits, c->end, "mounts");
	if (t && cdi_add_mounts(c, t))
		return -1;
	t = pv_json_tok_member(c->buf, edits, c->end, "deviceNodes");
	if (t && cdi_add_devices(c, t))
		return -1;
	t = pv_json_tok_member(c->buf, edits, c->end, "env");
	if (t && cdi_add_env(c, t))
		return -1;
	t = pv_json_tok_member(c->buf, edits, c->end, "hooks");
	if (t && cdi_add_hooks(c, t))
		return -1;
	return 0;
}

// Named devices (nvidia.com/gpu=0, MIG slices) would need a way to pick them
// in run.json; until then a driver gives its spec-wide edits and device "all"
static int cdi_add_spec(struct cdi_ctx *c, struct cdi_spec *spec)
{
	jsmntok_t *t, *devs, *name;
	int i;

	t = pv_json_tok_member(c->buf, spec->tokv, c->end, "containerEdits");
	if (t && cdi_add_edits(c, t))
		return -1;

	devs = pv_json_tok_member(c->buf, spec->tokv, c->end, "devices");
	if (!devs)
		return 0;
	if (devs->type != JSMN_ARRAY)
		return -1;
	t = devs + 1;
	for (i = 0; i < devs->size && t < c->end; i++) {
		name = pv_json_tok_member(c->buf, t, c->end, "name");
		if (name && name->type == JSMN_STRING &&
		    pv_str_matches(c->buf + name->start,
				   name->end - name->start, "all", 3)) {
			name = pv_json_tok_member(c->buf, t, c->end,
						  "containerEdits");
			return name ? cdi_add_edits(c, name) : 0;
		}
		t = pv_json_tok_next(t, c->end);
	}
	return 0;
}

static struct pv_cdi_mount *find_mount(struct pv_cdi_edits *e, const char *path)
{
	struct pv_cdi_mount *m;

	dl_list_for_each(m, &e->mounts, struct pv_cdi_mount, list)
	{
		if (!strcmp(m->container, path))
			return m;
	}
	return NULL;
}

static struct pv_cdi_device *find_device(struct pv_cdi_edits *e,
					 const char *path)
{
	struct pv_cdi_device *d;

	dl_list_for_each(d, &e->devices, struct pv_cdi_device, list)
	{
		if (!strcmp(d->path, path))
			return d;
	}
	return NULL;
}

// Two drivers may put the same file or node at the same container path; a
// different one there is a conflict nobody can settle, so the later driver's
// spec is refused before anything of it is merged.
static int cdi_conflicts(struct pv_cdi_edits *to, struct pv_cdi_edits *from,
			 const char *driver)
{
	struct pv_cdi_mount *m, *om;
	struct pv_cdi_device *d, *od;
	int ret = 0;

	dl_list_for_each(m, &from->mounts, struct pv_cdi_mount, list)
	{
		om = find_mount(to, m->container);
		if (om && strcmp(om->host, m->host)) {
			pv_log(ERROR,
			       "driver %s: %s is already mounted from %s, not %s",
			       driver, m->container, om->host, m->host);
			ret = -1;
		}
	}
	dl_list_for_each(d, &from->devices, struct pv_cdi_device, list)
	{
		od = find_device(to, d->path);
		if (od && strcmp(od->host, d->host)) {
			pv_log(ERROR,
			       "driver %s: %s is already bound to %s, not %s",
			       driver, d->path, od->host, d->host);
			ret = -1;
		}
	}
	return ret;
}

static void cdi_merge(struct pv_cdi_edits *to, struct pv_cdi_edits *from)
{
	struct pv_cdi_mount *m, *mt;
	struct pv_cdi_device *d, *dt;
	struct pv_cdi_env *v, *vt;
	struct pv_cdi_hook *h, *ht;

	dl_list_for_each_safe(m, mt, &from->mounts, struct pv_cdi_mount, list)
	{
		if (find_mount(to, m->container))
			continue;
		dl_list_del(&m->list);
		dl_list_add_tail(&to->mounts, &m->list);
	}
	dl_list_for_each_safe(d, dt, &from->devices, struct pv_cdi_device, list)
	{
		if (find_device(to, d->path))
			continue;
		dl_list_del(&d->list);
		dl_list_add_tail(&to->devices, &d->list);
	}
	dl_list_for_each_safe(v, vt, &from->env, struct pv_cdi_env, list)
	{
		dl_list_del(&v->list);
		dl_list_add_tail(&to->env, &v->list);
	}
	dl_list_for_each_safe(h, ht, &from->hooks, struct pv_cdi_hook, list)
	{
		dl_list_del(&h->list);
		dl_list_add_tail(&to->hooks, &h->list);
	}
}

int pv_cdi_add_driver(struct pv_platform *p, struct pv_platform_driver *d)
{
	struct cdi_ctx c = { 0 };
	struct cdi_spec spec;
	char *path, *root;
	int ret;

	ret = pv_cdi_find(p->state, d->match, &path, &root);
	if (ret)
		return ret;
	ret = -1;

	if (cdi_spec_load(path, &spec)) {
		pv_log(ERROR, "driver %s: cannot read %s", d->match, path);
		goto out;
	}

	c.driver = d->match;
	c.spec = path;
	c.root = root;
	c.required = d->type == DRIVER_REQUIRED;
	c.buf = spec.buf;
	c.end = spec.end;
	c.out = pv_cdi_edits_new();
	if (!c.out)
		goto out_spec;

	if (cdi_add_spec(&c, &spec)) {
		pv_log(ERROR, "driver %s: %s cannot be applied", d->match,
		       path);
		goto out_edits;
	}

	if (!p->cdi) {
		p->cdi = pv_cdi_edits_new();
		if (!p->cdi)
			goto out_edits;
	}
	if (cdi_conflicts(p->cdi, c.out, d->match))
		goto out_edits;
	cdi_merge(p->cdi, c.out);
	free(d->cdi_spec);
	d->cdi_spec = strdup(path);
	pv_log(DEBUG, "driver %s: applied %s", d->match, path);
	ret = 0;

out_edits:
	pv_cdi_edits_free(c.out);
out_spec:
	cdi_spec_free(&spec);
out:
	free(path);
	free(root);
	return ret;
}

static void ser_strv(struct pv_json_ser *js, char **v)
{
	pv_json_ser_array(js);
	for (; v && *v; v++)
		pv_json_ser_string(js, *v);
	pv_json_ser_array_pop(js);
}

int pv_cdi_write_hooks(struct pv_platform *p)
{
	char file[PATH_MAX], tool[PATH_MAX], dir[PATH_MAX], *str = NULL, *slash;
	char cmd[PATH_MAX * 3];
	struct pv_json_ser js;
	struct pv_cdi_hook *h;
	bool any[PV_CDI_STAGE_MAX] = { false };
	int stage, ret = -1;

	if (!p->cdi || dl_list_empty(&p->cdi->hooks))
		return 0;

	pv_paths_cdi_hooks_file(file, sizeof(file), p->name);
	pv_paths_lib_oci_hook(tool, sizeof(tool));
	snprintf(dir, sizeof(dir), "%s", file);
	slash = strrchr(dir, '/');
	if (slash)
		*slash = '\0';
	if (pv_fs_mkdir_p(dir, 0755)) {
		pv_log(ERROR, "cannot create %s", dir);
		return -1;
	}

	pv_json_ser_init(&js, 4096);
	pv_json_ser_object(&js);
	for (stage = 0; stage < PV_CDI_STAGE_MAX; stage++) {
		dl_list_for_each(h, &p->cdi->hooks, struct pv_cdi_hook, list)
		{
			if (h->stage != (enum pv_cdi_stage)stage)
				continue;
			if (!any[stage]) {
				pv_json_ser_key(&js, stage_names[stage]);
				pv_json_ser_array(&js);
				any[stage] = true;
			}
			pv_json_ser_object(&js);
			pv_json_ser_key(&js, "path");
			pv_json_ser_string(&js, h->path);
			pv_json_ser_key(&js, "args");
			ser_strv(&js, h->args);
			pv_json_ser_key(&js, "env");
			ser_strv(&js, h->env);
			pv_json_ser_key(&js, "timeout");
			pv_json_ser_number(&js, h->timeout);
			pv_json_ser_key(&js, "required");
			pv_json_ser_bool(&js, h->required);
			pv_json_ser_object_pop(&js);
		}
		if (any[stage])
			pv_json_ser_array_pop(&js);
	}
	pv_json_ser_object_pop(&js);
	str = pv_json_ser_str(&js);
	if (!str || pv_fs_file_save(file, str, 0600)) {
		pv_log(ERROR, "cannot write %s", file);
		goto out;
	}

	for (stage = 0; stage < PV_CDI_STAGE_MAX; stage++) {
		if (!any[stage])
			continue;
		snprintf(cmd, sizeof(cmd), "%s %s %s", tool, stage_names[stage],
			 file);
		free(p->cdi->hook_cmd[stage]);
		p->cdi->hook_cmd[stage] = strdup(cmd);
		if (!p->cdi->hook_cmd[stage])
			goto out;
	}
	ret = 0;
out:
	free(str);
	return ret;
}

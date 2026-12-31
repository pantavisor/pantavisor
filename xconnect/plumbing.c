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
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <sched.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <linux/limits.h>
#include <libgen.h>
#include <stddef.h>

#include <event2/util.h>

#include "include/xconnect.h"
#include "include/pvx_names.h"

#define PVX_TCP_BACKLOG 128

// kept open so that going back cannot fail for lack of a descriptor
static int g_host_netns = -1;

int pvx_helper_init(void)
{
	g_host_netns = open("/proc/self/ns/net", O_RDONLY | O_CLOEXEC);
	if (g_host_netns < 0) {
		perror("open host net namespace");
		return -1;
	}
	return 0;
}

int pvx_helper_parse_tcp(const char *value, struct sockaddr_storage *addr,
			 socklen_t *len)
{
	const char *text = value + strlen(PVX_TCP_PREFIX);
	const char *colon = strrchr(text, ':');
	int size = sizeof(*addr);

	// libevent takes "4000abc" for a port and looks up a scope name here
	if (strchr(text, '%') || !colon || !colon[1] ||
	    colon[1 + strspn(colon + 1, "0123456789")] ||
	    strtoul(colon + 1, NULL, 10) > 65535)
		return -1;

	memset(addr, 0, sizeof(*addr));
	// numeric addresses only: a name lookup would block every link
	if (evutil_parse_sockaddr_port(text, (struct sockaddr *)addr, &size))
		return -1;

	in_port_t port = addr->ss_family == AF_INET6 ?
				 ((struct sockaddr_in6 *)addr)->sin6_port :
				 ((struct sockaddr_in *)addr)->sin_port;
	if (!port)
		return -1;

	*len = size;
	return 0;
}

static int mkdir_p(const char *path, mode_t mode)
{
	char tmp[PATH_MAX];
	char *p = NULL;

	if (!path || !path[0] || strlen(path) >= sizeof(tmp))
		return 0;

	strncpy(tmp, path, sizeof(tmp) - 1);
	tmp[sizeof(tmp) - 1] = '\0';

	for (p = tmp + 1; *p; p++) {
		if (*p == '/') {
			*p = '\0';
			mkdir(tmp, mode);
			*p = '/';
		}
	}
	mkdir(tmp, mode);
	return 0;
}

// Start time of a process, 0 if it is gone
unsigned long long pvx_helper_pid_start(int pid)
{
	char path[64];
	char buf[1024];
	unsigned long long start = 0;

	snprintf(path, sizeof(path), "/proc/%d/stat", pid);
	FILE *f = fopen(path, "r");
	if (!f)
		return 0;

	size_t len = fread(buf, 1, sizeof(buf) - 1, f);
	fclose(f);
	buf[len] = '\0';

	// the command name may contain blanks, so count fields after it
	char *p = strrchr(buf, ')');
	for (int field = 2; p && field < 22; field++)
		p = strchr(p + 1, ' ');
	if (p)
		start = strtoull(p + 1, NULL, 10);

	return start;
}

// Unlinks path only if it is still the socket with this device and inode
static void unlink_placed_socket(const char *path, unsigned long long dev,
				 unsigned long long ino)
{
	char dir_copy[PATH_MAX];
	char base_copy[PATH_MAX];
	struct stat st;

	snprintf(dir_copy, sizeof(dir_copy), "%s", path);
	snprintf(base_copy, sizeof(base_copy), "%s", path);

	int dir_fd = open(dirname(dir_copy), O_PATH | O_DIRECTORY | O_NOFOLLOW);
	if (dir_fd < 0)
		return;

	const char *name = basename(base_copy);
	if (!fstatat(dir_fd, name, &st, AT_SYMLINK_NOFOLLOW) &&
	    S_ISSOCK(st.st_mode) && (unsigned long long)st.st_dev == dev &&
	    (unsigned long long)st.st_ino == ino && unlinkat(dir_fd, name, 0))
		perror("unlink socket");

	close(dir_fd);
}

// A namespace fd kept per link would keep a stopped container's mounts alive
void pvx_helper_remove_unix_socket(const struct pvx_link *link)
{
	int old_ns_fd = -1;
	int target_ns_fd = -1;
	char ns_path[PATH_MAX];
	int pid = link->consumer_pid;
	unsigned long long start = link->consumer_start;

	if (!link->consumer_socket || pid <= 0 || !start || !link->socket_ino)
		return;

	snprintf(ns_path, sizeof(ns_path), "/proc/%d/ns/mnt", pid);
	target_ns_fd = open(ns_path, O_RDONLY);
	if (target_ns_fd < 0)
		return;

	// checked after the open, so the fd belongs to this process
	if (pvx_helper_pid_start(pid) != start)
		goto out;

	old_ns_fd = open("/proc/self/ns/mnt", O_RDONLY);
	if (old_ns_fd < 0) {
		perror("open current ns");
		goto out;
	}

	if (setns(target_ns_fd, CLONE_NEWNS) < 0) {
		perror("setns");
		goto out;
	}

	unlink_placed_socket(link->consumer_socket, link->socket_dev,
			     link->socket_ino);

	if (setns(old_ns_fd, CLONE_NEWNS) < 0) {
		perror("setns back");
		exit(1);
	}
out:
	if (old_ns_fd >= 0)
		close(old_ns_fd);
	close(target_ns_fd);
}

int pvx_helper_inject_unix_socket(struct pvx_link *link)
{
	const char *path = link->consumer_socket;
	int pid = link->consumer_pid;
	int err = 0;
	int old_ns_fd = -1;
	int target_ns_fd = -1;
	int fd = -1;
	char ns_path[PATH_MAX];
	struct sockaddr_un sun;

	// without a consumer process the path would be taken on the host
	if (!path || pid <= 0)
		return -1;

	// 1. Save current namespace
	old_ns_fd = open("/proc/self/ns/mnt", O_RDONLY);
	if (old_ns_fd < 0) {
		perror("open current ns");
		return -1;
	}

	// 2. Open target namespace
	snprintf(ns_path, sizeof(ns_path), "/proc/%d/ns/mnt", pid);
	target_ns_fd = open(ns_path, O_RDONLY);
	if (target_ns_fd < 0) {
		perror("open target ns");
		close(old_ns_fd);
		return -1;
	}

	// 3. Enter target namespace
	if (setns(target_ns_fd, CLONE_NEWNS) < 0) {
		perror("setns");
		goto out;
	}

	// 4. Prepare path inside namespace
	char *path_copy = strdup(path);
	if (path_copy) {
		char *dir = dirname(path_copy);
		if (dir) {
			mkdir_p(dir, 0755);
		}
		free(path_copy);
	}

	// only replace a socket, never another file of the consumer
	struct stat st;
	if (!lstat(path, &st) && !S_ISSOCK(st.st_mode)) {
		err = PVX_ERR_NOT_SOCKET;
		goto out;
	}
	unlink(path);

	// 5. Create and bind socket
	fd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (fd < 0) {
		perror("socket");
		goto out;
	}

	evutil_make_socket_nonblocking(fd);

	memset(&sun, 0, sizeof(sun));
	sun.sun_family = AF_UNIX;
	strncpy(sun.sun_path, path, sizeof(sun.sun_path) - 1);

	if (bind(fd, (struct sockaddr *)&sun, sizeof(sun)) < 0) {
		perror("bind");
		close(fd);
		fd = -1;
		goto out;
	}

	// remembered so that only this socket file is ever removed
	if (!lstat(path, &st)) {
		link->socket_dev = st.st_dev;
		link->socket_ino = st.st_ino;
	}

	if (listen(fd, 10) < 0) {
		perror("listen");
		close(fd);
		fd = -1;
		goto out;
	}

	// 6. Make the socket world-connectable, like a real system bus socket.
	// Access control is enforced by the bus policy and the per-link role
	// masquerade (every connection through this socket is assigned the
	// link's role regardless of the in-container uid), so a daemon that
	// drops privileges (e.g. avahi -> uid 'avahi') must still be able to
	// connect. Without this it inherits restrictive perms and only root can.
	if (chmod(path, 0666) < 0)
		perror("chmod socket");

out:
	// 7. Always switch back to host namespace
	if (setns(old_ns_fd, CLONE_NEWNS) < 0) {
		perror("setns back");
		// This is fatal for the process if it fails
		exit(1);
	}

	if (old_ns_fd >= 0)
		close(old_ns_fd);
	if (target_ns_fd >= 0)
		close(target_ns_fd);

	return err ? err : fd;
}

// A socket stays in the namespace it was made in, so only socket() runs there
int pvx_helper_netns_socket(int pid, unsigned long long start, int family)
{
	char ns_path[64];
	int fd = -1;

	// pid 0 would mean the host
	if (pid <= 0 || !start)
		return -1;

	snprintf(ns_path, sizeof(ns_path), "/proc/%d/ns/net", pid);
	int ns = open(ns_path, O_RDONLY | O_CLOEXEC);
	if (ns < 0)
		return -1;

	// checked after the open, so the fd belongs to this process
	if (pvx_helper_pid_start(pid) != start)
		goto out;

	if (setns(ns, CLONE_NEWNET) < 0) {
		perror("setns net");
		goto out;
	}

	fd = socket(family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if (fd < 0)
		perror("socket");

	if (setns(g_host_netns, CLONE_NEWNET) < 0) {
		perror("setns net back");
		exit(1);
	}
out:
	close(ns);
	return fd;
}

int pvx_helper_inject_tcp_socket(struct pvx_link *link)
{
	int family = link->consumer_addr.ss_family;
	int on = 1;

	int fd = pvx_helper_netns_socket(link->consumer_pid,
					 link->consumer_start, family);
	if (fd < 0)
		return -1;

	// sessions of an earlier listener may still hold the port
	setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
	// accepted sockets inherit it: streamed answers are many small writes
	setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof(on));
	if (family == AF_INET6)
		setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &on, sizeof(on));

	if (bind(fd, (struct sockaddr *)&link->consumer_addr,
		 link->consumer_addr_len) < 0 ||
	    listen(fd, PVX_TCP_BACKLOG) < 0) {
		int err = errno;

		close(fd);
		errno = err;
		return err == EADDRINUSE || err == EADDRNOTAVAIL ?
			       PVX_ERR_ADDR :
			       -1;
	}

	return fd;
}

int pvx_helper_inject_devnode(const char *target_path, int consumer_pid,
			      const char *source_path, int provider_pid)
{
	struct stat st;
	char provider_root_path[PATH_MAX];
	int old_ns_fd = -1;
	int target_ns_fd = -1;
	int ret = -1;
	char ns_path[PATH_MAX];

	// 1. Get devnode info from provider namespace
	snprintf(provider_root_path, sizeof(provider_root_path),
		 "/proc/%d/root/%s", provider_pid,
		 source_path[0] == '/' ? source_path + 1 : source_path);

	xc_debug("pvx-helper: Statting provider node %s\n", provider_root_path);
	if (stat(provider_root_path, &st) < 0) {
		perror("stat provider devnode");
		return -1;
	}

	if (!S_ISCHR(st.st_mode) && !S_ISBLK(st.st_mode)) {
		fprintf(stderr, "Source %s is not a device node\n",
			provider_root_path);
		return -1;
	}
	xc_debug("pvx-helper: Found device 0x%lx (mode 0x%x)\n",
		 (unsigned long)st.st_rdev, st.st_mode);

	// 2. Save current namespace
	old_ns_fd = open("/proc/self/ns/mnt", O_RDONLY);
	if (old_ns_fd < 0) {
		perror("open current ns");
		return -1;
	}

	// 3. Open target namespace
	snprintf(ns_path, sizeof(ns_path), "/proc/%d/ns/mnt", consumer_pid);
	xc_debug("pvx-helper: Entering consumer namespace %s\n", ns_path);
	target_ns_fd = open(ns_path, O_RDONLY);
	if (target_ns_fd < 0) {
		perror("open target ns");
		close(old_ns_fd);
		return -1;
	}

	// 4. Enter target namespace
	if (setns(target_ns_fd, CLONE_NEWNS) < 0) {
		perror("setns");
		goto out;
	}

	// 5. Prepare path inside namespace
	char *path_copy = strdup(target_path);
	if (path_copy) {
		char *dir = dirname(path_copy);
		if (dir) {
			xc_debug("pvx-helper: Creating directory %s\n", dir);
			mkdir_p(dir, 0755);
		}
		free(path_copy);
	}

	xc_debug("pvx-helper: Mknod %s\n", target_path);
	unlink(target_path);

	// 6. Create devnode
	if (mknod(target_path, st.st_mode, st.st_rdev) < 0) {
		perror("mknod");
		goto out;
	}

	// 7. Set ownership (optional, but good for consistency)
	chown(target_path, st.st_uid, st.st_gid);
	chmod(target_path, st.st_mode & 0777);

	ret = 0;

out:
	// 8. Always switch back to host namespace
	if (setns(old_ns_fd, CLONE_NEWNS) < 0) {
		perror("setns back");
		exit(1);
	}

	if (old_ns_fd >= 0)
		close(old_ns_fd);
	if (target_ns_fd >= 0)
		close(target_ns_fd);

	return ret;
}
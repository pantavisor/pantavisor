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

#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "volumes_perms.h"

#define CHECK(expr)                                                            \
	do {                                                                   \
		if (!(expr)) {                                                 \
			fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, \
				__LINE__, #expr);                              \
			exit(1);                                               \
		}                                                              \
	} while (0)

void __log(char *module, int level, const char *fmt, ...)
{
	va_list args;

	(void)level;
	va_start(args, fmt);
	printf("[%s] ", module);
	vprintf(fmt, args);
	printf("\n");
	va_end(args);
}

static void test_parse_uid_gid(void)
{
	uid_t uid = 42;
	gid_t gid = 42;

	CHECK(pv_volume_perms_parse_uid("0", &uid) == 0);
	CHECK(uid == 0);
	CHECK(pv_volume_perms_parse_uid("10001", &uid) == 0);
	CHECK(uid == 10001);
	CHECK(pv_volume_perms_parse_uid("4294967294", &uid) == 0);
	CHECK(uid == (uid_t)4294967294U);

	uid = 99;
	CHECK(pv_volume_perms_parse_uid(NULL, &uid) < 0);
	CHECK(pv_volume_perms_parse_uid("10", NULL) < 0);
	CHECK(pv_volume_perms_parse_uid("", &uid) < 0);
	CHECK(pv_volume_perms_parse_uid("-1", &uid) < 0);
	CHECK(pv_volume_perms_parse_uid("+1", &uid) < 0);
	CHECK(pv_volume_perms_parse_uid(" 10", &uid) < 0);
	CHECK(pv_volume_perms_parse_uid("10 ", &uid) < 0);
	CHECK(pv_volume_perms_parse_uid("10.5", &uid) < 0);
	CHECK(pv_volume_perms_parse_uid("abc", &uid) < 0);
	CHECK(pv_volume_perms_parse_uid("4294967295", &uid) < 0);
	CHECK(pv_volume_perms_parse_uid("4294967296", &uid) < 0);
	CHECK(pv_volume_perms_parse_uid("99999999999999999999999", &uid) < 0);
	CHECK(uid == 99);

	CHECK(pv_volume_perms_parse_gid("0", &gid) == 0);
	CHECK(gid == 0);
	CHECK(pv_volume_perms_parse_gid("10001", &gid) == 0);
	CHECK(gid == 10001);
	CHECK(pv_volume_perms_parse_gid("4294967294", &gid) == 0);
	CHECK(gid == (gid_t)4294967294U);

	gid = 77;
	CHECK(pv_volume_perms_parse_gid(NULL, &gid) < 0);
	CHECK(pv_volume_perms_parse_gid("10", NULL) < 0);
	CHECK(pv_volume_perms_parse_gid("", &gid) < 0);
	CHECK(pv_volume_perms_parse_gid("-5", &gid) < 0);
	CHECK(pv_volume_perms_parse_gid("4294967295", &gid) < 0);
	CHECK(gid == 77);
}

static void test_parse_mode(void)
{
	mode_t mode = 0755;

	CHECK(pv_volume_perms_parse_mode("0", &mode) == 0);
	CHECK(mode == 0);
	CHECK(pv_volume_perms_parse_mode("0750", &mode) == 0);
	CHECK(mode == 0750);
	CHECK(pv_volume_perms_parse_mode("750", &mode) == 0);
	CHECK(mode == 0750);
	CHECK(pv_volume_perms_parse_mode("0755", &mode) == 0);
	CHECK(mode == 0755);
	CHECK(pv_volume_perms_parse_mode("1777", &mode) == 0);
	CHECK(mode == 01777);
	CHECK(pv_volume_perms_parse_mode("2750", &mode) == 0);
	CHECK(mode == 02750);
	CHECK(pv_volume_perms_parse_mode("07777", &mode) == 0);
	CHECK(mode == 07777);

	mode = 0755;
	CHECK(pv_volume_perms_parse_mode(NULL, &mode) < 0);
	CHECK(pv_volume_perms_parse_mode("0750", NULL) < 0);
	CHECK(pv_volume_perms_parse_mode("", &mode) < 0);
	CHECK(pv_volume_perms_parse_mode("-0750", &mode) < 0);
	CHECK(pv_volume_perms_parse_mode("+0750", &mode) < 0);
	CHECK(pv_volume_perms_parse_mode(" 0750", &mode) < 0);
	CHECK(pv_volume_perms_parse_mode("0750 ", &mode) < 0);
	CHECK(pv_volume_perms_parse_mode("0780", &mode) < 0);
	CHECK(pv_volume_perms_parse_mode("010000", &mode) < 0);
	CHECK(pv_volume_perms_parse_mode("77777", &mode) < 0);
	CHECK(pv_volume_perms_parse_mode("rwx", &mode) < 0);
	CHECK(pv_volume_perms_parse_mode("0x750", &mode) < 0);
	CHECK(mode == 0755);
}

static void test_any_and_ignored(void)
{
	struct pv_volume_perms p = { 0 };

	CHECK(!pv_volume_perms_any(NULL));
	CHECK(!pv_volume_perms_any(&p));

	p.has_uid = true;
	CHECK(pv_volume_perms_any(&p));
	p.has_uid = false;

	p.has_gid = true;
	CHECK(pv_volume_perms_any(&p));
	p.has_gid = false;

	p.has_mode = true;
	CHECK(pv_volume_perms_any(&p));

	CHECK(pv_volume_perms_name_ignored(NULL));
	CHECK(pv_volume_perms_name_ignored("lxc-overlay"));
	CHECK(pv_volume_perms_name_ignored("foo.bind"));
	CHECK(pv_volume_perms_name_ignored("foo.data"));
	CHECK(pv_volume_perms_name_ignored(".bind"));
	CHECK(pv_volume_perms_name_ignored(".data"));

	CHECK(!pv_volume_perms_name_ignored("data"));
	CHECK(!pv_volume_perms_name_ignored("docker--data"));
	CHECK(!pv_volume_perms_name_ignored("bind"));
	CHECK(!pv_volume_perms_name_ignored("my-lxc-overlay"));
	CHECK(!pv_volume_perms_name_ignored("foo.bind2"));
	CHECK(!pv_volume_perms_name_ignored("foo.data.bak"));
}

static void test_tmpfs_opts(void)
{
	struct pv_volume_perms p = { 0 };
	char buf[128];

	CHECK(pv_volume_perms_tmpfs_opts(NULL, buf, sizeof(buf)) < 0);
	CHECK(pv_volume_perms_tmpfs_opts(&p, NULL, sizeof(buf)) < 0);
	CHECK(pv_volume_perms_tmpfs_opts(&p, buf, 0) < 0);

	CHECK(pv_volume_perms_tmpfs_opts(&p, buf, sizeof(buf)) == 0);
	CHECK(strcmp(buf, "") == 0);

	p.has_uid = true;
	p.uid = 10001;
	CHECK(pv_volume_perms_tmpfs_opts(&p, buf, sizeof(buf)) > 0);
	CHECK(strcmp(buf, "uid=10001") == 0);

	p.has_gid = true;
	p.gid = 10002;
	CHECK(pv_volume_perms_tmpfs_opts(&p, buf, sizeof(buf)) > 0);
	CHECK(strcmp(buf, "uid=10001,gid=10002") == 0);

	p.has_mode = true;
	p.mode = 0750;
	CHECK(pv_volume_perms_tmpfs_opts(&p, buf, sizeof(buf)) > 0);
	CHECK(strcmp(buf, "uid=10001,gid=10002,mode=0750") == 0);

	/* truncation must fail */
	CHECK(pv_volume_perms_tmpfs_opts(&p, buf, 10) < 0);

	/* mode only, including 0 and sticky bit */
	memset(&p, 0, sizeof(p));
	p.has_mode = true;
	p.mode = 0;
	CHECK(pv_volume_perms_tmpfs_opts(&p, buf, sizeof(buf)) > 0);
	CHECK(strcmp(buf, "mode=0000") == 0);

	p.mode = 01777;
	CHECK(pv_volume_perms_tmpfs_opts(&p, buf, sizeof(buf)) > 0);
	CHECK(strcmp(buf, "mode=1777") == 0);

	p.mode = 010000;
	CHECK(pv_volume_perms_tmpfs_opts(&p, buf, sizeof(buf)) < 0);
}

static void test_apply_dir(void)
{
	char tmpl[] = "/tmp/pv-vol-perms-XXXXXX";
	char *dir = mkdtemp(tmpl);
	char child[256];
	char linkpath[256];
	struct stat st;
	struct pv_volume_perms p = { 0 };
	int fd;

	CHECK(dir != NULL);
	CHECK(chmod(dir, 0755) == 0);

	/* Create a child file to prove apply does not recurse */
	CHECK(snprintf(child, sizeof(child), "%s/child", dir) <
	      (int)sizeof(child));
	fd = open(child, O_CREAT | O_WRONLY | O_TRUNC, 0644);
	CHECK(fd >= 0);
	CHECK(fchmod(fd, 0644) == 0);
	(void)close(fd);

	/* Empty perms is a no-op */
	CHECK(pv_volume_perms_apply(dir, &p) == 0);
	CHECK(stat(dir, &st) == 0);
	CHECK((st.st_mode & 07777) == 0755);

	/* Apply mode 0750 */
	p.has_mode = true;
	p.mode = 0750;
	CHECK(pv_volume_perms_apply(dir, &p) == 0);
	CHECK(stat(dir, &st) == 0);
	CHECK((st.st_mode & 07777) == 0750);
	CHECK(stat(child, &st) == 0);
	CHECK((st.st_mode & 07777) == 0644);

	/* Re-apply mode 0700 on existing directory */
	p.mode = 0700;
	CHECK(pv_volume_perms_apply(dir, &p) == 0);
	CHECK(stat(dir, &st) == 0);
	CHECK((st.st_mode & 07777) == 0700);

	/* Test fchown: arbitrary uid/gid if root, current euid/egid otherwise */
	if (geteuid() == 0) {
		p.has_uid = true;
		p.uid = 10001;
		p.has_gid = true;
		p.gid = 10002;
		p.has_mode = true;
		p.mode = 0750;
		CHECK(pv_volume_perms_apply(dir, &p) == 0);
		CHECK(stat(dir, &st) == 0);
		CHECK(st.st_uid == 10001);
		CHECK(st.st_gid == 10002);
		CHECK((st.st_mode & 07777) == 0750);
	} else {
		printf("not root: testing fchown with current uid/gid and skipping non-root uid change\n");
		p.has_uid = true;
		p.uid = geteuid();
		p.has_gid = true;
		p.gid = getegid();
		p.has_mode = true;
		p.mode = 0750;
		CHECK(pv_volume_perms_apply(dir, &p) == 0);
		CHECK(stat(dir, &st) == 0);
		CHECK(st.st_uid == geteuid());
		CHECK(st.st_gid == getegid());
		CHECK((st.st_mode & 07777) == 0750);
	}

	/* Symlink must be rejected (O_NOFOLLOW|O_DIRECTORY -> ELOOP or ENOTDIR) and target untouched */
	CHECK(snprintf(linkpath, sizeof(linkpath), "%s.link", dir) <
	      (int)sizeof(linkpath));
	CHECK(symlink(dir, linkpath) == 0);
	memset(&p, 0, sizeof(p));
	p.has_mode = true;
	p.mode = 0777;
	CHECK(pv_volume_perms_apply(linkpath, &p) < 0);
	CHECK(errno == ELOOP || errno == ENOTDIR);
	CHECK(stat(dir, &st) == 0);
	CHECK((st.st_mode & 07777) == 0750);

	/* Regular file must be rejected (O_DIRECTORY) */
	CHECK(pv_volume_perms_apply(child, &p) < 0);
	CHECK(errno == ENOTDIR);

	/* NULL arguments must fail */
	CHECK(pv_volume_perms_apply(NULL, &p) < 0);
	CHECK(pv_volume_perms_apply(dir, NULL) < 0);

	CHECK(unlink(linkpath) == 0);
	CHECK(unlink(child) == 0);
	CHECK(rmdir(dir) == 0);
}

int main(void)
{
	test_parse_uid_gid();
	test_parse_mode();
	test_any_and_ignored();
	test_tmpfs_opts();
	test_apply_dir();
	printf("volumes_perms tests passed\n");
	return 0;
}

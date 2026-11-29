#include "fs.h"

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

// stubs for what tsh.c (linked in by fs.c) calls
void __log(char *module, int level, const char *fmt, ...)
{
}

int pv_logserver_subscribe_fd(int fd, const char *platform, const char *src,
			      int level)
{
	return 0;
}

static void write_file(const char *path, const char *data)
{
	FILE *f = fopen(path, "w");
	assert(f);
	fputs(data, f);
	fclose(f);
}

static int same_file(const char *a, const char *b)
{
	struct stat sa, sb;
	return !stat(a, &sa) && !stat(b, &sb) && sa.st_dev == sb.st_dev &&
	       sa.st_ino == sb.st_ino;
}

int main(void)
{
	char dir[] = "/tmp/pv-fs-test-XXXXXX";
	char obj1[256], obj2[256], dst[256], tmp[300];

	assert(mkdtemp(dir));
	snprintf(obj1, sizeof(obj1), "%s/obj1", dir);
	snprintf(obj2, sizeof(obj2), "%s/obj2", dir);
	snprintf(dst, sizeof(dst), "%s/dst", dir);
	write_file(obj1, "one");
	write_file(obj2, "two");

	// missing destination
	assert(pv_fs_link_replace(obj1, dst) == 0);
	assert(same_file(obj1, dst));

	// already the same file
	assert(pv_fs_link_replace(obj1, dst) == 0);
	assert(same_file(obj1, dst));

	// destination linked to a different object
	assert(pv_fs_link_replace(obj2, dst) == 1);
	assert(same_file(obj2, dst));
	assert(!same_file(obj1, dst));

	// destination is a regular file with other content
	unlink(dst);
	write_file(dst, "stale");
	assert(pv_fs_link_replace(obj1, dst) == 1);
	assert(same_file(obj1, dst));

	// no temporary name left behind
	snprintf(tmp, sizeof(tmp), "%s.link-%d", dst, getpid());
	assert(access(tmp, F_OK) != 0);

	// missing source leaves the destination alone
	snprintf(tmp, sizeof(tmp), "%s/nothing", dir);
	assert(pv_fs_link_replace(tmp, dst) == -1);
	assert(same_file(obj1, dst));

	snprintf(tmp, sizeof(tmp), "rm -rf %s", dir);
	assert(system(tmp) == 0);
	printf("ok\n");
	return 0;
}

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
#ifndef PVX_NAMES_H
#define PVX_NAMES_H

#include <stdbool.h>
#include <string.h>

// Shared by pantavisor and pv-xconnect
#define PVX_SERVICES_DIR "/run/pv/services"
#define PVX_SERVICE_NAME_MAX 64

// The name becomes a file name inside another container
static inline bool pvx_service_name_is_plain(const char *name)
{
	size_t len = name ? strlen(name) : 0;

	return len > 0 && len <= PVX_SERVICE_NAME_MAX && name[0] != '.' &&
	       strspn(name, "abcdefghijklmnopqrstuvwxyz"
			    "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
			    "0123456789._-") == len;
}

// What a "target" or "socket" value names
enum pvx_addr_form { PVX_ADDR_PATH, PVX_ADDR_TCP, PVX_ADDR_UNKNOWN };

#define PVX_TCP_PREFIX "tcp:"

static inline enum pvx_addr_form pvx_addr_form(const char *value)
{
	if (!strncmp(value, PVX_TCP_PREFIX, strlen(PVX_TCP_PREFIX)))
		return PVX_ADDR_TCP;
	// "null" is what an entry without a target gets, it stays a path
	if (value[0] == '/' || !strcmp(value, "null"))
		return PVX_ADDR_PATH;
	return PVX_ADDR_UNKNOWN;
}

// Writes path with "//" and "/./" collapsed. False if it has a ".." part
static inline bool pvx_path_normalize(const char *path, char *out, size_t size)
{
	size_t n = 0;

	while (*path) {
		size_t len;

		while (*path == '/')
			path++;
		len = strcspn(path, "/");
		if (len == 2 && !strncmp(path, "..", 2))
			return false;
		if (len && !(len == 1 && *path == '.')) {
			if (n + len + 2 > size)
				return false;
			out[n++] = '/';
			memcpy(out + n, path, len);
			n += len;
		}
		path += len;
	}
	if (n >= size)
		return false;
	out[n] = '\0';

	return true;
}

#endif

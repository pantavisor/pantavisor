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

#include <string.h>
#include <stdlib.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdio.h>
#include <errno.h>

#include <sys/stat.h>
#include <mntent.h>
#include <sys/statvfs.h>

#include <linux/limits.h>

#include "config.h"
#include "init.h"
#include "config_parser.h"
#include "bootloader.h"
#include "loop.h"
#include "log.h"
#include "state.h"
#include "storage.h"
#include "paths.h"
#include "pantavisor.h"
#include "parser/parser.h"
#include "utils/fs.h"
#include "utils/str.h"
#include "utils/math.h"
#include "utils/json.h"
#include "utils/timer.h"

#define MODULE_NAME "config"
#define pv_log(level, msg, ...)                                                \
	vlog(MODULE_NAME, level, "(%s:%d) " msg, __FUNCTION__, __LINE__,       \
	     ##__VA_ARGS__)
#include "log.h"

typedef enum {
	BOOL,
	BOOTLOADER,
	CGROUP_VER,
	DURATION,
	DURATION_OFF,
	INIT_MODE,
	INT,
	LOG_SERVER_OUTPUT_UPDATE_MASK,
	PWR_MODE,
	SB_MODE,
	STR,
	TIMER_TYPE,
	WDT_MODE
} type_t;

typedef enum {
	DEFAULT = 0,
	ARGS = 1 << 0,
	PV_CONF = 1 << 1,
	PH_CONF = 1 << 2,
	PH_CLIENT = 1 << 3,
	POLICY = 1 << 4,
	OEM = 1 << 5,
	PV_CMDLINE = 1 << 6,
	PH_CMDLINE = 1 << 7,
	ENV = 1 << 8,
	META = 1 << 9,
	CMD = 1 << 10
} level_t;

#define PV PV_CONF | POLICY | PV_CMDLINE | ENV
#define PH PH_CONF | POLICY | PH_CMDLINE | ENV
#define RUN META | CMD

#define LEVEL_SYSCTL PV | OEM

// default list
#define BOOTLOADER_A_PART_DEF "fitA"
#define BOOTLOADER_A_MOUNT_POINT_DEF "/run/pantavisor/esp_a"
#define BOOTLOADER_B_PART_DEF "fitB"
#define BOOTLOADER_B_MOUNT_POINT_DEF "/run/pantavisor/esp_b"
#define CACHE_DEVMETADIR_DEF "/storage/cache/devmeta"
#define CACHE_USRMETADIR_DEF "/storage/cache/meta"
#define CREDS_HOST_DEF "api.pantahub.com"
#define CREDS_TYPE_DEF "builtin"
#define DISK_EXPORTSDIR_DEF "/exports"
#define DISK_VOLDIR_DEF "/volumes"
#define DISK_WRITABLEDIR_DEF "/writable"
#define DROPBEAR_CACHE_DIR_DEF "/storage/cache/dropbear"
#define LIBTHTTP_CERTSDIR_DEF "/certs"
#define LIBTHTTP_DENYLIST_DEF "/etc/thttp/denylist"
#define LOG_DIR_DEF "/storage/logs/"
#define LOG_SERVER_OUTPUTS_DEF "filetree"
#define NET_BRADDRESS4_DEF "10.0.3.1"
#define NET_BRDEV_DEF "lxcbr0"
#define NET_BRMASK4_DEF "255.255.255.0"
#define POWER_SYSFS_DIR_DEF "/sys/power"
#define SECUREBOOT_OEM_TRUSTSTORE_DEF PVS_CERT_DEFAULT_OEM_STORE
#define SECUREBOOT_TRUSTSTORE_DEF PVS_CERT_DEFAULT_STORE
#define SYSTEM_CONFDIR_DEF "/configs"
#define SYSTEM_ETCDIR_DEF "/etc"
#define SYSTEM_ETCPANTAVISORDIR_DEF "/etc/pantavisor"
#define SYSTEM_LIBDIR_DEF "/lib"
#define SYSTEM_MEDIADIR_DEF "/media"
#define SYSTEM_RUNDIR_DEF "/pv"
#define SYSTEM_DISKSDIR_DEF "/run/pantavisor/disks"
#define SYSTEM_LXCDIR_DEF "/run/pantavisor/lxc"
#define SYSTEM_USRDIR_DEF "/usr"

struct pv_config_entry {
	type_t type;
	const char *key;
	level_t allowed;
	level_t modified;
	bool secret;
	struct {
		bool b;
		int i;
		char *s;
	} value;
	// pre-metadata snapshot, restored when usermeta key is removed
	bool meta_saved;
	level_t base_modified;
	struct {
		bool b;
		int i;
		char *s;
	} base_value;
};

// configuration lookup table
static struct pv_config_entry entries[] = {
	{ STR, "PH_CREDS_HOST", PH | OEM, 0, false, .value.s = CREDS_HOST_DEF },
	{ STR, "PH_CREDS_ID", PH | OEM, 0, false, .value.s = NULL },
	{ INT, "PH_CREDS_PORT", PH | OEM, 0, false, .value.i = 443 },
	{ STR, "PH_CREDS_PROXY_HOST", PH | OEM, 0, false, .value.s = NULL },
	{ INT, "PH_CREDS_PROXY_NOPROXYCONNECT", PH | OEM, 0, false,
	  .value.i = 0 },
	{ INT, "PH_CREDS_PROXY_PORT", PH | OEM, 0, false, .value.i = 3218 },
	{ STR, "PH_CREDS_PRN", PH | OEM, 0, false, .value.s = NULL },
	{ STR, "PH_CREDS_SECRET", PH | OEM, 0, true, .value.s = NULL },
	{ STR, "PH_CREDS_TYPE", PH | OEM, 0, false, .value.s = CREDS_TYPE_DEF },
	{ STR, "PH_FACTORY_AUTOTOK", PH | OEM, 0, true, .value.s = NULL },
	{ INT, "PH_LIBEVENT_HTTP_TIMEOUT", PH | OEM, 0, false, .value.i = 60 },
	{ INT, "PH_LIBEVENT_HTTP_RETRIES", PH | OEM | RUN, 0, false,
	  .value.i = 1 },
	{ DURATION_OFF, "PH_LOG_SUMMARY_INTERVAL", PH | OEM | RUN, 0, false,
	  .value.i = 60 },
	{ DURATION, "PH_METADATA_DEVMETA_HEARTBEAT", PH | OEM | RUN, 0, false,
	  .value.i = 60 },
	{ INT, "PH_METADATA_DEVMETA_INTERVAL", PH | OEM | RUN, 0, false,
	  .value.i = 10 },
	{ INT, "PH_METADATA_DEVMETA_THRESHOLD", PH | OEM | RUN, 0, false,
	  .value.i = 1 },
	{ INT, "PH_METADATA_USRMETA_INTERVAL", PH | OEM, 0, false,
	  .value.i = 5 },
	{ INT, "PH_ONLINE_REQUEST_THRESHOLD", PH | OEM | RUN, 0, false,
	  .value.i = 0 },
	{ INT, "PH_UPDATER_DOWNLOAD_RATE_LIMIT", PH | OEM, 0, false,
	  .value.i = 0 },
	{ INT, "PH_UPDATER_INTERVAL", PH | OEM, 0, false, .value.i = 5 },
	{ INT, "PH_UPDATER_NETWORK_TIMEOUT", PH | OEM, 0, false,
	  .value.i = 120 },
	{ INT, "PH_UPDATER_TRANSFER_MAX_COUNT", PH | OEM, 0, false,
	  .value.i = 5 },
	{ STR, "PV_BOOTLOADER_FITCONFIG", PV, 0, false, .value.s = NULL },
	{ STR, "PV_BOOTLOADER_MTD_ENV", PV, 0, false, .value.s = NULL },
	{ BOOL, "PV_BOOTLOADER_MTD_ONLY", PV, 0, false, .value.b = false },
	{ STR, "PV_BOOTLOADER_TRYING_ENV", PV, 0, false, .value.s = NULL },
	{ BOOTLOADER, "PV_BOOTLOADER_TYPE", PV, 0, false,
	  .value.i = BL_UBOOT_PLAIN },
	{ STR, "PV_BOOTLOADER_A_MOUNT_POINT", PV, 0, false,
	  .value.s = BOOTLOADER_A_MOUNT_POINT_DEF },
	{ STR, "PV_BOOTLOADER_A_PART_NAME", PV, 0, false,
	  .value.s = BOOTLOADER_A_PART_DEF },
	{ STR, "PV_BOOTLOADER_B_MOUNT_POINT", PV, 0, false,
	  .value.s = BOOTLOADER_B_MOUNT_POINT_DEF },
	{ STR, "PV_BOOTLOADER_B_PART_NAME", PV, 0, false,
	  .value.s = BOOTLOADER_B_PART_DEF },
	{ STR, "PV_BOOTLOADER_UBOOTAB_ENV_NAME", PV, 0, false,
	  .value.s = NULL },
	{ STR, "PV_BOOTLOADER_UBOOTAB_ENV_BAK_NAME", PV, 0, false,
	  .value.s = NULL },
	{ INT, "PV_BOOTLOADER_UBOOTAB_ENV_OFFSET", PV, 0, false, .value.i = 0 },
	{ INT, "PV_BOOTLOADER_UBOOTAB_ENV_SIZE", PV, 0, false, .value.i = 0 },
	{ STR, "PV_CACHE_DEVMETADIR", PV, 0, false,
	  .value.s = CACHE_DEVMETADIR_DEF },
	{ STR, "PV_CACHE_USRMETADIR", PV, 0, false,
	  .value.s = CACHE_USRMETADIR_DEF },
	{ BOOL, "PV_CONTROL_REMOTE", PV | OEM, 0, false, .value.b = true },
	{ BOOL, "PV_CONTROL_REMOTE_ALWAYS", PV | OEM, 0, false,
	  .value.b = false },
	{ BOOL, "PV_DEBUG_SHELL", PV, 0, false, .value.b = true },
	{ BOOL, "PV_DEBUG_SHELL_AUTOLOGIN", PV, 0, false, .value.b = false },
	{ INT, "PV_DEBUG_SHELL_TIMEOUT", PV, 0, false, .value.i = 60 },
	{ BOOL, "PV_DEBUG_SSH", PV | OEM | RUN, 0, false, .value.b = true },
	{ STR, "PV_DEBUG_SSH_AUTHORIZED_KEYS", PV | OEM, 0, false,
	  .value.s = NULL },
	{ BOOL, "PV_DEVMODE_ALLOWED", PV_CONF | OEM, 0, false,
	  .value.b = false },
	{ STR, "PV_DISK_EXPORTSDIR", PV, 0, false,
	  .value.s = DISK_EXPORTSDIR_DEF },
	{ STR, "PV_DISK_VOLDIR", PV, 0, false, .value.s = DISK_VOLDIR_DEF },
	{ STR, "PV_DISK_WRITABLEDIR", PV, 0, false,
	  .value.s = DISK_WRITABLEDIR_DEF },
	{ STR, "PV_DROPBEAR_CACHE_DIR", PV, 0, false,
	  .value.s = DROPBEAR_CACHE_DIR_DEF },
	{ BOOL, "PV_LIBEVENT_DEBUG_MODE", PV | OEM, 0, false,
	  .value.b = false },
	{ STR, "PV_LIBTHTTP_CERTSDIR", PV, 0, false,
	  .value.s = LIBTHTTP_CERTSDIR_DEF },
	{ STR, "PV_LIBTHTTP_DENYLIST", PV | OEM, 0, false,
	  .value.s = LIBTHTTP_DENYLIST_DEF },
	{ INT, "PV_LIBTHTTP_LOG_LEVEL", PV | OEM | RUN, 0, false,
	  .value.i = 3 },
	{ BOOL, "PV_LOG_AUTO_DEVLOG", PV | OEM, 0, false, .value.b = true },
	{ BOOL, "PV_LOG_CAPTURE", PV | OEM, 0, false, .value.b = true },
	{ BOOL, "PV_LOG_CAPTURE_DMESG", PV | OEM, 0, false, .value.b = true },
	{ BOOL, "PV_LOG_CONSOLE_ALERTS", PV | OEM | RUN, 0, false,
	  .value.b = true },
	{ INT, "PV_LOG_BUF_NITEMS", PV | OEM, 0, false, .value.i = 128 },
	{ STR, "PV_LOG_DIR", PV, 0, false, .value.s = LOG_DIR_DEF },
	{ STR, "PV_LOG_DIR_MAXSIZE", PV | OEM, 0, false, .value.s = "0" },
	{ STR, "PV_LOG_FILETREE_TIMESTAMP_FORMAT", PV | OEM | RUN, 0, false,
	  .value.s = NULL },
	{ DURATION_OFF, "PV_LOG_HEARTBEAT_INTERVAL", PV | OEM | RUN, 0, false,
	  .value.i = 600 },
	{ INT, "PV_LOG_HYSTERESIS_FACTOR", PV | OEM, 0, false, .value.i = 4 },
	{ INT, "PV_LOG_LEVEL", PV | OEM | RUN, 0, false, .value.i = 0 },
	{ BOOL, "PV_LOG_LOGGERS", PV | OEM, 0, false, .value.b = true },
	{ BOOL, "PV_LOG_PUSH", PV | OEM | RUN, 0, false, .value.b = true },
	{ INT, "PV_LOG_ROTATE_FACTOR", PV | OEM, 0, false, .value.i = 5 },
	{ LOG_SERVER_OUTPUT_UPDATE_MASK, "PV_LOG_SERVER_OUTPUTS",
	  PV | OEM | RUN, 0, false,
	  .value.i = LOG_SERVER_OUTPUT_FILE_TREE | LOG_SERVER_OUTPUT_UPDATE },
	{ STR, "PV_LOG_SINGLEFILE_TIMESTAMP_FORMAT", PV | OEM | RUN, 0, false,
	  .value.s = NULL },
	{ STR, "PV_LOG_STDOUT_TIMESTAMP_FORMAT", PV | OEM | RUN, 0, false,
	  .value.s = NULL },
	{ STR, "PV_LOG_SYNC", PV | OEM, 0, false, .value.s = "smart" },
	{ INT, "PV_LOG_SYNC_BOOT_WINDOW", PV | OEM, 0, false, .value.i = 120 },
	{ TIMER_TYPE, "PV_LOG_TIMESTAMP", PV | OEM | RUN, 0, false,
	  .value.i = RELATIV_TIMER },
	{ INT, "PV_LOOP_INDEX_BASE", PV, 0, false, .value.i = -1 },
	{ INT, "PV_LXC_LOG_LEVEL", PV | OEM, 0, false, .value.i = 2 },
	{ STR, "PV_NET_BRADDRESS4", PV | OEM, 0, false,
	  .value.s = NET_BRADDRESS4_DEF },
	{ STR, "PV_NET_BRDEV", PV | OEM, 0, false, .value.s = NET_BRDEV_DEF },
	{ STR, "PV_NET_BRMASK4", PV | OEM, 0, false,
	  .value.s = NET_BRMASK4_DEF },
	{ STR, "PV_OEM_NAME", PV, 0, false, .value.s = NULL },
	{ STR, "PV_POLICY", PV, 0, false, .value.s = NULL },
	{ PWR_MODE, "PV_POWER_MODE", PV | OEM, 0, false, .value.i = PWR_LOCKS },
	{ BOOL, "PV_POWER_DEVMETA_EAGER_PUSH", PV | OEM | RUN, 0, false,
	  .value.b = false },
	{ DURATION, "PV_POWER_WAKE_INTERVAL", PV | OEM, 0, false,
	  .value.i = 3600 },
	{ DURATION, "PV_POWER_WAKE_RUN_WINDOW", PV | OEM | RUN, 0, false,
	  .value.i = 0 },
	{ DURATION, "PV_POWER_AUTOSLEEP_SETTLE", PV | OEM | RUN, 0, false,
	  .value.i = 90 },
	{ DURATION, "PV_POWER_WAKE_MIN_AWAKE", PV | OEM | RUN, 0, false,
	  .value.i = 10 },
	{ DURATION, "PV_POWER_WAKE_MAX_AWAKE", PV | OEM | RUN, 0, false,
	  .value.i = 60 },
	{ DURATION, "PV_POWER_DEVMETA_MAX_HELD", PV | OEM | RUN, 0, false,
	  .value.i = 300 },
	{ STR, "PV_POWER_SYSFS_DIR", PV | OEM, 0, false,
	  .value.s = POWER_SYSFS_DIR_DEF },
	{ INT, "PV_REVISION_RETRIES", PV | OEM, 0, false, .value.i = 10 },
	{ BOOL, "PV_SECUREBOOT_CHECKSUM", PV, 0, false, .value.b = true },
	{ BOOL, "PV_SECUREBOOT_HANDLERS", PV, 0, false, .value.b = true },
	{ SB_MODE, "PV_SECUREBOOT_MODE", PV, 0, false, .value.i = SB_LENIENT },
	{ STR, "PV_SECUREBOOT_OEM_TRUSTSTORE", PV, 0, false,
	  .value.s = SECUREBOOT_OEM_TRUSTSTORE_DEF },
	{ STR, "PV_SECUREBOOT_TRUSTSTORE", PV, 0, false,
	  .value.s = SECUREBOOT_TRUSTSTORE_DEF },
	{ STR, "PV_STORAGE_DEVICE", PV, 0, false, .value.s = NULL },
	{ STR, "PV_STORAGE_FSTYPE", PV, 0, false, .value.s = NULL },
	{ BOOL, "PV_STORAGE_GC_KEEP_FACTORY", PV | OEM | RUN, 0, false,
	  .value.b = false },
	{ INT, "PV_STORAGE_GC_RESERVED", PV | OEM, 0, false, .value.i = 5 },
	{ INT, "PV_STORAGE_GC_THRESHOLD_DEFERTIME", PV | OEM, 0, false,
	  .value.i = 600 },
	{ INT, "PV_STORAGE_GC_THRESHOLD", PV | OEM, 0, false, .value.i = 0 },
	{ STR, "PV_STORAGE_LOGTEMPSIZE", PV, 0, false, .value.s = NULL },
	{ STR, "PV_STORAGE_MNTPOINT", PV, 0, false, .value.s = NULL },
	{ STR, "PV_STORAGE_MNTTYPE", PV, 0, false, .value.s = NULL },
	{ BOOL, "PV_STORAGE_FIRMWARE_VOL", PV, 0, false, .value.b = false },
	{ BOOL, "PV_STORAGE_PHCONFIG_VOL", PV, 0, false, .value.b = false },
	{ INT, "PV_STORAGE_WAIT", PV, 0, false, .value.i = 5 },
	{ STR, "PV_SYSTEM_APPARMOR_PROFILES", PV, 0, false, .value.s = NULL },
	{ CGROUP_VER, "PV_SYSTEM_CGROUP_VERSION", PV, 0, false,
	  .value.i = CGV_DEFAULT },
	{ STR, "PV_SYSTEM_CONFDIR", PV, 0, false,
	  .value.s = SYSTEM_CONFDIR_DEF },
	{ BOOL, "PV_SYSTEM_DRIVERS_LOAD_EARLY_AUTO", PV, 0, false,
	  .value.b = false },
	{ STR, "PV_SYSTEM_ETCDIR", PV, 0, false, .value.s = SYSTEM_ETCDIR_DEF },
	{ STR, "PV_SYSTEM_ETCPANTAVISORDIR", PV, 0, false,
	  .value.s = SYSTEM_ETCPANTAVISORDIR_DEF },
	{ INIT_MODE, "PV_SYSTEM_INIT_MODE", PV, 0, false,
	  .value.i = IM_EMBEDDED },
	{ STR, "PV_SYSTEM_LIBDIR", PV, 0, false, .value.s = SYSTEM_LIBDIR_DEF },
	{ STR, "PV_SYSTEM_LXCDIR", PV, 0, false, .value.s = SYSTEM_LXCDIR_DEF },
	{ STR, "PV_SYSTEM_MEDIADIR", PV, 0, false,
	  .value.s = SYSTEM_MEDIADIR_DEF },
	{ BOOL, "PV_SYSTEM_MOUNT_SECURITYFS", PV, 0, false, .value.b = false },
	{ STR, "PV_SYSTEM_RUNDIR", PV, 0, false, .value.s = SYSTEM_RUNDIR_DEF },
	{ STR, "PV_SYSTEM_DISKSDIR", PV, 0, false,
	  .value.s = SYSTEM_DISKSDIR_DEF },
	{ STR, "PV_SYSTEM_USRDIR", PV, 0, false, .value.s = SYSTEM_USRDIR_DEF },
	{ INT, "PV_UPDATER_COMMIT_DELAY", PV | OEM, 0, false, .value.i = 25 },
	{ INT, "PV_UPDATER_GOALS_TIMEOUT", PV | OEM, 0, false, .value.i = 120 },
	{ BOOL, "PV_UPDATER_USE_TMP_OBJECTS", PV | OEM, 0, .value.b = false },
	{ STR, "PV_VOLMOUNT_DM_EXTRA_ARGS", PV | OEM, 0, false,
	  .value.s = NULL },
	{ WDT_MODE, "PV_WDT_MODE", PV, 0, false, .value.i = WDT_SHUTDOWN },
	{ INT, "PV_WDT_TIMEOUT", PV, 0, false, .value.i = 15 },
	{ BOOL, "PV_XCONNECT_DBUS_SYSTEMBUS_ENABLED", PV | OEM, 0, false,
	  .value.b = true }
};

struct pv_config_alias {
	char *alias;
	char *key;
};

static struct pv_config_alias aliases[] = {
	// frozen: keys that predate the env-var scheme only; never add new entries here
	{ "creds.host", "PH_CREDS_HOST" },
	{ "creds.id", "PH_CREDS_ID" },
	{ "creds.port", "PH_CREDS_PORT" },
	{ "creds.proxy.host", "PH_CREDS_PROXY_HOST" },
	{ "creds.proxy.noproxyconnect", "PH_CREDS_PROXY_NOPROXYCONNECT" },
	{ "creds.proxy.port", "PH_CREDS_PROXY_PORT" },
	{ "creds.prn", "PH_CREDS_PRN" },
	{ "creds.secret", "PH_CREDS_SECRET" },
	{ "creds.type", "PH_CREDS_TYPE" },
	{ "factory.autotok", "PH_FACTORY_AUTOTOK" },
	{ "metadata.devmeta.heartbeat", "PH_METADATA_DEVMETA_HEARTBEAT" },
	{ "metadata.devmeta.interval", "PH_METADATA_DEVMETA_INTERVAL" },
	{ "metadata.devmeta.threshold", "PH_METADATA_DEVMETA_THRESHOLD" },
	{ "metadata.usrmeta.interval", "PH_METADATA_USRMETA_INTERVAL" },
	{ "updater.interval", "PH_UPDATER_INTERVAL" },
	{ "updater.network_timeout", "PH_UPDATER_NETWORK_TIMEOUT" },
	{ "bootloader.fitconfig", "PV_BOOTLOADER_FITCONFIG" },
	{ "bootloader.mtd_env", "PV_BOOTLOADER_MTD_ENV" },
	{ "bootloader.mtd_only", "PV_BOOTLOADER_MTD_ONLY" },
	{ "bootloader.type", "PV_BOOTLOADER_TYPE" },
	{ "cache.devmetadir", "PV_CACHE_DEVMETADIR" },
	{ "cache.usrmetadir", "PV_CACHE_USRMETADIR" },
	{ "control.remote", "PV_CONTROL_REMOTE" },
	{ "control.remote.always", "PV_CONTROL_REMOTE_ALWAYS" },
	{ "debug.shell", "PV_DEBUG_SHELL" },
	{ "debug.shell.autologin", "PV_DEBUG_SHELL_AUTOLOGIN" },
	{ "debug.ssh", "PV_DEBUG_SSH" },
	{ "debug.ssh_authorized_keys", "PV_DEBUG_SSH_AUTHORIZED_KEYS" },
	{ "disk.exportsdir", "PV_DISK_EXPORTSDIR" },
	{ "disk.voldir", "PV_DISK_VOLDIR" },
	{ "disk.writabledir", "PV_DISK_WRITABLEDIR" },
	{ "dropbear.cache.dir", "PV_DROPBEAR_CACHE_DIR" },
	{ "libthttp.certdir", "PV_LIBTHTTP_CERTSDIR" },
	{ "libthttp.log.level", "PV_LIBTHTTP_LOG_LEVEL" },
	{ "log.capture", "PV_LOG_CAPTURE" },
	{ "log.capture.dmesg", "PV_LOG_CAPTURE_DMESG" },
	{ "log.buf_nitems", "PV_LOG_BUF_NITEMS" },
	{ "log.dir", "PV_LOG_DIR" },
	{ "log.filetree.timestamp.format", "PV_LOG_FILETREE_TIMESTAMP_FORMAT" },
	{ "log.level", "PV_LOG_LEVEL" },
	{ "log.loggers", "PV_LOG_LOGGERS" },
	{ "log.push", "PV_LOG_PUSH" },
	{ "log.server.outputs", "PV_LOG_SERVER_OUTPUTS" },
	{ "log.singlefile.timestamp.format",
	  "PV_LOG_SINGLEFILE_TIMESTAMP_FORMAT" },
	{ "log.stdout.timestamp.format", "PV_LOG_STDOUT_TIMESTAMP_FORMAT" },
	{ "lxc.log.level", "PV_LXC_LOG_LEVEL" },
	{ "net.braddress4", "PV_NET_BRADDRESS4" },
	{ "net.brdev", "PV_NET_BRDEV" },
	{ "net.brmask4", "PV_NET_BRMASK4" },
	{ "policy", "PV_POLICY" },
	{ "revision.retries", "PV_REVISION_RETRIES" },
	{ "secureboot.checksum", "PV_SECUREBOOT_CHECKSUM" },
	{ "secureboot.handlers", "PV_SECUREBOOT_HANDLERS" },
	{ "secureboot.mode", "PV_SECUREBOOT_MODE" },
	{ "secureboot.truststore", "PV_SECUREBOOT_TRUSTSTORE" },
	{ "storage.device", "PV_STORAGE_DEVICE" },
	{ "storage.fstype", "PV_STORAGE_FSTYPE" },
	{ "storage.gc.keep_factory", "PV_STORAGE_GC_KEEP_FACTORY" },
	{ "storage.gc.reserved", "PV_STORAGE_GC_RESERVED" },
	{ "storage.gc.threshold.defertime",
	  "PV_STORAGE_GC_THRESHOLD_DEFERTIME" },
	{ "storage.gc.threshold", "PV_STORAGE_GC_THRESHOLD" },
	{ "storage.logtempsize", "PV_STORAGE_LOGTEMPSIZE" },
	{ "storage.mntpoint", "PV_STORAGE_MNTPOINT" },
	{ "storage.mnttype", "PV_STORAGE_MNTTYPE" },
	{ "storage.wait", "PV_STORAGE_WAIT" },
	{ "system.apparmor.profiles", "PV_SYSTEM_APPARMOR_PROFILES" },
	{ "system.confdir", "PV_SYSTEM_CONFDIR" },
	{ "system.drivers.load_early.auto",
	  "PV_SYSTEM_DRIVERS_LOAD_EARLY_AUTO" },
	{ "system.etcdir", "PV_SYSTEM_ETCDIR" },
	{ "system.init.mode", "PV_SYSTEM_INIT_MODE" },
	{ "system.libdir", "PV_SYSTEM_LIBDIR" },
	{ "system.mediadir", "PV_SYSTEM_MEDIADIR" },
	{ "system.mount.securityfs", "PV_SYSTEM_MOUNT_SECURITYFS" },
	{ "system.rundir", "PV_SYSTEM_RUNDIR" },
	{ "system.disksdir", "PV_SYSTEM_DISKSDIR" },
	{ "system.usrdir", "PV_SYSTEM_USRDIR" },
	{ "updater.commit.delay", "PV_UPDATER_COMMIT_DELAY" },
	{ "updater.goals.timeout", "PV_UPDATER_GOALS_TIMEOUT" },
	{ "updater.use_tmp_objects", "PV_UPDATER_USE_TMP_OBJECTS" },
	{ "wdt.mode", "PV_WDT_MODE" },
	{ "wdt.timeout", "PV_WDT_TIMEOUT" },
	{ "xconnect.dbus.systembus.enabled",
	  "PV_XCONNECT_DBUS_SYSTEMBUS_ENABLED" },
	// OTHER COMPATIBLE KEYS
	{ "meta.cache.dir", "PV_CACHE_USRMETADIR" },
	{ "pantahub.log.push", "PV_LOG_PUSH" },
	{ "updater.keep_factory", "PV_STORAGE_GC_KEEP_FACTORY" },
	{ "PV_SECUREBOOT_OEM_TRUSTORE", "PV_SECUREBOOT_OEM_TRUSTSTORE" },
	{ "PV_BOOTLOADER_UBOOTAB_A_NAME", "PV_BOOTLOADER_A_PART_NAME" },
	{ "PV_BOOTLOADER_UBOOTAB_B_NAME", "PV_BOOTLOADER_B_PART_NAME" },
};

bool pv_config_get_bool(config_index_t ci)
{
	return entries[ci].value.b;
}

static void _set_config_by_entry_bool(struct pv_config_entry *entry, bool value)
{
	if (!entry)
		return;

	entry->value.b = value;
}

static void _set_config_by_index_bool(config_index_t ci, bool value,
				      level_t modified)
{
	entries[ci].modified = modified;
	_set_config_by_entry_bool(&entries[ci], value);
}

int pv_config_get_int(config_index_t ci)
{
	return entries[ci].value.i;
}

static void _set_config_by_entry_int(struct pv_config_entry *entry, int value)
{
	if (!entry)
		return;

	entry->value.i = value;
}

char *pv_config_get_str(config_index_t ci)
{
	return entries[ci].value.s;
}

static void _set_config_by_entry_str(struct pv_config_entry *entry,
				     const char *value)
{
	if (!entry)
		return;

	if (entry->value.s)
		free(entry->value.s);
	entry->value.s = strdup(value);
}

static void _set_config_by_index_str(config_index_t ci, const char *value,
				     level_t modified)
{
	entries[ci].modified = modified;
	_set_config_by_entry_str(&entries[ci], value);
}

bootloader_t pv_config_get_bootloader_type()
{
	return pv_config_get_int(PV_BOOTLOADER_TYPE);
}

static char *_get_bootloader_type_str(bootloader_t type)
{
	switch (type) {
	case BL_UBOOT_PLAIN:
		return "uboot";
	case BL_UBOOT_PVK:
		return "uboot-pvk";
	case BL_GRUB:
		return "grub";
	case BL_RPIAB:
		return "rpiab";
	case BL_UBOOT_AB:
		return "uboot-ab";
	case BL_EFI_AB:
		return "uefi-ab";
	default:
		return "unknown";
	}
}

char *pv_config_get_bootloader_type_str(void)
{
	return _get_bootloader_type_str(pv_config_get_bootloader_type());
}

static void _set_config_by_entry_bootloader_type(struct pv_config_entry *entry,
						 const char *value)
{
	if (!entry)
		return;

	if (pv_str_matches(value, strlen(value), "uboot", strlen("uboot")))
		entry->value.i = BL_UBOOT_PLAIN;
	else if (pv_str_matches(value, strlen(value), "uboot-pvk",
				strlen("uboot-pvk")))
		entry->value.i = BL_UBOOT_PVK;
	else if (pv_str_matches(value, strlen(value), "grub", strlen("grub")))
		entry->value.i = BL_GRUB;
	else if (pv_str_matches(value, strlen(value), "rpiab", strlen("rpiab")))
		entry->value.i = BL_RPIAB;
	else if (pv_str_matches(value, strlen(value), "uboot-ab",
				strlen("uboot-ab")))
		entry->value.i = BL_UBOOT_AB;
	else if (pv_str_matches(value, strlen(value), "uefi-ab",
				strlen("uefi-ab")))
		entry->value.i = BL_EFI_AB;
	else
		pv_log(WARN, "unknown bootloader type '%s'", value);
}

creds_t pv_config_get_creds_type()
{
	const char *ct = pv_config_get_str(PH_CREDS_TYPE);

	if (!ct) {
		pv_log(ERROR, "PH_CREDS_TYPE not set");
	} else if (!strcmp(ct, "builtin")) {
		return CREDS_BUILTIN;
	} else if (strlen(ct) >= 4 && !strncmp(ct, "ext-", 4)) {
		return CREDS_EXTERNAL;
	} else {
		pv_log(ERROR, "PH_CREDS_TYPE '%s' unknown", ct);
	}

	return CREDS_ERROR;
}

void pv_config_set_creds_id(char *id)
{
	_set_config_by_index_str(PH_CREDS_ID, id, PH_CLIENT);
}
void pv_config_set_creds_prn(char *prn)
{
	_set_config_by_index_str(PH_CREDS_PRN, prn, PH_CLIENT);
}
void pv_config_set_creds_secret(char *secret)
{
	_set_config_by_index_str(PH_CREDS_SECRET, secret, PH_CLIENT);
}

void pv_config_set_debug_shell(bool shell)
{
	_set_config_by_index_bool(PV_DEBUG_SHELL, shell, ARGS);
}
void pv_config_set_debug_shell_autologin(bool shell)
{
	_set_config_by_index_bool(PV_DEBUG_SHELL_AUTOLOGIN, shell, ARGS);
}
void pv_config_set_debug_ssh(bool ssh)
{
	_set_config_by_index_bool(PV_DEBUG_SSH, ssh, ARGS);
}

log_server_output_mask_t pv_config_get_log_server_outputs()
{
	return pv_config_get_int(PV_LOG_SERVER_OUTPUTS);
}

static void
_set_config_by_entry_log_server_outputs(struct pv_config_entry *entry,
					const char *value)
{
	if (!entry)
		return;

	char *token, *tmp;
	int server_outputs = 0;

	char *val = strdup(value);

	for (token = strtok_r(val, ",", &tmp); token;
	     token = strtok_r(NULL, ",", &tmp)) {
		if (pv_str_matches(token, strlen(token), "singlefile",
				   strlen("singlefile")))
			server_outputs |= LOG_SERVER_OUTPUT_SINGLE_FILE;
		else if (pv_str_matches(token, strlen(token), "filetree",
					strlen("filetree")))
			server_outputs |= LOG_SERVER_OUTPUT_FILE_TREE;
		else if (pv_str_matches(token, strlen(token), "nullsink",
					strlen("nullsink")))
			server_outputs |= LOG_SERVER_OUTPUT_NULL_SINK;
		else if (pv_str_matches(token, strlen(token), "stdout_direct",
					strlen("stdout_direct")))
			server_outputs |= LOG_SERVER_OUTPUT_STDOUT_DIRECT;
		else if (pv_str_matches(token, strlen(token),
					"stdout.containers",
					strlen("stdout.containers")))
			server_outputs |= LOG_SERVER_OUTPUT_STDOUT_CONTAINERS;
		else if (pv_str_matches(token, strlen(token),
					"stdout.pantavisor",
					strlen("stdout.pantavisor")))
			server_outputs |= LOG_SERVER_OUTPUT_STDOUT_PANTAVISOR;
		else if (pv_str_matches(token, strlen(token), "stdout",
					strlen("stdout")))
			server_outputs |= LOG_SERVER_OUTPUT_STDOUT;
		else
			pv_log(WARN, "unknown log server output '%s'", token);
	}

	free(val);

	server_outputs |= LOG_SERVER_OUTPUT_UPDATE;
	entry->value.i = server_outputs;
}

static off_t _get_size_in_bytes(const char *size_str)
{
	if (!size_str || !strlen(size_str))
		return -1;

	errno = 0;
	char *suffix = NULL;
	off_t val = strtoll(size_str, &suffix, 10);

	if (suffix == size_str || val < 0)
		return -1;

	if (errno != 0)
		return -1;

	off_t size = 0;
	if (!strlen(suffix) || !strcmp(suffix, "B"))
		size = val;
	else if (!strcmp(suffix, "KB"))
		size = val * 1000;
	else if (!strcmp(suffix, "K"))
		size = val * 1024;
	else if (!strcmp(suffix, "MB"))
		size = val * 1000 * 1000;
	else if (!strcmp(suffix, "M"))
		size = val * 1024 * 1024;
	else if (!strcmp(suffix, "GB"))
		size = val * 1000 * 1000 * 1000;
	else if (!strcmp(suffix, "G"))
		size = val * 1024 * 1024 * 1024;
	else if (!strcmp(suffix, "TB"))
		size = val * 1000LL * 1000LL * 1000LL * 1000LL;
	else if (!strcmp(suffix, "T"))
		size = val * 1024LL * 1024LL * 1024LL * 1024LL;
	else
		return -1;

	return size;
}

static off_t _get_partition_size(const char *device)
{
	char path[PATH_MAX];
	const char *dev_name = strrchr(device, '/');
	if (dev_name)
		dev_name++;
	else
		dev_name = device;

	SNPRINTF_WTRUNC(path, sizeof(path), "/sys/class/block/%s/size",
			dev_name);
	int fd = open(path, O_RDONLY);
	if (fd < 0)
		return -1;

	char buf[64];
	ssize_t len = pv_fs_file_read_nointr(fd, buf, sizeof(buf) - 1);
	close(fd);

	if (len <= 0)
		return -1;

	buf[len] = '\0';

	// kernel reports size in 512-byte sectors
	return (off_t)atoll(buf) * 512;
}

static int get_mount_point_info(const char *path, off_t *size, bool *is_tmpfs)
{
	FILE *mount_file = setmntent("/proc/mounts", "r");
	if (!mount_file)
		return -1;

	char dev[PATH_MAX] = { 0 };
	char mnt[PATH_MAX] = { 0 };
	char type[32] = { 0 };
	size_t match = 0;
	struct mntent *entry = NULL;

	while ((entry = getmntent(mount_file))) {
		size_t mnt_len = strlen(entry->mnt_dir);
		if (strncmp(path, entry->mnt_dir, mnt_len))
			continue;

		if (path[mnt_len] != '\0' && path[mnt_len] != '/' &&
		    (mnt_len != 1 || entry->mnt_dir[0] != '/'))
			continue;

		if (mnt_len >= match) {
			match = mnt_len;
			strncpy(dev, entry->mnt_fsname, sizeof(dev) - 1);
			strncpy(type, entry->mnt_type, sizeof(type) - 1);
			strncpy(mnt, entry->mnt_dir, sizeof(mnt) - 1);
		}
	}

	endmntent(mount_file);

	if (!match)
		return -1;

	*is_tmpfs = (strcmp(type, "tmpfs") == 0);

	struct statvfs st = { 0 };

	if (*is_tmpfs) {
		goto fallback;
	} else {
		*size = _get_partition_size(dev);
		if (*size <= 0)
			goto fallback;
	}

	return (*size > 0) ? 0 : -1;

fallback:
	if (statvfs(mnt, &st) != 0)
		return -1;
	*size = (off_t)st.f_blocks * st.f_frsize;

	return (*size > 0) ? 0 : -1;
}

off_t pv_config_get_log_dir_maxsize(void)
{
	char path[PATH_MAX] = { 0 };
	pv_paths_storage_log(path, PATH_MAX);

	off_t cur_size = 0;
	bool is_tmpfs = false;
	if (get_mount_point_info(path, &cur_size, &is_tmpfs) != 0)
		return -1;

	const char *size_str = pv_config_get_str(PV_LOG_DIR_MAXSIZE);
	if (!size_str)
		return -1;

	size_t len = strlen(size_str);
	if (len == 0 || size_str[0] == '0')
		return is_tmpfs ? cur_size : (cur_size / 10); // 10% fallback

	if (size_str[len - 1] == '%') {
		long max = atol(size_str);
		if (max < 0 || max > 100)
			exit_error(
				EINVAL,
				"PV_LOG_DIR_MAXSIZE has an invalid percentage");

		return (cur_size * max) / 100;
	}

	off_t size = _get_size_in_bytes(size_str);
	if (size < 0)
		exit_error(EINVAL, "PV_LOG_DIR_MAXSIZE has an invalid value");

	if (size > cur_size)
		exit_error(EINVAL, "current PV_LOG_DIR_MAXSIZE is greater than "
				   "the partition size, aborting boot");

	return size;
}

secureboot_mode_t pv_config_get_secureboot_mode()
{
	return pv_config_get_int(PV_SECUREBOOT_MODE);
}

static char *_get_secureboot_mode_str(secureboot_mode_t mode)
{
	switch (mode) {
	case SB_DISABLED:
		return "disabled";
	case SB_AUDIT:
		return "audit";
	case SB_LENIENT:
		return "lenient";
	case SB_STRICT:
		return "strict";
	default:
		return "unknown";
	}
}

char *pv_config_get_secureboot_mode_str(void)
{
	return _get_secureboot_mode_str(pv_config_get_secureboot_mode());
}

static void _set_config_by_entry_secureboot_mode(struct pv_config_entry *entry,
						 const char *value)
{
	if (!entry)
		return;

	if (pv_str_matches(value, strlen(value), "disabled",
			   strlen("disabled")))
		entry->value.i = SB_DISABLED;
	else if (pv_str_matches(value, strlen(value), "audit", strlen("audit")))
		entry->value.i = SB_AUDIT;
	else if (pv_str_matches(value, strlen(value), "lenient",
				strlen("lenient")))
		entry->value.i = SB_LENIENT;
	else if (pv_str_matches(value, strlen(value), "strict",
				strlen("strict")))
		entry->value.i = SB_STRICT;
	else
		pv_log(WARN, "unknown secureboot mode '%s'", value);
}

cgroup_conf_t pv_config_get_system_cgroup_version()
{
	return pv_config_get_int(PV_SYSTEM_CGROUP_VERSION);
}

static char *_get_system_cgroup_version_str(cgroup_conf_t ver)
{
	switch (ver) {
	case CGV_DEFAULT:
		return "default";
	case CGV_1:
		return "1";
	case CGV_2:
		return "2";
	case CGV_AUTO:
		return "auto";
	default:
		return "unknown";
	}
}

char *pv_config_get_system_cgroup_version_str(void)
{
	return _get_system_cgroup_version_str(
		pv_config_get_system_cgroup_version());
}

static void _set_config_by_entry_cgroup_version(struct pv_config_entry *entry,
						const char *value)
{
	if (!entry)
		return;

	if (pv_str_matches(value, strlen(value), "1", strlen("1")))
		entry->value.i = CGV_1;
	else if (pv_str_matches(value, strlen(value), "2", strlen("2")))
		entry->value.i = CGV_2;
	else if (pv_str_matches(value, strlen(value), "auto", strlen("auto")))
		entry->value.i = CGV_AUTO;
	else if (pv_str_matches(value, strlen(value), "default",
				strlen("default")))
		entry->value.i = CGV_DEFAULT;
	else {
		pv_log(WARN, "unknown cgroup version '%s', using the default",
		       value);
		entry->value.i = CGV_DEFAULT;
	}
}

init_mode_t pv_config_get_system_init_mode()
{
	return pv_config_get_int(PV_SYSTEM_INIT_MODE);
}

static char *_get_system_init_mode_str(init_mode_t mode)
{
	switch (mode) {
	case IM_EMBEDDED:
		return "embedded";
	case IM_STANDALONE:
		return "standalone";
	case IM_APPENGINE:
		return "appengine";
	default:
		return "unknown";
	}
}

char *pv_config_get_system_init_mode_str(void)
{
	return _get_system_init_mode_str(pv_config_get_system_init_mode());
}

static void _set_config_by_entry_init_mode(struct pv_config_entry *entry,
					   const char *value)
{
	if (!entry)
		return;

	if (pv_str_matches(value, strlen(value), "embedded",
			   strlen("embedded")))
		entry->value.i = IM_EMBEDDED;
	else if (pv_str_matches(value, strlen(value), "standalone",
				strlen("standalone")))
		entry->value.i = IM_STANDALONE;
	else if (pv_str_matches(value, strlen(value), "appengine",
				strlen("appengine")))
		entry->value.i = IM_APPENGINE;
	else
		pv_log(WARN, "unknown system init mode '%s'", value);
}

void pv_config_set_system_init_mode(init_mode_t mode)
{
	entries[PV_SYSTEM_INIT_MODE].value.i = mode;
	entries[PV_SYSTEM_INIT_MODE].modified = ARGS;
}

wdt_mode_t pv_config_get_wdt_mode()
{
	return pv_config_get_int(PV_WDT_MODE);
}

static char *_get_timer_type_str(timer_type_t type)
{
	switch (type) {
	case RELATIV_TIMER:
		return "relative";
	case ABSOLUTE_TIMER:
		return "absolute";
	default:
		return "unknown";
	}
}

static void _set_config_by_entry_timer_type(struct pv_config_entry *entry,
					    const char *value)
{
	if (!entry)
		return;

	if (pv_str_matches(value, strlen(value), "relative",
			   strlen("relative")))
		entry->value.i = RELATIV_TIMER;
	else if (pv_str_matches(value, strlen(value), "absolute",
				strlen("absolute")))
		entry->value.i = ABSOLUTE_TIMER;
	else
		pv_log(WARN, "unknown timer type '%s'", value);
}

static char *_get_wdt_mode_str(wdt_mode_t mode)
{
	switch (mode) {
	case WDT_DISABLED:
		return "disabled";
	case WDT_SHUTDOWN:
		return "shutdown";
	case WDT_STARTUP:
		return "startup";
	case WDT_ALWAYS:
		return "always";
	default:
		return "unknown";
	}
}

char *pv_config_get_wdt_mode_str(void)
{
	return _get_wdt_mode_str(pv_config_get_wdt_mode());
}

static void _set_config_by_entry_wdt_mode(struct pv_config_entry *entry,
					  const char *value)
{
	if (!entry)
		return;

	if (pv_str_matches(value, strlen(value), "disabled",
			   strlen("disabled")))
		entry->value.i = WDT_DISABLED;
	else if (pv_str_matches(value, strlen(value), "shutdown",
				strlen("shutdown")))
		entry->value.i = WDT_SHUTDOWN;
	else if (pv_str_matches(value, strlen(value), "startup",
				strlen("startup")))
		entry->value.i = WDT_STARTUP;
	else if (pv_str_matches(value, strlen(value), "always",
				strlen("always")))
		entry->value.i = WDT_ALWAYS;
	else
		pv_log(WARN, "unknown wdt mode '%s'", value);
}

power_mode_t pv_config_get_power_mode()
{
	return pv_config_get_int(PV_POWER_MODE);
}

static char *_get_power_mode_str(power_mode_t mode)
{
	switch (mode) {
	case PWR_DISABLED:
		return "disabled";
	case PWR_LOCKS:
		return "locks";
	case PWR_MANAGED:
		return "managed";
	default:
		return "unknown";
	}
}

char *pv_config_get_power_mode_str(void)
{
	return _get_power_mode_str(pv_config_get_power_mode());
}

static void _set_config_by_entry_power_mode(struct pv_config_entry *entry,
					    const char *value)
{
	if (!entry)
		return;

	if (pv_str_matches(value, strlen(value), "disabled",
			   strlen("disabled")))
		entry->value.i = PWR_DISABLED;
	else if (pv_str_matches(value, strlen(value), "locks", strlen("locks")))
		entry->value.i = PWR_LOCKS;
	else if (pv_str_matches(value, strlen(value), "managed",
				strlen("managed")))
		entry->value.i = PWR_MANAGED;
	else
		pv_log(WARN, "unknown power mode '%s'", value);
}

static char *_get_value_policy(struct dl_list *config_list)
{
	char *item = config_get_value(config_list, "PV_POLICY");
	if (!item)
		item = config_get_value(config_list, "policy");

	if (!item || !strlen(item))
		return NULL;

	// policy does not allow paths
	if (strchr(item, '/'))
		return NULL;

	return strdup(item);
}

static int _set_config_sysctl_by_key(const char *key, const char *value)
{
	char *path = pv_config_parser_sysctl_key(key);
	if (!path)
		return 0;

	int fd = open(path, O_WRONLY | O_SYNC);
	if (fd < 0) {
		pv_log(WARN, "cannot open '%s': %s", path, strerror(errno));
		free(path);
		return -1;
	}

	write(fd, value, strlen(value) + 1);
	close(fd);
	free(path);

	return 1;
}

static int pv_config_load_policy(const char *policy,
				 struct dl_list *config_list)
{
	char path[PATH_MAX];

	if (!policy) {
		pv_log(DEBUG, "policy not set");
		return 0;
	}

	pv_paths_etc_policy_file(path, PATH_MAX, policy);
	if (load_key_value_file(path, config_list) < 0) {
		pv_log(FATAL, "unable to parse '%s'\n", path);
		return -1;
	}

	return 0;
}

static struct pv_config_entry *_search_config_entry_by_key(const char *key)
{
	struct pv_config_entry *entry = NULL;
	const char *k;

	for (config_index_t ci = 0; ci < PV_MAX; ci++) {
		k = entries[ci].key;
		if (pv_str_matches_case(k, strlen(k), key, strlen(key))) {
			entry = &entries[ci];
			break;
		}
	}

	return entry;
}

static char *_get_mod_level_str(level_t ml)
{
	switch (ml) {
	case DEFAULT:
		return "default";
	case ARGS:
		return "args";
	case PV_CONF:
		return "pv conf file";
	case PH_CONF:
		return "ph conf file";
	case POLICY:
		return "policy";
	case PV_CMDLINE:
		return "pv cmdline";
	case PH_CMDLINE:
		return "ph cmdline";
	case ENV:
		return "env";
	case OEM:
		return "oem config";
	case META:
		return "metadata";
	case CMD:
		return "command";
	default:
		return "unknown";
	}
}

static int _set_config_by_entry(struct pv_config_entry *entry,
				const char *value, level_t modified)
{
	if (!entry)
		return -1;

	if (!(entry->allowed & modified)) {
		pv_log(WARN, "key '%s' not allowed in %s level", entry->key,
		       _get_mod_level_str(modified));
		return -1;
	}

	if (modified < entry->modified) {
		pv_log(DEBUG,
		       "key '%s' in level %s already configured in upper level %s",
		       entry->key, _get_mod_level_str(modified),
		       _get_mod_level_str(entry->modified));
		return 0;
	}

	long value_int = 0;
	if (entry->type == BOOL) {
		// accept symbolic booleans (true/false/yes/no/on/off) as well as
		// numeric 1/0 — a config value of "true" must not be silently
		// rejected as an invalid number and leave the key at its default
		int vlen = strlen(value);
		if (pv_str_matches_case(value, vlen, "true", 4) ||
		    pv_str_matches_case(value, vlen, "yes", 3) ||
		    pv_str_matches_case(value, vlen, "on", 2)) {
			value_int = 1;
		} else if (pv_str_matches_case(value, vlen, "false", 5) ||
			   pv_str_matches_case(value, vlen, "no", 2) ||
			   pv_str_matches_case(value, vlen, "off", 3)) {
			value_int = 0;
		} else {
			char *endptr;
			value_int = strtol(value, &endptr, 10);
			if (*endptr != '\0') {
				pv_log(WARN,
				       "invalid bool value '%s' for key '%s'",
				       value, entry->key);
				return -1;
			}
			value_int = value_int ? 1 : 0;
		}
	} else if (entry->type == INT) {
		char *endptr;
		value_int = strtol(value, &endptr, 10);

		if (*endptr != '\0') {
			pv_log(WARN, "invalid number format '%s' for key '%s'",
			       value, entry->key);
			return -1;
		}
	} else if (entry->type == DURATION || entry->type == DURATION_OFF) {
		// bare number = seconds, or a single-unit literal (30s/10min/1h/1d);
		// same behavior as an INT parse failure: warn and leave the default
		int seconds = 0;
		// DURATION_OFF also takes 0, which turns the feature off
		bool zero_off =
			entry->type == DURATION_OFF && !strcmp(value, "0");
		if (!zero_off && !pv_parse_duration(value, &seconds)) {
			pv_log(WARN,
			       "invalid duration format '%s' for key '%s'",
			       value, entry->key);
			return -1;
		}
		value_int = seconds;
	}

	// snapshot pre-metadata value before first override
	if ((modified == META) && !entry->meta_saved) {
		entry->base_modified = entry->modified;
		entry->base_value.b = entry->value.b;
		entry->base_value.i = entry->value.i;
		entry->base_value.s =
			entry->value.s ? strdup(entry->value.s) : NULL;
		entry->meta_saved = true;
	}

	entry->modified = modified;

	switch (entry->type) {
	case BOOL:
		_set_config_by_entry_bool(entry, value_int);
		break;
	case BOOTLOADER:
		_set_config_by_entry_bootloader_type(entry, value);
		break;
	case DURATION:
	case DURATION_OFF:
		_set_config_by_entry_int(entry, value_int);
		break;
	case CGROUP_VER:
		_set_config_by_entry_cgroup_version(entry, value);
		break;
	case INIT_MODE:
		_set_config_by_entry_init_mode(entry, value);
		break;
	case INT:
		_set_config_by_entry_int(entry, value_int);
		break;
	case LOG_SERVER_OUTPUT_UPDATE_MASK:
		_set_config_by_entry_log_server_outputs(entry, value);
		break;
	case PWR_MODE:
		_set_config_by_entry_power_mode(entry, value);
		break;
	case SB_MODE:
		_set_config_by_entry_secureboot_mode(entry, value);
		break;
	case STR:
		_set_config_by_entry_str(entry, value);
		break;
	case TIMER_TYPE:
		_set_config_by_entry_timer_type(entry, value);
		break;
	case WDT_MODE:
		_set_config_by_entry_wdt_mode(entry, value);
		break;
	default:
		pv_log(WARN, "unknown config type %d for key '%s'", entry->type,
		       entry->key);
		return -1;
	}

	return 0;
}

static struct pv_config_entry *_search_config_entry_by_alias(const char *alias)
{
	size_t alias_number = sizeof(aliases) / sizeof(struct pv_config_alias);
	char *a;

	for (size_t ai = 0; ai < alias_number; ai++) {
		a = aliases[ai].alias;
		if (pv_str_matches(a, strlen(a), alias, strlen(alias)))
			return _search_config_entry_by_key(aliases[ai].key);
	}

	return NULL;
}

static int _set_config_by_key(const char *key, const char *value, void *opaque)
{
	level_t *level = (level_t *)opaque;

	if (*level & LEVEL_SYSCTL) {
		if (_set_config_sysctl_by_key(key, value))
			return 0;
	}

	struct pv_config_entry *entry;
	entry = _search_config_entry_by_key(key);
	if (!entry) {
		entry = _search_config_entry_by_alias(key);
		if (entry) {
			pv_log(WARN,
			       "Legacy config key detected! Please move to new config syntax ASAP! Translating legacy key '%s' as '%s'",
			       key, entry->key);
		}
	}
	if (!entry) {
		pv_log(WARN, "key '%s' unknown", key);
		return 0;
	}

	if (!entry->secret) {
		pv_log(DEBUG, "setting '%s' with value '%s' on level '%s'", key,
		       value, _get_mod_level_str(*level))
	} else {
		pv_log(DEBUG, "setting '%s' with value 'XXXX' on level '%s'",
		       key, _get_mod_level_str(*level));
	}

	if (_set_config_by_entry(entry, value, *level)) {
		pv_log(WARN, "cannot set key '%s' in config", key);
		return 0;
	}

	return 0;
}

static void _iterate_config_items(struct dl_list *items, level_t level)
{
	level_t l = level;
	config_iterate_items(items, _set_config_by_key, (void *)&l);
}

static int pv_config_load_file(char *path)
{
	int ret = -1;
	char *policy = NULL;

	DEFINE_DL_LIST(cmdline_list);
	DEFINE_DL_LIST(env_list);
	DEFINE_DL_LIST(pv_conf_list);
	DEFINE_DL_LIST(policy_list);

	config_parse_cmdline(&cmdline_list, "pv_");

	config_parse_env(&env_list);

	if (load_key_value_file(path, &pv_conf_list) < 0) {
		pv_log(ERROR, "cannot load config from '%s'", path);
		goto out;
	}

	policy = _get_value_policy(&cmdline_list);
	if (!policy)
		policy = _get_value_policy(&env_list);
	if (!policy)
		policy = _get_value_policy(&pv_conf_list);

	_iterate_config_items(&pv_conf_list, PV_CONF);

	// we do this here because we need the paths from pantavisor.config
	if (pv_config_load_policy(policy, &policy_list)) {
		pv_log(ERROR, "cannot load config from policy '%s'", policy);
		goto out;
	}

	_iterate_config_items(&policy_list, POLICY);
	_iterate_config_items(&cmdline_list, PV_CMDLINE);
	_iterate_config_items(&env_list, ENV);

	ret = 0;

out:
	if (policy)
		free(policy);

	config_clear_items(&policy_list);
	config_clear_items(&pv_conf_list);
	config_clear_items(&env_list);
	config_clear_items(&cmdline_list);

	return ret;
}

static int pv_config_load_creds_from_file(char *path)
{
	DEFINE_DL_LIST(ph_conf_list);
	if (load_key_value_file(path, &ph_conf_list) < 0) {
		pv_log(ERROR, "cannot load config from '%s'", path);
		return -1;
	}
	level_t level = PH_CONF;
	config_iterate_items(&ph_conf_list, _set_config_by_key, (void *)&level);
	config_clear_items(&ph_conf_list);

	DEFINE_DL_LIST(cmdline_list);
	config_parse_cmdline(&cmdline_list, "ph_");
	level = PH_CMDLINE;
	config_iterate_items(&cmdline_list, _set_config_by_key, (void *)&level);
	config_clear_items(&cmdline_list);

	return 0;
}

static int pv_config_override_config_from_file(char *path, level_t level)
{
	DEFINE_DL_LIST(oem_config_list);

	if (load_key_value_file(path, &oem_config_list) < 0) {
		pv_log(DEBUG, "could not load config file from '%s'", path);
		return -1;
	}

	config_iterate_items(&oem_config_list, _set_config_by_key,
			     (void *)&level);

	config_clear_items(&oem_config_list);

	return 0;
}

static void pv_config_load_bsp(const char *rev, const char *trail_config)
{
	if (trail_config)
		pv_log(WARN,
		       "ignoring not supported BSP config file set in bsp/src.json");
}

static int pv_config_load_oem(const char *rev)
{
	const char *oem_name = pv_config_get_str(PV_OEM_NAME);
	if (!oem_name)
		return 0;

	char *policy = "default";
	if (pv_config_get_str(PV_POLICY))
		policy = pv_config_get_str(PV_POLICY);

	char file_name[256];
	snprintf(file_name, 256, "%s.config", policy);

	char path[PATH_MAX];
	pv_paths_storage_trail_plat_file(path, PATH_MAX, rev, oem_name,
					 file_name);
	if (pv_config_override_config_from_file(path, OEM)) {
		pv_log(INFO, "No OEM config file found in %s", path);
		return -1;
	}

	return 0;
}

int pv_config_load_update(const char *rev, const char *trail_config)
{
	pv_config_load_bsp(rev, trail_config);

	if (pv_config_load_oem(rev)) {
		pv_log(INFO, "OEM config not installed for rev=%s.", rev);
		return -1;
	}

	return 0;
}

static int write_config_tuple_string(int fd, const char *key, const char *value)
{
	if (!key || !value)
		return 0;

	if (write(fd, key, strlen(key)) < 0)
		return -1;
	if (write(fd, "=", 1) < 0)
		return -1;
	if (write(fd, value, strlen(value)) < 0)
		return -1;
	if (write(fd, "\n", 1) < 0)
		return -1;

	return 1;
}

static int write_config_tuple_int(int fd, const char *key, int value)
{
	char buf[MAX_DEC_STRING_SIZE_OF_TYPE(int)];

	SNPRINTF_WTRUNC(buf, sizeof(buf), "%d", value);

	return write_config_tuple_string(fd, key, buf);
}

static int pv_config_save_creds_to_file(char *path)
{
	int fd;
	char tmp_path[PATH_MAX];

	pv_paths_tmp(tmp_path, PATH_MAX, path);
	fd = open(tmp_path, O_RDWR | O_SYNC | O_CREAT | O_TRUNC, 644);
	if (fd < 0) {
		pv_log(ERROR, "unable to open temporary credentials config: %s",
		       strerror(errno));
		return -1;
	}

	for (config_index_t ci = 0; ci < PV_MAX; ci++) {
		struct pv_config_entry *entry = &entries[ci];
		if (!(entry->allowed & PH_CONF))
			continue;

		switch (entry->type) {
		case DURATION:
		case DURATION_OFF:
		case INT:
			// a user metadata override must not reach the file
			write_config_tuple_int(fd, entry->key,
					       entry->meta_saved ?
						       entry->base_value.i :
						       entry->value.i);
			break;
		case STR: {
			const char *s = entry->meta_saved ?
						entry->base_value.s :
						entry->value.s;

			if (!s)
				continue;

			write_config_tuple_string(fd, entry->key, s);
			break;
		}
		default:
			pv_log(WARN, "unknown type for config entry %s",
			       entry->key);
		}
	}

	close(fd);
	if (pv_fs_path_rename(tmp_path, path) < 0) {
		pv_log(ERROR, "could not rename: %s", strerror(errno));
		return -1;
	}

	return 0;
}

int pv_config_load_unclaimed_creds()
{
	char path[PATH_MAX];
	struct stat st;

	pv_paths_pv_file(path, PATH_MAX, UNCLAIMED_FNAME);

	if (stat(path, &st))
		return 0;

	if (pv_config_load_creds_from_file(path)) {
		pv_log(WARN, "cannot load creds from %s", path);
		return 0;
	}

	return 0;
}

int pv_config_save_creds()
{
	struct pantavisor *pv = pv_get_instance();
	char path[PATH_MAX];

	if (pv->unclaimed)
		pv_paths_pv_file(path, PATH_MAX, UNCLAIMED_FNAME);
	else
		pv_paths_pv_file(path, PATH_MAX, PANTAHUB_FNAME);

	if (pv_config_save_creds_to_file(path)) {
		pv_log(ERROR, "cannot save creds in %s", path);
		return -1;
	}

	pv_log(DEBUG, "saved creds in '%s'", path);

	return 0;
}

int pv_config_save_parent_creds()
{
	char path[PATH_MAX];

	pv_paths_pv_file(path, PATH_MAX, PARENT_FNAME);
	if (pv_config_save_creds_to_file(path)) {
		pv_log(ERROR, "cannot save parent creds in %s", path);
		return -1;
	}

	return 0;
}

int pv_config_get_parent_creds_id(char *id, size_t size)
{
	char path[PATH_MAX];
	char *value;
	int ret = -1;
	DEFINE_DL_LIST(parent_list);

	pv_paths_pv_file(path, PATH_MAX, PARENT_FNAME);
	if (!pv_fs_path_exist(path))
		return -1;

	if (load_key_value_file(path, &parent_list) < 0) {
		pv_log(WARN, "cannot load parent creds from %s", path);
		goto out;
	}

	value = config_get_value(&parent_list, "PH_CREDS_ID");
	if (!value || !strlen(value))
		goto out;

	SNPRINTF_WTRUNC(id, size, "%s", value);
	ret = 0;
out:
	config_clear_items(&parent_list);
	return ret;
}

void pv_config_remove_parent_creds()
{
	char path[PATH_MAX];

	pv_paths_pv_file(path, PATH_MAX, PARENT_FNAME);
	if (!pv_fs_path_exist(path))
		return;

	pv_log(DEBUG, "removing parent creds");
	pv_fs_path_remove(path, false);
}

void pv_config_override_value(const char *key, const char *value)
{
	level_t level = META;
	_set_config_by_key(key, value, (void *)&level);
}

void pv_config_unset_value(const char *key)
{
	struct pv_config_entry *entry = _search_config_entry_by_key(key);
	if (!entry)
		entry = _search_config_entry_by_alias(key);
	if (!entry || !entry->meta_saved)
		return;

	if (entry->type == STR) {
		if (entry->value.s)
			free(entry->value.s);
		entry->value.s = entry->base_value.s;
		entry->base_value.s = NULL;
	} else {
		entry->value.b = entry->base_value.b;
		entry->value.i = entry->base_value.i;
	}
	entry->modified = entry->base_modified;
	entry->meta_saved = false;

	pv_log(DEBUG, "reverted '%s' to level '%s' after metadata removal",
	       entry->key, _get_mod_level_str(entry->modified));
}

void pv_config_free()
{
	for (config_index_t ci = 0; ci < PV_MAX; ci++) {
		if (entries[ci].type != STR)
			continue;
		if (entries[ci].value.s)
			free(entries[ci].value.s);
		if (entries[ci].base_value.s)
			free(entries[ci].base_value.s);
	}
}

static char *_search_config_alias_by_key(const char *key)
{
	size_t alias_number = sizeof(aliases) / sizeof(struct pv_config_alias);
	char *k = NULL;

	for (size_t ai = 0; ai < alias_number; ai++) {
		k = aliases[ai].key;
		if (pv_str_matches_case(k, strlen(k), key, strlen(key)))
			return aliases[ai].alias;
	}

	return NULL;
}

static void _add_config_entry_alias_json(config_index_t ci,
					 struct pv_json_ser *js)
{
	if (ci >= PV_MAX)
		return;

	char *key = _search_config_alias_by_key(entries[ci].key);
	if (!key)
		return;
	pv_json_ser_key(js, key);

	switch (entries[ci].type) {
	case BOOL:
		pv_json_ser_bool(js, entries[ci].value.b);
		break;
	case BOOTLOADER:
	case CGROUP_VER:
	case DURATION:
	case DURATION_OFF:
	case INIT_MODE:
	case INT:
	case LOG_SERVER_OUTPUT_UPDATE_MASK:
	case PWR_MODE:
	case SB_MODE:
	case TIMER_TYPE:
	case WDT_MODE:
		pv_json_ser_number(js, entries[ci].value.i);
		break;
	case STR:
		pv_json_ser_string(js, entries[ci].value.s);
		break;
	default:
		pv_log(WARN, "unknown type for config entry %s",
		       entries[ci].key);
		pv_json_ser_string(js, NULL);
	}
}

char *pv_config_get_alias_json()
{
	struct pv_json_ser js;

	pv_json_ser_init(&js, 512);

	pv_json_ser_object(&js);
	{
		for (config_index_t ci = 0; ci < PV_MAX; ci++) {
			_add_config_entry_alias_json(ci, &js);
		}

		pv_json_ser_object_pop(&js);
	}

	return pv_json_ser_str(&js);
}

static void _format_value_str(char *out, size_t len, config_index_t ci)
{
	if (ci >= PV_MAX)
		return;

	switch (entries[ci].type) {
	case BOOL:
		snprintf(out, len, "%d", entries[ci].value.b);
		break;
	case BOOTLOADER:
		snprintf(out, len, "%s",
			 _get_bootloader_type_str(entries[ci].value.i));
		break;
	case CGROUP_VER:
		snprintf(out, len, "%s",
			 _get_system_cgroup_version_str(entries[ci].value.i));
		break;
	case DURATION:
	case DURATION_OFF:
		snprintf(out, len, "%d", entries[ci].value.i);
		break;
	case INIT_MODE:
		snprintf(out, len, "%s",
			 _get_system_init_mode_str(entries[ci].value.i));
		break;
	case INT:
		snprintf(out, len, "%d", entries[ci].value.i);
		break;
	case LOG_SERVER_OUTPUT_UPDATE_MASK:
		snprintf(out, len, "%d", entries[ci].value.i);
		break;
	case PWR_MODE:
		snprintf(out, len, "%s",
			 _get_power_mode_str(entries[ci].value.i));
		break;
	case SB_MODE:
		snprintf(out, len, "%s",
			 _get_secureboot_mode_str(entries[ci].value.i));
		break;
	case STR:
		snprintf(out, len, "%s", entries[ci].value.s);
		break;
	case TIMER_TYPE:
		snprintf(out, len, "%s",
			 _get_timer_type_str(entries[ci].value.i));
		break;
	case WDT_MODE:
		snprintf(out, len, "%s",
			 _get_wdt_mode_str(entries[ci].value.i));
		break;
	default:
		pv_log(WARN, "unknown type for config entry %s",
		       entries[ci].key);
	}
}

static void _add_config_entry_json(config_index_t ci, struct pv_json_ser *js)
{
	if (ci >= PV_MAX)
		return;

	char value[256];

	pv_json_ser_object(js);
	{
		pv_json_ser_key(js, "key");
		pv_json_ser_string(js, entries[ci].key);

		pv_json_ser_key(js, "value");

		_format_value_str(value, 256, ci);
		pv_json_ser_string(js, value);

		pv_json_ser_key(js, "modified");
		pv_json_ser_string(js,
				   _get_mod_level_str(entries[ci].modified));

		pv_json_ser_object_pop(js);
	}
}

char *pv_config_get_json()
{
	struct pv_json_ser js;

	pv_json_ser_init(&js, 512);

	pv_json_ser_array(&js);
	{
		for (config_index_t ci = 0; ci < PV_MAX; ci++) {
			_add_config_entry_json(ci, &js);
		}

		pv_json_ser_array_pop(&js);
	}

	return pv_json_ser_str(&js);
}

static void _print_config_entry(config_index_t ci)
{
	if (ci >= PV_MAX)
		return;

	const char *key = entries[ci].key;
	level_t modified = entries[ci].modified;
	bool secret = entries[ci].secret;

	if (secret && modified) {
		pv_log(INFO, "%s = XXXX (%s)", key,
		       _get_mod_level_str(modified));
		return;
	}

	switch (entries[ci].type) {
	case BOOL:
		pv_log(INFO, "%s = %d (%s)", key, entries[ci].value.b,
		       _get_mod_level_str(modified));
		break;
	case BOOTLOADER:
		pv_log(INFO, "%s = '%s' (%s)", key,
		       _get_bootloader_type_str(entries[ci].value.i),
		       _get_mod_level_str(modified));
		break;
	case CGROUP_VER:
		pv_log(INFO, "%s = '%s' (%s)", key,
		       _get_system_cgroup_version_str(entries[ci].value.i),
		       _get_mod_level_str(modified));
		break;
	case DURATION:
	case DURATION_OFF:
		pv_log(INFO, "%s = %d (%s)", key, entries[ci].value.i,
		       _get_mod_level_str(modified));
		break;
	case INIT_MODE:
		pv_log(INFO, "%s = '%s' (%s)", key,
		       _get_system_init_mode_str(entries[ci].value.i),
		       _get_mod_level_str(modified));
		break;
	case INT:
		pv_log(INFO, "%s = %d (%s)", key, entries[ci].value.i,
		       _get_mod_level_str(modified));
		break;
	case LOG_SERVER_OUTPUT_UPDATE_MASK:
		pv_log(INFO, "%s = %d (%s)", key, entries[ci].value.i,
		       _get_mod_level_str(modified));
		break;
	case PWR_MODE:
		pv_log(INFO, "%s = '%s' (%s)", key,
		       _get_power_mode_str(entries[ci].value.i),
		       _get_mod_level_str(modified));
		break;
	case SB_MODE:
		pv_log(INFO, "%s = '%s' (%s)", key,
		       _get_secureboot_mode_str(entries[ci].value.i),
		       _get_mod_level_str(modified));
		break;
	case STR:
		pv_log(INFO, "%s = '%s' (%s)", key, entries[ci].value.s,
		       _get_mod_level_str(modified));
		break;
	case TIMER_TYPE:
		pv_log(INFO, "%s = '%s' (%s)", key,
		       _get_timer_type_str(entries[ci].value.i),
		       _get_mod_level_str(modified));
		break;
	case WDT_MODE:
		pv_log(INFO, "%s = '%s' (%s)", key,
		       _get_wdt_mode_str(entries[ci].value.i),
		       _get_mod_level_str(modified));
		break;
	default:
		pv_log(WARN, "unknown type for config entry %s", key);
	}
}

void pv_config_print()
{
	for (config_index_t ci = 0; ci < PV_MAX; ci++) {
		_print_config_entry(ci);
	}
}

int pv_config_init(char *path)
{
	size_t entry_number = sizeof(entries) / sizeof(struct pv_config_entry);
	if (PV_MAX != entry_number) {
		pv_log(FATAL, "number of config_index_t is not %zu",
		       entry_number);
		return -1;
	}

	// we alloc all strings, incluiding default ones
	// this way, we can free both default and non-default the same way
	char *tmp;
	for (config_index_t ci = 0; ci < PV_MAX; ci++) {
		if ((entries[ci].type == STR) && entries[ci].value.s) {
			tmp = strdup(entries[ci].value.s);
			entries[ci].value.s = tmp;
		}
	}

	// default core_pattern, overridable by config
	_set_config_sysctl_by_key("PV_SYSCTL_KERNEL_CORE_PATTERN",
				  "|/lib/pv/pvcrash --skip");

	if (!path)
		path = PV_PANTAVISOR_CONFIG_PATH;
	pv_log(DEBUG, "loading config from %s\n", path);
	if (pv_config_load_file(path) < 0) {
		pv_log(FATAL, "unable to load '%s'\n", path);
		return -1;
	}

	return 0;
}

int pv_config_load_creds()
{
	// select storage path depending on configuration
	char src_path[PATH_MAX];
	if (pv_config_get_bool(PV_STORAGE_PHCONFIG_VOL))
		pv_paths_volumes_plat_file(src_path, PATH_MAX, BSP_DNAME,
					   PHCONFIGVOL_DNAME);
	else
		pv_paths_storage_config_file(src_path, PATH_MAX, "");

	struct stat st;
	if (stat(src_path, &st)) {
		pv_log(ERROR, "'%s' does not exist but required by config",
		       src_path);
		return -1;
	}

	// the creds work dir will be always mounted to /pv/phconfig
	char dst_path[PATH_MAX];
	pv_paths_pv_file(dst_path, PATH_MAX, PHCONFIG_DNAME);
	if (stat(dst_path, &st) != 0)
		pv_fs_mkdir_p(dst_path, 0755);
	if (mount_bind(src_path, dst_path)) {
		pv_log(ERROR, "creds vol to pv mount failed");
		return -1;
	}

	// in case the file does not exist in the assigned path, we keep going with default config
	pv_paths_pv_file(dst_path, PATH_MAX, PANTAHUB_FNAME);
	if (stat(dst_path, &st)) {
		pv_log(INFO,
		       "cannot find '%s'. Saving new file with default values...",
		       dst_path);
		pv_config_save_creds_to_file(dst_path);
	}

	// we parse the file and fail if format is wrong
	if (pv_config_load_creds_from_file(dst_path)) {
		pv_log(ERROR, "cannot load creds from '%s'", dst_path);
		return -1;
	}

	return 0;
}

int pv_config_unload_creds()
{
	char dst_path[PATH_MAX];
	pv_paths_pv_file(dst_path, PATH_MAX, PHCONFIG_DNAME);
	if (umount(dst_path)) {
		pv_log(ERROR, "could not umount '%s': %s", dst_path,
		       strerror(errno));
		return -1;
	}

	return 0;
}

---
title: "BSP"
sidebar_position: 3
description: "Board Support Package: kernel, modules, firmware, and the supported bootloaders."
---
# BSP

In addition to [containers](containers.md), Pantavisor is in charge of the life-cycle of the Linux kernel, modules and firmware. To allow upgrading all this plus Pantavisor itself, all these binaries have been included under the BSP denomination in the [state JSON](../reference/pantavisor-state-format-v2.md#2-bsp-bsprunjson). 

## Pantavisor

The Pantavisor binary and dependency tree are part of the revision BSP in the state JSON.

### Addons

Additional files can be [added](../reference/pantavisor-state-format-v2.md#2-bsp-bsprunjson) to Pantavisor initrd rootfs without having to do it during compile time.

It is important to remark that the binary file has to be under cpio.xz4 compression. That is, cpio.xz with 4 Byte alignment. You can take a look at how we do the cpio.xz4 compression at [this example](https://gitlab.com/pantacor/pantavisor-addons/gdbserver). For the rest of gdbserver installation and use, go [here](../../meta-pantavisor/getting-started/troubleshooting/index.md).

## Linux Kernel

The Linux Kernel, modules and firmware are also part of the revision BSP of the state JSON.

### Kernel requirements

Porting to a board with an existing, booting kernel doesn't guarantee it can
run Pantavisor's [container](containers.md) and
[storage](storage.md) layers. At minimum the kernel config needs:

- **Namespaces and cgroups** (`CONFIG_NAMESPACES`, `CONFIG_CGROUPS`, plus the
  `CONFIG_CGROUP_*`/`CONFIG_MEMCG`/`CONFIG_CPUSETS` subsystems) — required by
  [LXC](../../meta-pantavisor/overview/glossary.md#lxc) for container
  isolation.
- **`CONFIG_OVERLAY_FS`** — used for the container config-overlay mechanism
  (see [Containers](containers.md)).
- **`CONFIG_SQUASHFS`** (plus `CONFIG_SQUASHFS_LZ4`/`CONFIG_SQUASHFS_ZSTD` if
  using those compressors) — every container rootfs is a squashfs image.
- **Device-mapper** (`CONFIG_DM_CRYPT`, `CONFIG_DM_VERITY`) — only if you use
  the `dm-crypt`/`dm-verity`
  [`PANTAVISOR_FEATURES`](../../meta-pantavisor/overview/meta-pantavisor.md#pantavisor_features),
  which are on by default in `meta-pantavisor`'s standard configuration.
- **`CONFIG_EFIVAR_FS` and `CONFIG_VFAT_FS`** — only for the
  [uefi-ab](#uefi-ab) bootloader type, to manage the EFI variables and the
  boot partitions.

Check what your kernel already has with `zcat /proc/config.gz | grep -E
'NAMESPACES|CGROUP|OVERLAY_FS|SQUASHFS|DM_CRYPT|DM_VERITY'` on a board
that's already booting a similar kernel version, since exact defaults vary
by kernel version and vendor BSP.

### Managed Drivers

Pantavisor offers a [declarative way](../reference/pantavisor-state-format-v2.md#3-drivers-bspdriversjson) to define a list of drivers at BSP level, each driver being just a set of Kernel modules. Parameters for Kernel loading are supported too by mapping drivers to [device or user metadata](storage.md#metadata).

The modules that are part of a driver will only be loaded if referenced from a [container](containers.md#drivers). Therefore, the loading order of the drivers will depend on their [start up order](containers.md#groups).

## Bootloader

To natively run Pantavisor on a device, it is necessary to have some on-disk artifacts that fall out of the umbrella of Pantavisor [revisions](revisions.md). This is the case of the bootloader, which will load the Linux kernel and directly execute the initrd (Pantavisor) after that. Pantavisor and the bootloader communicate through [storage](storage.md): Pantavisor is solely responsible for writing the target revision into the bootloader environment; the bootloader only reads from it at boot time to locate the kernel and initrd to load.

We support a number of boards, using U-Boot, GRUB or the UEFI firmware. These include all the bring up mechanisms that is necessary to run Pantavisor in its minimal form. You can take a look at the supported boards [here](../../meta-pantavisor/overview/supported-device.md). [Contact us](https://community.pantavisor.io) if you need support for your board!

In regards of how the interaction with the bootloader is done, Pantavisor can be set up to different modes using the `PV_BOOTLOADER_TYPE` [config key](../reference/pantavisor-configuration.md):

* [uboot](#uboot)
* [uboot-ab](#uboot-ab)
* [rpiab](#rpiab)
* [grub](#grub)
* [uefi-ab](#uefi-ab)

### uboot

In this mode, both Pantavisor and U-Boot will write and read to and from a file in [storage](storage.md) that contains the revision information that U-Boot needs so it can boot up at any time. With that information, Kernel and initrd will be loaded from that same [storage](storage.md) by U-Boot.

#### Where `pv_trying` is stored

While a new revision is being tried, U-Boot keeps a `pv_trying` marker so it can tell "already tried" from "first try" and fall back to `pv_rev` if the try never reached Pantavisor. The generic boot script keeps it in a `pv.env` file on the boot partition, written with `env export` and read back with `env import` on every boot.

Pantavisor clears `pv_trying` only when [devmode](devmode.md) re-arms a try, so that the next boot comes up in the devmode revision again; normal updates and rollbacks leave it to U-Boot. `PV_BOOTLOADER_TRYING_ENV` tells Pantavisor where the file is:

| Value | File |
|-------|------|
| `part:<n>:<path>` | `<path>` on partition `<n>` (hex, as U-Boot prints it) of the disk that holds the storage partition; the generic boot script passes `part:${pv_bootpart}:/pv.env` on the kernel command line |
| `LABEL=<x>:<path>`, `UUID=<x>:<path>` | `<path>` on the partition with that label or UUID |
| `ubi::<path>` | `<path>` on the storage filesystem (for UBI boards, where U-Boot keeps nothing on a boot partition) |
| empty | probe `LABEL=boot`, then the storage root, for `/pv.env` |

Pantavisor only rewrites a `pv.env` that already exists. If the file is missing or cannot be written, the re-arm fails: a reboot request in devmode answers an error and a devmode revision cannot be installed. `rpiab` re-arms its own way, see [rpiab](#rpiab); the full list is in [bootloaders](devmode.md#bootloaders).

To check on the device, look at the kernel command line and at what Pantavisor logged:

```
tr ' ' '\n' < /proc/cmdline | grep PV_BOOTLOADER_TRYING_ENV
grep -r uboot-env-file /storage/logs/devmode/
```

### uboot-ab

This mode is similar to [uboot](#uboot) but it will use [fit images](https://github.com/devicetree-org/devicetree-specification) stored in two mtd partitions so the Kernel can be loaded in a faster manner by the bootloader. The selection of the partition to be booted is done by Pantavisor using U-Boot env variables, as well as the writing of the Kernel images in each partition.

This mode can be tuned up with the following [config keys](../reference/pantavisor-configuration.md):

* `PV_BOOTLOADER_A_PART_NAME`
* `PV_BOOTLOADER_B_PART_NAME`
* `PV_BOOTLOADER_UBOOTAB_ENV_NAME`
* `PV_BOOTLOADER_UBOOTAB_ENV_BAK_NAME`
* `PV_BOOTLOADER_UBOOTAB_ENV_OFFSET`
* `PV_BOOTLOADER_UBOOTAB_ENV_SIZE`

### rpiab

This mode sets Pantavisor up to work with [tryboot_a-b for Raspberry Pi](https://www.raspberrypi.com/documentation/computers/config_txt.html#tryboot_a_b).

The disk has a small selector partition with `autoboot.txt` and two boot partitions. `autoboot.txt` names the committed boot partition in `[all]` and the try partition in `[tryboot]`. To try a revision, Pantavisor writes its boot image to the try partition, records the revision in that partition's `pv_rev.txt`, stores `pv_try` in `/storage/boot/rpiab.txt` and sets the tryboot flag through the firmware mailbox. The firmware keeps that flag only until the next boot and loses it on power loss, so one reboot boots the try partition and every later reboot boots the committed one. Committing swaps the two partitions in `autoboot.txt`.

[Devmode](devmode.md) uses the same try and never commits it. Before a reboot that devmode asks for, Pantavisor checks that `pv_rev.txt` on the try partition still names the devmode revision and sets the tryboot flag again. It writes nothing to `autoboot.txt` or to either boot partition, so a reset or a power loss boots the committed partition, and the devmode revision is marked as rolled back.

Look at the state on the device:

```
mtype -i /dev/mmcblk0p1 ::autoboot.txt
mtype -i /dev/mmcblk0p2 ::pv_rev.txt
mtype -i /dev/mmcblk0p3 ::pv_rev.txt
tr '\0' '\n' < /storage/boot/rpiab.txt
dmesg | grep "rpiab: "
```

`dmesg` shows whether this boot was a tryboot (`is_tryboot=1`) and, after a reset in devmode, `early rollback!` with the devmode revision that was dropped.

### grub

In this mode, both Pantavisor and GRUB will write and read to and from a file in [storage](storage.md) that contains the revision information that GRUB needs to boot up at any moment. With that information, Kernel and initrd will be loaded from that same [storage](storage.md) by GRUB.

### uefi-ab

In this mode, there is no bootloader: the UEFI firmware boots the [UKI](#boot-assets) of the [revision](revisions.md) straight from one of two EFI System Partitions, A and B. Pantavisor finds both partitions by their GPT partition name and keeps on each one the UKI and the revision it boots:

```
EFI/pantavisor/pv.efi
EFI/BOOT/BOOT<arch>.EFI
pv_rev
```

`EFI/BOOT/BOOT<arch>.EFI` (`BOOTAA64.EFI` on arm64, `BOOTX64.EFI` on x86_64) is the path the firmware boots when it has no `Boot####` entry. On both partitions it is a rescue image built with the image: the same kernel and initramfs as the UKI, with the word `pv_efiab_rescue` added to the kernel command line. Pantavisor never writes it. The rescue image is described in [Rescue](#uefi-ab-rescue).

To install an [update](updates.md), Pantavisor writes the new UKI and revision to the partition that does not hold the committed revision, and selects it for the next boot only with the `BootNext` EFI variable. Once the revision is [committed](updates.md#done), that partition moves to the front of `BootOrder`. If the new revision fails, the firmware falls back to `BootOrder`, which still starts the previous partition, and Pantavisor [rolls back](updates.md#error). If the device boots the other partition while this one holds the committed revision, as after a power cut during the commit, Pantavisor moves the committed partition to the front of `BootOrder` and reboots into it.

[Devmode](devmode.md) uses the same try and never commits it. A new devmode revision is written over the partition of the running try, never over the committed one. Before a reboot that devmode asks for, Pantavisor sets `BootNext` to the partition holding the devmode revision again. `BootOrder` is not changed, so a reset or a power loss boots the committed partition, and the devmode revision is marked as [rolled back](devmode.md#fallback-to-the-last-commit).

Pantavisor creates its `Boot####` entries when they are missing: `Pantavisor A` and `Pantavisor B` for the two UKIs, and `Pantavisor rescue A` and `Pantavisor rescue B` for the two rescue images. `BootOrder` lists the committed slot, the other slot, the two rescue entries, and then the entries that are not Pantavisor's. It knows which partition booted from the `LoaderDevicePartUUID` EFI variable, so the UKI stub must set it, as [systemd-stub](https://www.freedesktop.org/software/systemd/man/latest/systemd-stub.html) does.

If the partition that did not boot cannot be mounted, Pantavisor keeps running the revision that booted and refuses to install updates until that partition can be read again on a later boot.

This mode can be tuned up with the following [config keys](../reference/pantavisor-configuration.md):

* `PV_BOOTLOADER_A_PART_NAME`
* `PV_BOOTLOADER_B_PART_NAME`
* `PV_BOOTLOADER_A_MOUNT_POINT`
* `PV_BOOTLOADER_B_MOUNT_POINT`

The boot entries and Pantavisor's own variables, `pv_rev` and `pv_try`, can be listed from the [debug shell](../../meta-pantavisor/getting-started/operate/device-access/serial-port.md):

```
ls /sys/firmware/efi/efivars | grep -E '^(Boot|pv_)'
```

#### Rescue {#uefi-ab-rescue}

A device ends up in the rescue image when the firmware finds neither slot bootable: after the EFI variables were wiped, or when both UKIs fail to load. The rescue entries come after the two slots in `BootOrder`, so the device reaches rescue only when neither slot's UKI loads. The rescue image runs no containers. It picks a revision, installs its UKI on a slot, and reboots into it as a try. Pantavisor keeps two files in [storage](storage.md) for this:

```
cat /storage/boot/efiab.txt
cat /storage/boot/efiab-rescue.txt
```

* `efiab.txt` holds the committed revision, one line. It is written at every commit.
* `efiab-rescue.txt` is only there while rescue is working. It has `try=<revision>` for the attempt in flight, and one `failed=<revision>` line for each revision rescue gave up on. It is removed at the next commit, and after a normal boot of the committed revision.

Rescue first marks a `try=` revision from the last run as failed. It then picks the first revision that is not failed and that passes its checks: the committed revision, then the newest revision that has `.pv/done`, and the factory revision `0` last when the device never committed an update. A revision passes when `trails/<rev>/.pv/done` exists, its state signature verifies, and `trails/<rev>/.pv/pantavisor.efi` matches the hash in its state. A revision that fails a check is marked failed with the reason on the console.

If no revision is left, rescue stops with an error on the console and does not reboot:

```
efiab: rescue: no revision left to boot (failed: 12 11 0); this device needs to be reflashed
```

The trail layout, `.pv/done`, `.pv/pantavisor.efi`, `efiab.txt`, `efiab-rescue.txt`, and the `pv_try` and `pv_rev` variables with their GUID are a fixed interface: rescue images already on devices rely on them.

## Boot assets

The boot image of a revision is named in `bsp/run.json`; the keys and the order they are read in are listed in [State Format → BSP](../reference/pantavisor-state-format-v2.md#2-bsp-bsprunjson). The [uefi-ab](#uefi-ab) bootloader type boots a `uki`, a [Unified Kernel Image](https://uapi-group.org/specifications/specs/unified_kernel_image/) (kernel, initrd and command line in one EFI binary), which other types ignore, so one BSP can ship both:

```json
"bsp/run.json": {
    "uki": "pantavisor.efi",
    "firmware": "firmware.squashfs",
    "modules": "modules.squashfs"
}
```

Pantavisor hardlinks the boot image into the revision's trail, where it can be inspected on the device:

```
/storage/trails/<rev>/.pv/pantavisor.efi
```

## Reference

- [State Format → BSP](../reference/pantavisor-state-format-v2.md#2-bsp-bsprunjson) — every `bsp/run.json` field
- [State Format → Drivers](../reference/pantavisor-state-format-v2.md#3-drivers-bspdriversjson) — the `bsp/drivers.json` alias map
- [Configuration](../reference/pantavisor-configuration.md#summary) — `PV_BOOTLOADER_*` and `PV_SYSTEM_DRIVERS_LOAD_EARLY_AUTO`

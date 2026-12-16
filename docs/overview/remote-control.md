---
title: "Remote Control"
sidebar_position: 8
description: "Pantacor Hub client, cloud-initiated updates, and other remote controllers."
---
# Remote Control

This page is for explaining cloud-oriented ways of controlling your Pantavisor devices.

## Pantacor Hub

[Pantacor Hub](https://hub.pantacor.com) is our remote device state management system. It's optional — Pantavisor updates fully standalone over the local network without it. Pantahub is also open source and self-hostable; see [Project, licensing, and governance](/meta-pantavisor/getting-started/licensing) for the license split and what's commercial vs. open.

To interact with Pantacor Hub, you can either use the [web user interface](https://hub.pantacor.com), the [API](https://github.com/pantacor/pantahub-base) or the [pvr CLI tool](https://github.com/pantacor/pvr).

### Pantacor Hub Client

Pantavisor includes a build-in Pantacor Hub client which is [enabled by default](../reference/pantavisor-configuration.md#summary) (`PV_CONTROL_REMOTE`, default `1`). To begin remote control and monitoring of devices with [Pantacor Hub](https://hub.pantacor.com), it is necessary to create an account and [claim the device to it](../../meta-pantavisor/getting-started/operate/device-access/remote-pantahub.md). From that moment on, the device will be attached to that account and will try to keep the connection with Pantacor Hub opened, except if a [local revision](../reference/pantavisor-commands.md#steps) is installed. In that case, the device will turn to [local control](local-control.md) until a [go remote command](../reference/pantavisor-commands.md#commands) is issued:

```bash
pvcontrol cmd go-remote
```

This behavior can be avoided with the [remote always configuration](../reference/pantavisor-configuration.md#summary) (`PV_CONTROL_REMOTE_ALWAYS`, default `0`).

The owner of a claimed device can also lock its identity in Pantacor Hub and request a reset in order to renew device credentials. The device reboots into a temporary local revision, `locals/identity-reset`, while the rest of the revisions are cleaned up from disk to start fresh. Then, it drops its old credentials, registers again as a new device linked to the old one and is left again ready for claiming. Unlike other local revisions, `locals/identity-reset` keeps communication with Pantacor Hub even when remote always is disabled, so the device stays reachable across reboots until the new owner deploys a revision. Identity reset is not available when remote control is disabled (`PV_CONTROL_REMOTE=0`).

The main features offered by remote control are:

* Keeping the device up to date: the [revisions](revisions.md) form a trail of steps in Pantacor Hub. This trail is ordered according to the time of [deploying](../../meta-pantavisor/getting-started/develop/cli-tools/workflows.md) and will be consumed by Pantavisor step by step. After founding a new step, Pantavisor will parse the [revision State JSON](../reference/pantavisor-state-format-v2.md), download the artifacts into the [storage](storage.md#trails-and-objects) and [transition](updates.md) to the new revision.
* Sending [device metadata](storage.md#device-metadata) and receiving [user metadata](storage.md#user-metadata).
* Sending logs: sending [stored logs](storage.md#logs) up. With `PV_LOG_PUSH` on and the [file tree](storage.md#file-tree) output enabled, the client sends the lines of the running revision as they are written, and then the ones left unsent in the other revisions, highest number first. Local revisions are not pushed.

#### State Machine

The client state machine goes through the following stages:

![](images/state-phclient.png)

:::note
All states are independent from the [Pantavisor state machine](pantavisor-architecture.md#state-machine), but all their associated processes are run from its WAIT state.
:::

:::note
The client state can be consulted at any moment via [device metadata](../reference/pantavisor-metadata.md#device-metadata).
:::

* **init**: means we are in remote mode and the client has been initialized.
* **register**: device has not been claimed yet, so it asks the Hub for pre-claiming temporary ones. Those are kept on disk until the device is claimed.
* **login**: device is using its credentials to start a session with Hub. This is where Pantavisor checks if an [identity reset](#pantacor-hub-client) has been issued from Hub.
* **reset confirm**: the new identity has been claimed and the device is confirming to Hub that an [identity reset](#pantacor-hub-client) has been successfully concluded. If Hub reports the new identity as unclaimed, the reset is dropped instead.
* **claim**: device is registered and waiting to be [claimed](../../meta-pantavisor/getting-started/operate/device-access/remote-pantahub.md#1--claim-the-device0). Claiming only progresses while the running revision is DONE.
* **wait hub**: device is asking Hub whether its running revision is already in its trail, which means Hub comms work and the device is claimed.
* **prep sync**: objects that [checksum validation](storage.md#integrity) did not cover are hashed. The ones that no longer match their ID, such as writable images, are left out. The device then asks Hub for an upload URL for each object.
* **sync objects**: device is uploading the [artifacts](revisions.md) that are not yet present in Hub.
* **sync state**: device is posting its [state JSON](revisions.md) to Hub, which becomes the first step of its trail.
* **report**: an update finished and device will continue uploading devmeta, downloading usrmeta while reporting its update status. It also pushes current logs.
* **idle**: device has checked all objects and state JSON is in the cloud. This is where the device will spend most of its time, pushing current and pending previous logs, uploading devmeta, downloading usrmeta and waiting for new updates.
* **prep download**: a new update (same as a new state JSON) has been received and the device will now download the object metadata information for each of its objects. This includes object size, sha and download URL. It keeps pushing current logs.
* **download**: all object metadata is now on memory and we can proceed dowloading all objects that are not already installed in disk (for a sense of scale, see [meta-pantavisor's firmware size guide](https://docs.pantavisor.io/development/meta-pantavisor/getting-started/solutions/firmware-size)). Then we will continue with progressing to the new revision. It keeps pushing current logs.

#### Proxy

Setting `PH_CREDS_PROXY_HOST` and `PH_CREDS_PROXY_PORT` [configuration keys](../reference/pantavisor-configuration.md#summary) sends Hub traffic through a proxy. Which kind of proxy depends on `PH_CREDS_PROXY_NOPROXYCONNECT`:

* **Forward proxy** (`0`, the default): the device opens a plain TCP connection to the proxy and asks with an HTTP `CONNECT` to open a tunnel to the Hub. TLS then runs end to end through that tunnel.
* **Reverse proxy** (`1`): the device talks TLS straight to the proxy as if it were the Hub. Exception being object downloads and uploads, which go directly to the storage addresses the Hub hands out.

#### Hub address

`PH_CREDS_HOST` takes a hostname or an IP address. When it is an IP address, the Hub certificate is matched against it in a way that depends on the Mbed TLS version:

* 2.28 matches only `dNSName` entries in the Subject Alternative Name and, without any, the common name. `iPAddress` entries are ignored.
* 3.6 up to 3.6.7 tries `dNSName` entries, then `iPAddress` entries, and falls back to the common name.
* 3.6.8 and later match an IP address only against `iPAddress` entries, never the common name or `dNSName` entries.

To work with every Mbed TLS version Pantavisor builds with, list the address both as an `iPAddress` entry and as a `dNSName` entry (or common name). The same applies to `PH_CREDS_PROXY_HOST` with a reverse proxy, since that is the host the device speaks TLS to; with a forward proxy the TLS peer is `PH_CREDS_HOST`. Check what a certificate holds with:

```bash
openssl x509 -in hub.crt -noout -ext subjectAltName
```

## Other Remote Controllers

It is also possible to control Pantavisor using any other server. For that, it is necessary to implement a container that performs the communication between the server itself and [Pantavisor](local-control.md).

One example of this kind of setup is our [Azure IoT Hub client](https://github.com/Azure/iot-hub-device-update/tree/contributor/pantacor%2FPVContainer-ci).

## Reference

- [Configuration](../reference/pantavisor-configuration.md#summary) — every `PH_*` key, plus `PV_CONTROL_REMOTE` and `PV_CONTROL_REMOTE_ALWAYS`
- [Metadata](../reference/pantavisor-metadata.md) — what the device reports up and what it reads back down
- [State Format](../reference/pantavisor-state-format-v2.md) — the revision format the trail is made of

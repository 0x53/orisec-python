# Orisec CP Series — Local UDP Protocol (10101)

Reverse-engineered protocol documentation and Python tools for integrating an **Orisec CP series alarm panel** directly over your local network, without going through the Orisec cloud.

Tested on a **CP20** with a **CM2-IP-WiFi** ethernet module.

## Background

The Orisec ControlPlus app communicates via a cloud relay (app → Orisec servers → panel), but the panel also listens on **UDP port 10101** for direct local connections. This project documents that local protocol and provides tools to:

- Listen for motion events per zone
- Read zone names, zone count, area names, serial number
- Understand panel status

This is useful for integrating the panel into Home Assistant or any other local automation platform without relying on the Orisec cloud.

## Reference Documentation

| Resource | Link |
|---|---|
| CM2 Module Installation Manual | https://www.security-systems.nl/wp-content/uploads/downloads/INS124-CM2-Module-Installation_manuals.pdf |
| CP Master User Guide | https://www.ashtonalarms.co.uk/wp-content/uploads/2021/08/Orisec-CP-10-CP-20-CP-30-CP-50-CP-100-CP-200-Master-User-Guide.pdf |
| ControlPlus App User Guide | https://tamarsecurity.co.uk/wp-content/uploads/2021/09/Orisec-ControlPlus-App-User-Guide-A5.pdf |
| Orisec2MQTT (community packet replay) | https://github.com/nmc888/Orisec2MQTT/blob/main/flow.json |

## Protocol

### Message Format

Every UDP datagram is a single protocol message:

```
uint16 LE   total_length    includes this field, all submessages, and CRC
[submessage ...]            one or more submessages, packed back-to-back
uint16 LE   crc             CRC-16/XMODEM over everything except the CRC itself
```

### Submessage Format

```
uint16 LE   cmd_id          command identifier
uint16 LE   start           start index, 1-based (always 1 in captures so far)
uint16 LE   count           number of items requested/returned
uint16 LE   data_len        payload byte length
[data_len bytes]            payload (omitted when data_len = 0)
```

### Protocol Pattern

- The client packs one or more submessages into a single UDP datagram and sends it to the panel on port 10101.
- **Read request**: `data_len=0`. The panel echoes back the same `cmd_id` with `data_len>0` and the data filled in.
- **Write/action**: `data_len>0` in the client message (e.g. Login sends the PIN as the payload).
- Multiple commands can be batched in one message.
- Sessions appear to require a periodic keepalive (cmd `0x0006`) or regular polling to stay alive.

### CRC

CRC-16/XMODEM — polynomial `0x1021`, init `0xFFFF`, no reflection, no final XOR. Covers all bytes of the message except the trailing 2-byte CRC itself.

### Known Commands

| CMD ID | Name | Direction | Notes |
|--------|------|-----------|-------|
| `0x0001` | Login | C→P, P→C | Client sends ASCII PIN as payload; panel ACKs with `data_len=0` |
| `0x0002` | Session Info | P→C | 34-byte block returned after login (permissions?) |
| `0x0003` | Panel Status | P→C | 14 bytes — arm state and flags (byte meaning TBD) |
| `0x0006` | Keepalive | C→P | Client sends `01 00 02 04`; keeps session active |
| `0x0014` | Info Request | C→P | Sent alongside Login; no payload |
| `0x0063` | Info Response | P→C | 4 bytes: `uint16 ?`, `uint16 model` (e.g. `0x0014` = 20 → CP20) |
| `0x0262` | Serial Number | P→C | ASCII string e.g. `"CPD00002838GB000"` |
| `0x045A` | Max Zones | P→C | `uint16` — e.g. 20 |
| `0x0460` | Zone Names | P→C | Null-terminated ASCII strings, one per zone |
| `0x083E` | Area Names | P→C | Null-terminated ASCII strings, one per area |
| `0x0842` | Area Count | P→C | `uint16` |
| `0x0DBA` | Unknown | P→C | `uint16` |
| `0x0DD4` | Unknown | P→C | 3 bytes (all `0x00` in captures) |
| `0x1E2C` | Unknown | P→C | `uint16` |
| `0x2462` | Zone Count | P→C | `uint16` — number of configured zones |
| `0x2850` | Zone Status | P→C | 1 byte per zone (count=50 → 50 bytes); non-zero = zone active |
| `0x277E` | **Motion Events** | P→C | **2 bytes per zone** (count=20 → 40 bytes); non-zero = motion detected |

### Login Sequence

1. Client sends a message containing:
   - `0x0001` (Login): payload = ASCII PIN digits (e.g. `"1234"`)
   - `0x0014` (Info Request): payload = empty
2. Panel responds with:
   - `0x0001`: `data_len=0` — ACK (if PIN correct)
   - `0x0063`: 4-byte Info Response — second `uint16` is the model number

### Motion Polling

Poll cmd `0x277E` with `count=20` (max zones). The panel returns 40 bytes — 2 bytes per zone, little-endian `uint16`. A non-zero value means motion is currently detected in that zone.

## Traffic Capture

To intercept traffic between the ControlPlus app and the panel, redirect the app to your machine and forward to the real panel:

```bash
socat -x UDP4-LISTEN:10101,fork,reuseaddr UDP4:<panel-ip>:10101 2>&1 | tee capture.log
```

Capture to pcap for analysis with `orisec.py`:

```bash
tcpdump -i any -w capture.pcapng udp port 10101
```

## Scripts

### `motion_listener.py`

Connects to the panel, logs in, and polls for motion events once per second. Prints a timestamped line whenever a zone changes state.

```bash
python3 motion_listener.py <panel-ip> <pin>
```

Example output:

```
Connected to 192.168.1.x:10101
Panel: CP20
Login OK
Monitoring 5 zones — polling every 1.0s

[14:32:07] ** MOTION ** Zone 1
[14:32:09]    clear    Zone 1
```

On repeated UDP timeouts the script automatically re-authenticates.

### `orisec.py`

Parses pcap captures of 10101/UDP traffic. Two modes:

```bash
python3 orisec.py capture.pcapng dump      # decode every packet in order
python3 orisec.py capture.pcapng analyze   # summarise commands, state changes, app writes
```

The `analyze` mode is especially useful for spotting which commands have changing payloads (i.e. carry real-time state) across a long capture.

### `xmodem.py`

Pure-Python CRC-16/XMODEM implementation. Dependency of the other two scripts.
Copyright (C) Gennady Trafimenkov, 2011. Licensed under the GNU Lesser General Public License v3 or later. The file is included here unmodified; the license header is preserved within it.

## What's Still Unknown

- **`0x0003` Panel Status** (14 bytes): which bits/bytes encode arm/disarm state and which areas are armed is not yet decoded.
- **`0x2850` Zone Status** vs **`0x277E` Motion Events**: both report per-zone data but with different granularity. The exact semantic difference is unclear.
- The `start` and `count` fields in submessage headers — `start` is always 1 in captures so far; `count` meaning varies by command (sometimes items requested, sometimes items returned).

## Home Assistant Integration

The eventual goal is a custom HA integration that:

1. Runs `motion_listener.py` logic as a background service
2. Publishes motion events to MQTT (or directly via HA's Python API)
3. Decodes arm/disarm state from `0x0003` and exposes it as an alarm control panel entity

Contributions welcome.

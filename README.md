# Moondrop Space Travel — Bluetooth Protocol Reverse Engineering & Linux EQ Controller

Reverse engineering the **Moondrop Space Travel** TWS Bluetooth control protocol (GAIA v4 over Bluetooth Classic RFCOMM/SPP) using Android Bluetooth HCI Snoop Logs and Wireshark, accompanied by a **zero-dependency Python CLI controller for Linux**.

> **Inspiration**: Adapted from Matt Brown's IoT Bluetooth reverse-engineering workflow ([*Reversing Bluetooth Packets for Smart Home Device Freedom*](https://youtu.be/imjZJNOSXHk)), applied to a dual-mode Bluetooth Classic TWS device that lacks an official Linux companion app.

---

## Table of Contents

- [Overview & Key Findings](#overview--key-findings)
- [Step-by-Step Reverse Engineering Walkthrough](#step-by-step-reverse-engineering-walkthrough)
  - [1. Enable Android Developer Mode](#1-enable-android-developer-mode)
  - [2. Enable Bluetooth HCI Snoop Log](#2-enable-bluetooth-hci-snoop-log)
  - [3. Capture & Export Log via ADB](#3-capture--export-log-via-adb)
  - [4. Protocol Filtering in Wireshark (`btspp`)](#4-protocol-filtering-in-wireshark-btspp)
  - [5. Differential Analysis of EQ Commands](#5-differential-analysis-of-eq-commands)
- [Tagged Protocol & Command Mapping](#tagged-protocol--command-mapping)
- [Linux CLI Controller Usage](#linux-cli-controller-usage)
- [Security Boundary Analysis](#security-boundary-analysis)
- [Disclaimer & Ethics](#disclaimer--ethics)

---

## Overview & Key Findings

Unlike pure BLE smart home devices (which expose GATT characteristics over `btatt`), the **Moondrop Space Travel** exchanges companion-app commands (**MOONDROP Link**) over **Bluetooth Classic Serial Port Profile (SPP / RFCOMM Channel 1)** using **GAIA v4** binary framing:

```mermaid
flowchart LR
    A["Android Phone\n(MOONDROP Link)"] -->|"Bluetooth Classic\nRFCOMM Ch 1 (btspp)"| B["Moondrop Space Travel\n(GAIA v4 Plaintext)"]
    A -.->|"HCI Snoop Log\n(Pre-Encryption)"| C["btsnoop_hci.log\n(Wireshark)"]
    C -->|"Protocol Decoding"| D["moondrop_eq.py\n(Linux stdlib AF_BLUETOOTH)"]
    D -->|"RFCOMM Ch 1"| B
```

* **`[TRANSPORT]`**: Bluetooth Classic SPP (`UUID 00001101-0000-1000-8000-00805f9b34fb`), **RFCOMM Channel `1`** (`btatt` = `0` frames, `btspp` = control channel).
* **`[FRAMING]`**: Plaintext big-endian **GAIA v4** packets (`SOF=0xFF`, `Ver=0x04`, `Vendor=0x001D`), no application-layer encryption or custom checksum (relies on Bluetooth Classic pairing/Link Key + L2CAP/RFCOMM CRC).
* **`[TOOLING]`**: Controlled natively on Linux with Python's built-in `socket.AF_BLUETOOTH` (`BTPROTO_RFCOMM`) — **zero external dependencies**.

---

## Step-by-Step Reverse Engineering Walkthrough

### 1. Enable Android Developer Mode

On Android (tested on Xiaomi HyperOS / Android 16), open **Settings → About phone** and tap **OS Version** (*Versi OS*) 7 times until Developer Mode is unlocked:

<p align="center">
  <img src="docs/images/01-android-developer-mode.png" alt="Enable Android Developer Mode" width="320">
</p>

### 2. Enable Bluetooth HCI Snoop Log

Open **Settings → Additional Settings → Developer Options** (*Opsi developer*), ensure **Developer Options** (*Opsi pengembang*) is ON, then set **Enable Bluetooth HCI snoop log** (*Log Bluetooth HCI snoop*) to **Enabled** (*Diaktifkan*). Toggle Bluetooth OFF and ON once so the stack begins writing a clean log.

> **Why HCI Snoop Log?** Android captures Bluetooth frames at the Host Controller Interface layer **before link-layer encryption**, letting us inspect plaintext SPP/GATT payloads without dedicated RF sniffer hardware.

<p align="center">
  <img src="docs/images/02-android-hci-snoop-log.png" alt="Enable Bluetooth HCI Snoop Log" width="320">
</p>

### 3. Capture & Export Log via ADB

1. Pair and connect **Moondrop Space Travel** to the phone (keep media playback paused to avoid A2DP audio noise).
2. Open **MOONDROP Link** and switch EQ presets sequentially (*Reference / Basshead / Monitor*) with ~3–5 seconds between clicks.
3. Extract `btsnoop_hci_*.log` on a **non-rooted** Android device via `adb bugreport`:

```bash
adb bugreport bugreport.zip
unzip -j bugreport.zip "FS/data/misc/bluetooth/logs/btsnoop_hci_*.log" -d ./captures/
```

*(Never commit raw `.log` or `.zip` files to Git — they contain real Bluetooth MAC addresses and device metadata.)*

### 4. Protocol Filtering in Wireshark (`btspp`)

Open the extracted `btsnoop_hci_*.log` in **Wireshark**. Filtering by `btatt` yields `0` frames, confirming the companion app does **not** use BLE GATT. Switching to display filter **`btspp`** isolates all 62 control frames on **RFCOMM Channel `1`**, beginning with the GAIA v1 → v4 handshake (`Frame #721`):

![Wireshark btspp filter and handshake frame](docs/images/03-wireshark-btspp-filter.png)

### 5. Differential Analysis of EQ Commands

Narrowing the Wireshark filter to the EQ-switching window (`btspp && frame.number >= 1170`) exposes the exact request, ACK, and notification sequence for every preset change. Inspecting `Frame #1217` clearly reveals the 9-byte `Set EQ` payload **`ff 04 00 01 00 1d 0a 03 02`**:

![Wireshark EQ packet differential analysis](docs/images/04-wireshark-eq-analysis.png)

---

## Tagged Protocol & Command Mapping

### `[GAIA_V4_HEADER]` Frame Layout

```text
Offset:   0     1     2..3      4..5       6..7       8..N
Bytes:  [FF]  [04]  [LL LL]   [00 1D]    [CC CC]   [Payload...]
         │     │       │         │          │           └─ Variable payload (length = LL LL)
         │     │       │         │          └─ 16-bit Command ID: (Feature<<9 | PDU_Type<<7 | Specific_ID)
         │     │       │         └─ Vendor ID (0x001D; 0x000A during initial handshake)
         │     │       └─ Payload length (uint16 big-endian)
         │     └─ GAIA Protocol Version (0x04)
         └─ Start of Frame (0xFF)
```

### `[PDU_TYPE]` 2-Bit Encoding (Bits 8..7 of Command ID)

| Tag | Bits | Example (Feature `0x05`) | Meaning |
| :--- | :---: | :---: | :--- |
| `[PDU_CMD]` | `00` | `0x0A02` / `0x0A03` | Host → TWS Command / Request |
| `[PDU_NTF]` | `01` | `0x0A81` | TWS → Host Unsolicited Notification |
| `[PDU_RSP]` | `10` | `0x0B02` / `0x0B03` | TWS → Host Response / ACK |
| `[PDU_ERR]` | `11` | `0x0B8x` | Error Response |

### `[CMD_MAPPING]` Captured Command Table

| Tag | Feature | Direction | Hex Payload | Decoded Meaning |
| :--- | :---: | :---: | :--- | :--- |
| `[PROTO_HANDSHAKE]` | Core (`0x000A`) | Host → TWS | `ff01 0000 000a 0300` | Negotiate GAIA v4 session |
| `[PROTO_HANDSHAKE_RSP]` | Core (`0x000A`) | TWS → Host | `ff04 0004 000a 8300 00040301` | Handshake ACK (GAIA v4 active) |
| `[F00_BASIC_FEATURES]` | `0x00` | Host → TWS | `ff04 0000 001d 0001` | Query supported GAIA features (`RSP: 0x0101`) |
| `[F00_BASIC_VERSION]` | `0x00` | Host → TWS | `ff04 0000 001d 0005` | Query firmware/GAIA version (`RSP: 0x0105` → ASCII `"1.0.0"`) |
| `[F00_BASIC_REG_NTF]` | `0x00` | Host → TWS | `ff04 0001 001d 0007 <feat>` | Register notifications for feature `<feat>` (`00/01/03/05/06`) |
| `[F01_DEVICE_INFO]` | `0x01` | Host → TWS | `ff04 0000 001d 0202` | Query device metadata / identifier (`RSP: 0x0302`) |
| `[F05_EQ_GET]` | `0x05` | Host → TWS | `ff04 0000 001d 0a02` | Read active EQ preset (`RSP: ff04 0001 001d 0b02 <id>`) |
| `[F05_EQ_SET]` | `0x05` | Host → TWS | `ff04 0001 001d 0a03 <id>` | Set active EQ preset (`RSP: 0b03 01` + `NTF: 0a81 <id>`) |
| `[F05_EQ_NTF]` | `0x05` | TWS → Host | `ff04 0001 001d 0a81 <id>` | Notification confirming active EQ changed to `<id>` |

### `[EQ_PRESET_MAPPING]` Verified EQ Preset IDs

| Tag | Preset Byte | Preset Name | Full `Set EQ` Hex Frame |
| :--- | :---: | :--- | :--- |
| `[EQ_00]` | `0x00` | **Reference** | `ff040001001d0a0300` |
| `[EQ_01]` | `0x01` | **Basshead** | `ff040001001d0a0301` |
| `[EQ_02]` | `0x02` | **Monitor** | `ff040001001d0a0302` |

---

## Linux CLI Controller Usage

### Prerequisites

* Linux with **BlueZ** (`bluetoothctl`) and **Python 3.9+** compiled with `AF_BLUETOOTH` support (standard on Arch, Ubuntu, Fedora, Debian).
* **No `pip` packages required.**

### Pair & Run

```bash
# 1. Pair your Moondrop Space Travel once via BlueZ
bluetoothctl pair AA:BB:CC:11:22:33
bluetoothctl trust AA:BB:CC:11:22:33
bluetoothctl connect AA:BB:CC:11:22:33

# 2. Export your device MAC (or pass -m / --mac on each call)
export MOONDROP_MAC="AA:BB:CC:11:22:33"

# 3. Control EQ & connection from terminal
./moondrop_eq.py version
./moondrop_eq.py get
./moondrop_eq.py set reference    # or: set 0
./moondrop_eq.py set basshead     # or: set 1
./moondrop_eq.py set monitor      # or: set 2
./moondrop_eq.py raw ff040000001d0001
./moondrop_eq.py disconnect
./moondrop_eq.py connect
```

### Live Demo Output

![CLI Controller Live Demo](docs/images/05-cli-controller-demo.png)

---

## Security Boundary Analysis

Comparing the attack surface of an **unauthenticated BLE IoT plug** (from Matt Brown's video) against **Bluetooth Classic TWS** highlights why transport-layer security matters:

| Security Dimension | Unauthenticated BLE Smart Plug | Moondrop Space Travel (TWS) |
| :--- | :--- | :--- |
| **Transport** | BLE GATT (`btatt`), continuously advertising | Bluetooth Classic SPP (`btspp` / RFCOMM Ch 1) |
| **Link-Layer Auth** | None — open to any nearby BLE client | **Mandatory SSP Pairing + Link Key** |
| **App-Layer Auth** | Weak static replayable handshake | Plaintext GAIA v4 (delegates auth to Bluetooth Classic) |
| **Public Exposure** | High when idle (unauthenticated control possible) | Low — unpaired third parties cannot open RFCOMM or force-connect |

---

## Disclaimer & Ethics

This research and tooling were conducted exclusively on personal hardware for **educational purposes and Linux interoperability**. Do not capture traffic from or attempt to connect to Bluetooth devices you do not own or have explicit permission to test.

## License

[MIT](LICENSE)

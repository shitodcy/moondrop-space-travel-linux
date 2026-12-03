#!/usr/bin/env python3
"""Zero-dependency Linux RFCOMM controller for Moondrop Space Travel (GAIA v4 over SPP)."""
import argparse
import errno
import os
import socket
import subprocess
import sys
import time

# --- [TRANSPORT] Bluetooth Classic SPP over RFCOMM ---
RFCOMM_CHANNEL = 1

# --- [GAIA_V4_HEADER] Frame: [FF] [04] [LEN:2B] [VENDOR:2B] [CMD:2B] [PAYLOAD] ---
GAIA_SOF = 0xFF
GAIA_VERSION = 0x04
GAIA_VENDOR_ID = 0x001D

# --- [PROTO_HANDSHAKE] Initial GAIA v1 -> v4 negotiation ---
PKT_HANDSHAKE = bytes.fromhex("ff010000000a0300")  # -> RSP: ff040004000a830000040301

# --- [CMD_MAPPING] Verified GAIA v4 Command IDs (Feature << 9 | PDU_Type << 7 | Specific_ID) ---
COMMANDS = {
    "BASIC_GET_FEATURES": "ff040000001d0001",  # [F00_BASIC]  PDU=CMD  ID=0x01 -> RSP 0x0101
    "BASIC_GET_VERSION":  "ff040000001d0005",  # [F00_BASIC]  PDU=CMD  ID=0x05 -> RSP 0x0105 (ASCII "1.0.0")
    "DEVICE_GET_INFO":    "ff040000001d0202",  # [F01_DEVICE] PDU=CMD  ID=0x02 -> RSP 0x0302
    "EQ_GET_PRESET":      "ff040000001d0a02",  # [F05_EQ]     PDU=CMD  ID=0x02 -> RSP 0x0B02 <preset>
    "EQ_SET_PRESET_PFX":  "ff040001001d0a03",  # [F05_EQ]     PDU=CMD  ID=0x03 -> RSP 0x0B03 01 + NTF 0x0A81 <preset>
}

# --- [EQ_PRESET_MAPPING] Verified 1-byte preset IDs for Moondrop Space Travel ---
EQ_NAMES = {
    0: "reference",  # [EQ_00] 0x00 -> Reference
    1: "basshead",   # [EQ_01] 0x01 -> Basshead
    2: "monitor",    # [EQ_02] 0x02 -> Monitor
}
EQ_LOOKUP = {**{str(k): k for k in EQ_NAMES}, **{v: k for k, v in EQ_NAMES.items()}}


def rfcomm_connect(mac: str) -> socket.socket:
    for attempt in range(3):
        sock = socket.socket(socket.AF_BLUETOOTH, socket.SOCK_STREAM, socket.BTPROTO_RFCOMM)
        sock.settimeout(3.0)
        try:
            sock.connect((mac, RFCOMM_CHANNEL))
            return sock
        except OSError as e:
            sock.close()
            if e.errno == errno.EBUSY and attempt < 2:
                time.sleep(0.4)
                continue
            raise
    raise RuntimeError("Unreachable")


def send(sock: socket.socket, payload: bytes) -> bytes:
    print(f"TX: {payload.hex()}")
    sock.sendall(payload)
    try:
        rx = sock.recv(256)
        print(f"RX: {rx.hex()}")
        return rx
    except TimeoutError:
        print("RX: <timeout>")
        return b""


def main() -> None:
    p = argparse.ArgumentParser(description="Moondrop Space Travel EQ controller (GAIA v4 / RFCOMM)")
    p.add_argument("-m", "--mac", default=os.environ.get("MOONDROP_MAC"), help="TWS MAC address (or set MOONDROP_MAC)")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("get", help="Read active EQ preset")
    s_set = sub.add_parser("set", help="Set EQ preset (0/1/2 or reference/basshead/monitor)")
    s_set.add_argument("preset", choices=sorted(EQ_LOOKUP))
    sub.add_parser("version", help="Read GAIA app/firmware version string")
    s_raw = sub.add_parser("raw", help="Send raw hex GAIA payload")
    s_raw.add_argument("hex_payload")
    sub.add_parser("connect", help="Connect TWS via bluetoothctl")
    sub.add_parser("disconnect", help="Disconnect TWS via bluetoothctl")
    args = p.parse_args()

    if not args.mac:
        p.error("MAC address required: pass --mac AA:BB:CC:11:22:33 or export MOONDROP_MAC")

    if args.cmd in ("connect", "disconnect"):
        sys.exit(subprocess.run(["bluetoothctl", args.cmd, args.mac]).returncode)

    if args.cmd == "get":
        pkt = bytes.fromhex(COMMANDS["EQ_GET_PRESET"])
    elif args.cmd == "set":
        preset_id = EQ_LOOKUP[args.preset]
        pkt = bytes.fromhex(f"{COMMANDS['EQ_SET_PRESET_PFX']}{preset_id:02x}")
    elif args.cmd == "version":
        pkt = bytes.fromhex(COMMANDS["BASIC_GET_VERSION"])
    else:
        pkt = bytes.fromhex(args.hex_payload)

    with rfcomm_connect(args.mac) as sock:
        send(sock, PKT_HANDSHAKE)
        rx = send(sock, pkt)
        if args.cmd == "get" and len(rx) >= 9 and rx[:8] == bytes.fromhex("ff040001001d0b02"):
            pid = rx[8]
            print(f"Active EQ: {pid} ({EQ_NAMES.get(pid, 'unknown')})")
        elif args.cmd == "set" and rx[:9] == bytes.fromhex("ff040001001d0b0301"):
            pid = EQ_LOOKUP[args.preset]
            print(f"EQ updated -> {pid} ({EQ_NAMES[pid]})")
        elif args.cmd == "version" and len(rx) >= 8 and rx[:8] == bytes.fromhex("ff040005001d0105"):
            print(f"Version: {rx[8:13].decode('ascii', errors='replace')}")


if __name__ == "__main__":
    main()

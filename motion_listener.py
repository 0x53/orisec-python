#!/usr/bin/env python3
"""
Orisec motion event listener.

Connects to the security panel on UDP 10101, logs in, and polls for
motion events using cmd 0x277E (2 bytes per zone, 20 zones max).
A non-zero value at a zone's 2-byte slot means motion is detected.

Usage:
    python3 motion_listener.py <panel-ip> <pin>

Example:
    python3 motion_listener.py 192.168.1.50 1234
"""

import socket
import struct
import time
import sys
import xmodem

PANEL_PORT = 10101
POLL_INTERVAL = 1.0       # seconds between polls
TIMEOUT_RETRIES = 3       # poll timeouts before re-login (UDP drops are normal)

CMD_LOGIN    = 0x0001
CMD_INFO_REQ = 0x0014
CMD_INFO_RSP = 0x0063
CMD_MOTION   = 0x277E
CMD_ZONES    = 0x2462     # Zone Count — uint16


def build_message(submessages):
    """Build a protocol message from submessages: [(cmd, start, count, payload), ...]"""
    inner = b''
    for cmd_id, start, count, payload in submessages:
        inner += struct.pack("<HHHH", cmd_id, start, count, len(payload))
        inner += payload
    total_len = 2 + len(inner) + 2
    msg = struct.pack("<H", total_len) + inner
    crc = xmodem.crc16xmodem(msg)
    msg += struct.pack("<H", crc)
    return msg


def parse_response(data):
    """Parse a response message, return dict of {cmd_id: payload}."""
    if len(data) < 4:
        return {}
    crc_calc = xmodem.crc16xmodem(data[:-2])
    crc_got = struct.unpack("<H", data[-2:])[0]
    if crc_calc != crc_got:
        print(f"  !! CRC mismatch (got 0x{crc_got:04X}, expected 0x{crc_calc:04X})")
        return {}
    inner = data[2:-2]
    result = {}
    off = 0
    while off + 8 <= len(inner):
        cmd_id, start, count, dlen = struct.unpack_from("<HHHH", inner, off)
        off += 8
        payload = inner[off:off + dlen]
        off += dlen
        result[cmd_id] = payload
    return result


def send_recv(sock, submessages):
    """Build, send, and parse a message. Returns {cmd_id: payload}."""
    msg = build_message(submessages)
    sock.send(msg)
    data = sock.recv(4096)
    return parse_response(data)


def drain_socket(sock):
    """Drain any stale data sitting in the UDP socket buffer."""
    sock.setblocking(False)
    try:
        while True:
            sock.recv(4096)
    except BlockingIOError:
        pass
    finally:
        sock.setblocking(True)
        sock.settimeout(5.0)


def login(sock, pin, max_attempts=10):
    """Authenticate with the panel. Returns model string on success, None on failure.

    The panel's login handshake can require multiple attempts:
    - The panel may not respond at all (timeout) if the session is cold
    - The panel may echo the PIN back (data_len > 0) before eventually ACKing (data_len = 0)
    We retry up to max_attempts times, handling both cases.
    """
    drain_socket(sock)
    login_msg = build_message([
        (CMD_LOGIN, 1, 1, pin.encode('ascii')),
        (CMD_INFO_REQ, 1, 1, b''),
    ])
    for attempt in range(max_attempts):
        try:
            sock.send(login_msg)
            data = sock.recv(4096)
            resp = parse_response(data)
        except socket.timeout:
            # Panel didn't respond — retry
            print(f"  Login attempt {attempt + 1}/{max_attempts} — no response, retrying...")
            continue

        if CMD_LOGIN not in resp:
            continue

        if len(resp[CMD_LOGIN]) != 0:
            # Panel echoed PIN back — it's waking up, retry immediately
            print(f"  Login attempt {attempt + 1}/{max_attempts} — panel waking up...")
            continue

        # ACK received (data_len = 0) — login succeeded
        model = None
        if CMD_INFO_RSP in resp:
            info = resp[CMD_INFO_RSP]
            if len(info) >= 4:
                _, model_num = struct.unpack_from("<HH", info)
                model = f"CP{model_num}"
        return model or "unknown"

    return None


def get_zone_count(sock):
    """Query the number of configured zones."""
    resp = send_recv(sock, [(CMD_ZONES, 1, 1, b'')])
    payload = resp.get(CMD_ZONES, b'')
    if len(payload) >= 2:
        return struct.unpack_from("<H", payload)[0]
    return 0


def get_motion_states(sock, num_zones):
    """Poll motion state for all zones. Returns dict {zone_index: uint16_value}."""
    resp = send_recv(sock, [(CMD_MOTION, 1, 20, b'')])
    payload = resp.get(CMD_MOTION, b'')
    states = {}
    for i in range(num_zones):
        off = i * 2
        if off + 2 <= len(payload):
            states[i] = struct.unpack_from("<H", payload, off)[0]
        else:
            states[i] = 0
    return states


def main():
    if len(sys.argv) < 3:
        print(f"Usage: {sys.argv[0]} <panel-ip> <pin>")
        sys.exit(1)

    panel_ip = sys.argv[1]
    pin = sys.argv[2]

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(5.0)
    sock.connect((panel_ip, PANEL_PORT))
    print(f"Connected to {panel_ip}:{PANEL_PORT}")

    model = login(sock, pin)
    if model is None:
        print("Login FAILED — check PIN")
        sys.exit(1)
    print(f"Login OK — Panel: {model}")

    num_zones = get_zone_count(sock)
    if num_zones == 0:
        print("Could not determine zone count — defaulting to 20")
        num_zones = 20
    else:
        print(f"Zone count: {num_zones}")

    prev_states = get_motion_states(sock, num_zones)
    print(f"\nMonitoring {num_zones} zones — polling every {POLL_INTERVAL}s\n")

    consecutive_timeouts = 0

    while True:
        try:
            curr_states = get_motion_states(sock, num_zones)
            consecutive_timeouts = 0

            for i in range(num_zones):
                prev = prev_states.get(i, 0)
                curr = curr_states.get(i, 0)
                if curr != prev:
                    timestamp = time.strftime("%H:%M:%S")
                    zone_label = f"Zone {i + 1}"
                    if curr != 0:
                        print(f"[{timestamp}] ** MOTION ** {zone_label}")
                    else:
                        print(f"[{timestamp}]    clear    {zone_label}")

            prev_states = curr_states
            time.sleep(POLL_INTERVAL)

        except socket.timeout:
            consecutive_timeouts += 1
            if consecutive_timeouts < TIMEOUT_RETRIES:
                continue
            print(f"{consecutive_timeouts} consecutive timeouts — re-logging in...")
            consecutive_timeouts = 0
            try:
                result = login(sock, pin)
                if result is not None:
                    print("Re-login OK")
                else:
                    print("Re-login failed, waiting 10s...")
                    time.sleep(10)
            except socket.timeout:
                print("Panel unreachable, waiting 10s...")
                time.sleep(10)

        except KeyboardInterrupt:
            print("\nStopped.")
            break

    sock.close()


if __name__ == "__main__":
    main()

import sys
import socket
import struct
import xmodem

# ============================================================
# Orisec Security Panel — Local UDP Protocol (port 10101)
# ============================================================
#
# MESSAGE FORMAT
# ──────────────
#   uint16 LE   total_length    includes this field, all submessages, and CRC
#   [submessage ...]            one or more, packed back-to-back
#   uint16 LE   crc             CRC-16/XMODEM over everything except the CRC
#
# SUBMESSAGE FORMAT
# ─────────────────
#   uint16 LE   cmd_id          command identifier
#   uint16 LE   start           start index, 1-based (always 1 in captures so far)
#   uint16 LE   count           number of items requested/returned
#   uint16 LE   data_len        payload byte length (0 = read request, >0 = data)
#   [data_len bytes]            payload (present only when data_len > 0)
#
# PROTOCOL PATTERN
# ────────────────
#   - Client packs one or more submessages into a single UDP message
#   - Read requests: data_len=0, panel echoes back the same cmd with data filled in
#   - Write/action requests: data_len>0 in the client message (e.g. Login sends PIN)
#   - Multiple commands can be batched in one message (bulk query)
#

# ── Known commands ──────────────────────────────────────────

COMMANDS = {
    0x0001: "Login",                # Client sends ASCII PIN; panel ACKs with data_len=0
    0x0002: "Session Info",         # 34-byte block returned after login (permissions?)
    0x0003: "Panel Status",         # 14 bytes — arm state/flags (meaning TBD)
    0x0006: "Keepalive",            # Client sends 01 00 02 04
    0x0014: "Info Request",         # Sent alongside Login (request only)
    0x0063: "Info Response",        # uint16 LE: ?, model (e.g. 0x14=20 → CP20)
    0x0262: "Serial Number",        # ASCII string e.g. "CPD00002838GB000"
    0x045A: "Max Zones",            # uint16
    0x0460: "Zone Names",           # Null-terminated ASCII strings
    0x0842: "Area Count",           # uint16
    0x083E: "Area Names",           # Null-terminated ASCII strings
    0x0DBA: "Unknown 0x0DBA",       # uint16
    0x0DD4: "Unknown 0x0DD4",       # 3 bytes (all 0x00 in captures)
    0x1E2C: "Unknown 0x1E2C",       # uint16
    0x2462: "Zone Count",           # uint16 — number of configured zones
    0x2850: "Zone Status",          # 1 byte per zone (count=50 → 50 bytes)
    0x277E: "Motion Events",        # 2 bytes per zone (count=20 → 40 bytes); non-zero = motion
}


def cmd_name(cmd_id):
    return COMMANDS.get(cmd_id, f"0x{cmd_id:04X}")


def interpret_payload(cmd_id, payload, count):
    """Try to decode the payload into something human-readable."""
    if not payload:
        return None

    # Login — ASCII access code
    if cmd_id == 0x0001:
        try:
            return f'Access code: "{payload.decode("ascii")}"'
        except Exception:
            return None

    # Serial Number — fixed-length ASCII
    if cmd_id == 0x0262:
        try:
            return f'"{payload.decode("ascii")}"'
        except Exception:
            return None

    # Area Names — null-terminated strings packed together
    if cmd_id == 0x083E:
        names = payload.rstrip(b'\x00').split(b'\x00')
        try:
            decoded = [n.decode("ascii") for n in names]
            return f'{decoded}'
        except Exception:
            return None

    # Zone Status — 1 byte per zone, show non-zero entries
    if cmd_id == 0x2850:
        active = {i + 1: f"0x{v:02X}" for i, v in enumerate(payload) if v != 0}
        if active:
            return f"Non-zero zones: {active}"
        return "All zones 0x00"

    # Motion Events — 2 bytes per zone
    if cmd_id == 0x277E:
        active = {}
        for i in range(len(payload) // 2):
            val = struct.unpack_from("<H", payload, i * 2)[0]
            if val != 0:
                active[i + 1] = f"0x{val:04X}"
        if active:
            return f"Motion zones: {active}"
        return "No motion"

    # Info Response — model number
    if cmd_id == 0x0063 and len(payload) >= 4:
        _, model = struct.unpack_from("<HH", payload)
        return f"model=CP{model}"

    # Commands that return a single uint16 count/value
    if cmd_id in (0x0842, 0x045A, 0x0DBA, 0x1E2C, 0x2462) and len(payload) == 2:
        val = struct.unpack("<H", payload)[0]
        return f"= {val}"

    return None


# ── Parsing ─────────────────────────────────────────────────

def parse_submessages(data):
    """Parse concatenated submessages from inner data (between length and CRC)."""
    subs = []
    off = 0
    while off + 8 <= len(data):
        cmd_id, start, count, dlen = struct.unpack_from("<HHHH", data, off)
        off += 8
        payload = data[off:off + dlen]
        off += dlen
        subs.append({
            "cmd": cmd_id,
            "start": start,
            "count": count,
            "data_len": dlen,
            "payload": payload,
        })
    if off < len(data):
        print(f"  !! {len(data) - off} unparsed trailing bytes")
    return subs


def parse_message(data, label="Message"):
    """Parse and display a complete protocol message."""
    print(f"\n{'─'*60}")
    print(f"  {label}")
    print(f"{'─'*60}")

    if len(data) < 4:
        print("  ERROR: too short")
        return []

    # Length
    msg_len = struct.unpack("<H", data[0:2])[0]
    if msg_len != len(data):
        print(f"  !! Length mismatch: header={msg_len}, actual={len(data)}")

    # CRC
    crc_calc = xmodem.crc16xmodem(data[:-2])
    crc_got = struct.unpack("<H", data[-2:])[0]
    crc_ok = crc_calc == crc_got
    print(f"  {msg_len} bytes, CRC 0x{crc_got:04X} {'OK' if crc_ok else 'MISMATCH (expected 0x' + f'{crc_calc:04X})' }")

    # Submessages
    inner = data[2:-2]
    subs = parse_submessages(inner)

    for i, s in enumerate(subs):
        name = cmd_name(s["cmd"])
        has_data = s["data_len"] > 0

        print(f"  [{i}] {name:<24s} cmd=0x{s['cmd']:04X}  "
              f"start={s['start']}  count={s['count']}  "
              f"data_len={s['data_len']}")

        if has_data:
            interp = interpret_payload(s["cmd"], s["payload"], s["count"])
            if interp:
                print(f"      → {interp}")
            # Always show hex dump
            hexstr = s["payload"].hex(' ')
            if len(hexstr) > 96:
                hexstr = hexstr[:96] + " ..."
            print(f"      hex: {hexstr}")

    return subs


# ── Pcap loading ────────────────────────────────────────────

PANEL_IP = None  # set via --panel-ip or detected from traffic


def extract_packets(path, panel_ip=None):
    """Load a pcap/pcapng and return list of (direction, timestamp, raw_bytes)."""
    from scapy.all import rdpcap, UDP, IP
    packets = rdpcap(path)
    results = []
    for pkt in packets:
        if not pkt.haslayer(UDP):
            continue
        udp = pkt[UDP]
        if udp.dport != 10101 and udp.sport != 10101:
            continue
        raw = bytes(udp.payload)
        if len(raw) < 4:
            continue
        if pkt.haslayer(IP):
            src = pkt[IP].src
            dst = pkt[IP].dst
            if panel_ip:
                to_panel = (dst == panel_ip)
            else:
                to_panel = (udp.dport == 10101)
        else:
            to_panel = (udp.dport == 10101)
        direction = "APP→PANEL" if to_panel else "PANEL→APP"
        results.append((direction, float(pkt.time), raw))
    return results


def load_pcap(path, panel_ip=None):
    """Load a pcap/pcapng file and parse all Orisec UDP packets."""
    pkts = extract_packets(path, panel_ip)
    for i, (direction, ts, raw) in enumerate(pkts):
        parse_message(raw, f"#{i+1}  {direction}  t={ts:.6f}")
    print(f"\n  Parsed {len(pkts)} packets from {path}")


def analyze_pcap(path, panel_ip=None):
    """Analyze a pcap for patterns: unique commands, zone status changes, writes."""
    pkts = extract_packets(path, panel_ip)

    all_cmds = set()
    zone_status_snapshots = []
    motion_snapshots = []
    panel_status_snapshots = []
    app_writes = []
    new_cmds = set()
    new_cmd_samples = {}
    cmd_payloads = {}

    for direction, ts, raw in pkts:
        if len(raw) < 4:
            continue
        inner = raw[2:-2]
        subs = parse_submessages(inner)
        for s in subs:
            all_cmds.add(s["cmd"])
            if s["cmd"] not in COMMANDS:
                new_cmds.add(s["cmd"])

            if direction == "PANEL→APP" and s["data_len"] > 0:
                if s["cmd"] not in cmd_payloads:
                    cmd_payloads[s["cmd"]] = []
                cmd_payloads[s["cmd"]].append((ts, s["payload"]))

            if s["cmd"] == 0x277E and s["data_len"] > 0 and direction == "PANEL→APP":
                motion_snapshots.append((ts, s["payload"]))

            if s["cmd"] == 0x2850 and s["data_len"] > 0 and direction == "PANEL→APP":
                zone_status_snapshots.append((ts, s["payload"]))

            if s["cmd"] == 0x0003 and s["data_len"] > 0 and direction == "PANEL→APP":
                panel_status_snapshots.append((ts, s["payload"]))

            if direction == "APP→PANEL" and s["data_len"] > 0 and s["cmd"] != 0x0001:
                app_writes.append((ts, s["cmd"], s["start"], s["count"], s["payload"]))

            if s["cmd"] not in COMMANDS and s["data_len"] > 0 and direction == "PANEL→APP":
                if s["cmd"] not in new_cmd_samples:
                    new_cmd_samples[s["cmd"]] = (s["start"], s["count"], s["data_len"], s["payload"])

    # ── Report ──
    print("\n" + "=" * 60)
    print("  CAPTURE ANALYSIS")
    print("=" * 60)

    print(f"\n  All command IDs seen ({len(all_cmds)}):")
    for cmd in sorted(all_cmds):
        name = cmd_name(cmd)
        marker = "  ** NEW **" if cmd in new_cmds else ""
        print(f"    0x{cmd:04X}  {name}{marker}")

    if new_cmd_samples:
        print(f"\n  New command responses (first sample each):")
        for cmd in sorted(new_cmd_samples):
            start, count, dlen, payload = new_cmd_samples[cmd]
            hexstr = payload.hex(' ')
            if len(hexstr) > 96:
                hexstr = hexstr[:96] + " ..."
            ascii_str = ""
            try:
                decoded = payload.decode("ascii")
                if all(c.isprintable() or c == '\x00' for c in decoded):
                    ascii_str = f'  ascii: "{decoded}"'
            except Exception:
                pass
            print(f"    0x{cmd:04X}  start={start} count={count} data_len={dlen}")
            print(f"             hex: {hexstr}{ascii_str}")

    print(f"\n  App → Panel writes (non-login): {len(app_writes)}")
    for ts, cmd, start, count, payload in app_writes:
        name = cmd_name(cmd)
        print(f"    t={ts:.6f}  cmd=0x{cmd:04X} ({name})  "
              f"start={start} count={count}  data: {payload.hex(' ')}")

    print(f"\n  Dynamic commands (payloads that change during capture):")
    for cmd in sorted(cmd_payloads):
        payloads = cmd_payloads[cmd]
        unique = []
        prev = None
        for ts, p in payloads:
            if p != prev:
                unique.append((ts, p))
                prev = p
        if len(unique) <= 1:
            continue
        name = cmd_name(cmd)
        print(f"\n    0x{cmd:04X} ({name}): {len(payloads)} samples, {len(unique)} unique states")
        first_payload = unique[0][1]
        changing_positions = set()
        for _, p in unique[1:]:
            for i in range(min(len(p), len(first_payload))):
                if p[i] != first_payload[i]:
                    changing_positions.add(i)
        print(f"    Changing byte positions (0-indexed): {sorted(changing_positions)}")
        for ts, p in unique[:8]:
            changed_bytes = {i: f"0x{p[i]:02X}" for i in sorted(changing_positions) if i < len(p)}
            print(f"      t={ts:.6f}  changed: {changed_bytes}")
        if len(unique) > 8:
            print(f"      ... ({len(unique) - 8} more)")

    print(f"\n  Motion Event snapshots: {len(motion_snapshots)}")
    if motion_snapshots:
        prev = None
        changes = []
        for ts, payload in motion_snapshots:
            if payload != prev:
                changes.append((ts, payload))
                prev = payload
        print(f"  Unique state changes: {len(changes)}")
        for ts, payload in changes:
            active = {}
            for i in range(len(payload) // 2):
                val = struct.unpack_from("<H", payload, i * 2)[0]
                if val != 0:
                    active[i + 1] = f"0x{val:04X}"
            print(f"    t={ts:.6f}  motion zones: {active if active else 'none'}")

    print(f"\n  Zone Status snapshots: {len(zone_status_snapshots)}")
    if zone_status_snapshots:
        prev = None
        changes = []
        for ts, payload in zone_status_snapshots:
            if payload != prev:
                changes.append((ts, payload))
                prev = payload
        print(f"  Unique state changes: {len(changes)}")
        for ts, payload in changes:
            active = {i + 1: f"0x{v:02X}" for i, v in enumerate(payload) if v != 0}
            print(f"    t={ts:.6f}  non-zero: {active if active else 'none'}")
            print(f"                   bytes[0:10]: {payload[:10].hex(' ')}")

    print(f"\n  Panel Status snapshots: {len(panel_status_snapshots)}")
    if panel_status_snapshots:
        prev = None
        changes = []
        for ts, payload in panel_status_snapshots:
            if payload != prev:
                changes.append((ts, payload))
                prev = payload
        print(f"  Unique state changes: {len(changes)}")
        for ts, payload in changes:
            print(f"    t={ts:.6f}  hex: {payload.hex(' ')}")
        if len(changes) >= 2:
            first = changes[0][1]
            last = changes[-1][1]
            stable = []
            changing = []
            for i in range(min(len(first), len(last))):
                if first[i] == last[i]:
                    stable.append(i)
                else:
                    changing.append(i)
            print(f"\n  Stable byte positions:   {stable}")
            print(f"  Changing byte positions: {changing}")


# ── Main ────────────────────────────────────────────────────

if __name__ == "__main__":
    print("\n")
    print("=" * 60)
    print("  Orisec Protocol Analyzer")
    print("=" * 60)

    import argparse
    parser = argparse.ArgumentParser(description="Orisec UDP protocol analyzer")
    parser.add_argument("pcap", help="pcap/pcapng capture file")
    parser.add_argument("mode", nargs="?", default="analyze", choices=["dump", "analyze"],
                        help="dump: decode every packet; analyze: summarise (default)")
    parser.add_argument("--panel-ip", help="Panel IP address (improves direction detection)")
    args = parser.parse_args()

    if args.mode == "dump":
        load_pcap(args.pcap, args.panel_ip)
    else:
        analyze_pcap(args.pcap, args.panel_ip)

    print("\n")

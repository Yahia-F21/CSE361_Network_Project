"""Yahia-only Delayed ACKs test runner, proof extractor, and .pcap inspector.

Tests ONLY Yahia's assigned scenario: Delayed ACKs (`delay 150ms` on Hub outbound only).
- `--netem emulator`: uses Yahia's netlog.Impairment on Hub outbound (Windows or Linux).
- `--netem real`: applies Linux `tc netem` on `lo` for Hub outbound only + captures `.pcap` via `tcpdump`.
- `--prove-jsonl` / `--prove-csv` / `--pcap`: extracts proof that `retransmission 1` stops once `ACK_RESULT` arrives.

Note: Once teammates merge multi-slot Ready Credit and shared `run_experiments.py`,
run Yahia's 5 x 1,000-task real-netem trials through the team's runner.
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import platform
import shutil
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path
from typing import Optional

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
sys.path.insert(0, str(SRC))

from protocol import ProtocolError, decode_packet


def allocate_udp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def apply_delayack_netem(iface: str, hub_port: int) -> None:
    clear_netem(iface)
    cmds = [
        [
            "tc", "qdisc", "replace", "dev", iface, "root", "handle", "1:",
            "prio", "bands", "3",
            "priomap", "1", "1", "1", "1", "1", "1", "1", "1",
            "1", "1", "1", "1", "1", "1", "1", "1",
        ],
        [
            "tc", "qdisc", "add", "dev", iface, "parent", "1:1",
            "handle", "10:", "netem", "delay", "150ms",
        ],
        [
            "tc", "filter", "add", "dev", iface, "protocol", "ip",
            "parent", "1:0", "prio", "1", "u32",
            "match", "ip", "protocol", "17", "0xff",
            "match", "ip", "sport", str(hub_port), "0xffff",
            "flowid", "1:1",
        ],
    ]
    for cmd in cmds:
        subprocess.run(cmd, check=True)


def clear_netem(iface: str) -> None:
    subprocess.run(
        ["tc", "qdisc", "del", "dev", iface, "root"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )


def stop_proc(proc: Optional[subprocess.Popen]) -> None:
    if proc is None or proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=2.0)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=2.0)


def prove_from_jsonl(jsonl_path: Path) -> int:
    events = [json.loads(line) for line in jsonl_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    target_task = None
    for ev in events:
        if ev.get("event") == "packet_send" and ev.get("note") == "retransmission 1":
            target_task = ev["task_id"]
            break
    if target_task is None:
        print(f"FAIL: No 'retransmission 1' found in {jsonl_path}")
        return 1

    print(f"=== Yahia Delayed ACK Proof from {jsonl_path} (Task_ID = {target_task}) ===")
    ack_seen = False
    resends_after_ack = 0
    for ev in events:
        if ev.get("task_id") != target_task:
            continue
        etype = ev.get("event")
        if etype in ("packet_send", "packet_receive"):
            direction = "send" if etype == "packet_send" else "recv"
            print(
                f"{ev['timestamp_utc']} | {direction:4} | {ev['message_type']:13} | "
                f"att={ev['attempt']} | {ev['datagram_bytes']:>2}B | note={ev.get('note', '')}"
            )
            if direction == "recv" and ev["message_type"] == "ACK_RESULT":
                ack_seen = True
            elif ack_seen and direction == "send" and str(ev.get("note", "")).startswith("retransmission"):
                resends_after_ack += 1

    print("\n=== RTO Adaptation (first 6 ACKs) ===")
    shown = 0
    for ev in events:
        if ev.get("event") == "result_acknowledged":
            print(
                f"task={ev['task_id']:>4} | resends={ev['resends']:>2} | rtt_ms={str(ev['rtt_ms']):>7} | "
                f"srtt_ms={str(ev['srtt_ms']):>7} | rttvar_ms={str(ev['rttvar_ms']):>7} | rto_ms={ev['rto_ms']}"
            )
            shown += 1
            if shown >= 6:
                break

    total_resends = sum(1 for e in events if e.get("event") == "retransmit_result")
    abandoned = sum(1 for e in events if e.get("event") == "max_resends_reached")
    print(
        f"\nVerified: ACK_RESULT arrived={ack_seen}, resends_after_ack={resends_after_ack}, "
        f"worker_1_total_resends={total_resends}, abandoned_acks={abandoned}"
    )
    return 0 if (ack_seen and resends_after_ack == 0 and abandoned == 0) else 2


def prove_from_csv(csv_path: Path) -> int:
    """Verify `retransmission 1` -> ACK stops resends in w1_packets.csv (once PacketLog is merged)."""
    with csv_path.open("r", encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f))
    target_task = next((r["task_id"] for r in rows if r.get("note") == "retransmission 1"), None)
    if target_task is None:
        print(f"FAIL: No 'retransmission 1' found in {csv_path}")
        return 1
    ack_seen = False
    resends_after_ack = 0
    print(f"=== Yahia Delayed ACK Proof from {csv_path} (Task_ID = {target_task}) ===")
    for r in rows:
        if r.get("task_id") != target_task:
            continue
        print(r)
        if r.get("direction") in ("recv", "receive") and r.get("msg_type") == "ACK_RESULT":
            ack_seen = True
        elif ack_seen and r.get("direction") == "send" and str(r.get("note", "")).startswith("retransmission"):
            resends_after_ack += 1
    print(f"Verified: ACK_RESULT arrived={ack_seen}, resends_after_ack={resends_after_ack}")
    return 0 if (ack_seen and resends_after_ack == 0) else 2


def inspect_pcap(pcap_path: Path) -> int:
    """Decode classic libpcap (.pcap) files using stdlib and extract TASK_RESULT -> resend -> ACK_RESULT."""
    raw = pcap_path.read_bytes()
    if len(raw) < 24:
        raise ValueError("File too small to be a valid .pcap")
    magic = raw[:4]
    magic_map = {
        b"\xd4\xc3\xb2\xa1": ("<", False),
        b"\xa1\xb2\xc3\xd4": (">", False),
        b"\x4d\x3c\xb2\xa1": ("<", True),
        b"\xa1\xb2\x3c\x4d": (">", True),
    }
    if magic not in magic_map:
        raise ValueError("Unsupported pcap magic (capture with `tcpdump -w`)")
    endian, ns = magic_map[magic]
    _, _, _, _, _, _, linktype = struct.unpack(endian + "IHHiIII", raw[:24])

    offset, t0, frame_no = 24, None, 0
    packets = []
    while offset + 16 <= len(raw):
        ts_sec, ts_sub, incl_len, _ = struct.unpack(endian + "IIII", raw[offset : offset + 16])
        offset += 16
        frame = raw[offset : offset + incl_len]
        offset += incl_len
        frame_no += 1
        ts = ts_sec + (ts_sub / 1e9 if ns else ts_sub / 1e6)
        if t0 is None:
            t0 = ts

        if linktype == 1 and len(frame) >= 14 and struct.unpack("!H", frame[12:14])[0] == 0x0800:
            ip_pkt = frame[14:]
        elif linktype == 113 and len(frame) >= 16 and struct.unpack("!H", frame[14:16])[0] == 0x0800:
            ip_pkt = frame[16:]
        elif linktype == 276 and len(frame) >= 20 and struct.unpack("!H", frame[0:2])[0] == 0x0800:
            ip_pkt = frame[20:]
        elif linktype == 0 and len(frame) >= 4:
            ip_pkt = frame[4:]
        elif linktype == 101:
            ip_pkt = frame
        else:
            continue

        if len(ip_pkt) < 20 or (ip_pkt[0] >> 4) != 4 or ip_pkt[9] != 17:
            continue
        ihl = (ip_pkt[0] & 0x0F) * 4
        if len(ip_pkt) < ihl + 8:
            continue
        udp = ip_pkt[ihl:]
        sport, dport, udp_len, _ = struct.unpack("!HHHH", udp[:8])
        payload = udp[8 : min(len(udp), udp_len)]
        try:
            pkt = decode_packet(payload)
        except ProtocolError:
            continue
        packets.append(
            {
                "frame": frame_no,
                "rel_ms": round((ts - t0) * 1000.0, 3),
                "sport": sport,
                "dport": dport,
                "msg_type": pkt.message_type.name,
                "task_id": pkt.task_id,
                "worker_id": pkt.worker_id,
                "attempt": pkt.attempt,
                "hex_header": payload[:16].hex(" "),
            }
        )

    counts: dict[int, int] = {}
    target_task = None
    for p in packets:
        if p["msg_type"] == "TASK_RESULT":
            counts[p["task_id"]] = counts.get(p["task_id"], 0) + 1
            if counts[p["task_id"]] == 2 and target_task is None:
                target_task = p["task_id"]
    if target_task is None:
        print(f"Decoded {len(packets)} FleetGuard-RJDAP packets in {pcap_path}, no resent TASK_RESULT found.")
        return 1

    print(f"=== PCAP Excerpt from {pcap_path} (Task_ID = {target_task}) ===")
    for p in packets:
        if p["task_id"] == target_task:
            print(
                f"frame={p['frame']:>4} | {p['rel_ms']:>9.3f}ms | {p['sport']}->{p['dport']} | "
                f"{p['msg_type']:13} | wid={p['worker_id']} | att={p['attempt']} | {p['hex_header']}"
            )
    return 0


def run_delayack(netem_mode: str, tasks: int, out_dir: Path, iface: str, port: Optional[int], seed: int) -> int:
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "logs").mkdir(parents=True, exist_ok=True)
    hub_port = port if port is not None else (5000 if netem_mode == "real" else allocate_udp_port())
    pcap_path = out_dir / "capture.pcap"
    tcpdump_proc = None
    procs: list[subprocess.Popen] = []
    handles = []

    try:
        if netem_mode == "real":
            apply_delayack_netem(iface, hub_port)
            if shutil.which("tcpdump"):
                tcpdump_proc = subprocess.Popen(
                    ["tcpdump", "-i", iface, "-U", "-w", str(pcap_path), "udp", "port", str(hub_port)],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                time.sleep(0.35)

        server_cmd = [
            sys.executable, str(SRC / "server.py"),
            "--host", "127.0.0.1", "--port", str(hub_port),
            "--tasks", str(tasks), "--output", str(out_dir),
            "--finish-grace", "0.8",
        ]
        if netem_mode == "emulator":
            server_cmd += ["--delay-ms", "150.0", "--seed", str(seed)]

        s_log = (out_dir / "logs" / "server_console.txt").open("w", encoding="utf-8")
        handles.append(s_log)
        server_proc = subprocess.Popen(server_cmd, cwd=ROOT, stdout=s_log, stderr=subprocess.STDOUT)
        procs.append(server_proc)
        time.sleep(0.25)

        for wid in range(1, 5):
            w_log = (out_dir / "logs" / f"worker_{wid}_console.txt").open("w", encoding="utf-8")
            handles.append(w_log)
            w_proc = subprocess.Popen(
                [
                    sys.executable, str(SRC / "worker.py"),
                    "--id", str(wid), "--host", "127.0.0.1", "--port", str(hub_port),
                    "--log", str(out_dir / "logs" / f"worker_{wid}.jsonl"),
                    "--initial-rto", "0.10", "--max-resends", "6",
                ],
                cwd=ROOT, stdout=w_log, stderr=subprocess.STDOUT,
            )
            procs.append(w_proc)

        code = server_proc.wait(timeout=max(60.0, tasks * 0.4 + 20.0))
        time.sleep(0.2)
        for p in procs[1:]:
            stop_proc(p)
        if tcpdump_proc is not None:
            time.sleep(0.2)
            stop_proc(tcpdump_proc)

        summary = json.loads((out_dir / "metrics" / "summary.json").read_text(encoding="utf-8"))
        print(
            f"[delayack | {netem_mode}] status={summary['status']} "
            f"completed={summary['completed_tasks']}/{tasks} "
            f"time={summary['total_completion_time_s']}s "
            f"dup_dropped={summary['duplicate_results_dropped']} "
            f"late_reacks={summary['late_reacks_sent']}"
        )
        rc = prove_from_jsonl(out_dir / "logs" / "worker_1.jsonl")
        if netem_mode == "real" and pcap_path.exists():
            inspect_pcap(pcap_path)
        return 0 if (code == 0 and rc == 0) else 2
    finally:
        for p in procs:
            stop_proc(p)
        stop_proc(tcpdump_proc)
        for h in handles:
            h.close()
        if netem_mode == "real":
            clear_netem(iface)


def main() -> int:
    parser = argparse.ArgumentParser(description="Yahia-only Delayed ACKs test & proof tool")
    parser.add_argument("--netem", choices=("emulator", "real"), default="emulator")
    parser.add_argument("--tasks", type=int, default=20, help="Use 20 for quick local check; 1000 after team merge")
    parser.add_argument("--out", type=Path, default=Path("results/delayack_yahia"))
    parser.add_argument("--iface", default="lo")
    parser.add_argument("--port", type=int, default=None)
    parser.add_argument("--seed", type=int, default=6101)
    parser.add_argument("--prove-jsonl", type=Path, default=None)
    parser.add_argument("--prove-csv", type=Path, default=None)
    parser.add_argument("--pcap", type=Path, default=None)
    args = parser.parse_args()

    if args.prove_jsonl or args.prove_csv or args.pcap:
        rc = 0
        if args.prove_jsonl:
            rc = max(rc, prove_from_jsonl(args.prove_jsonl))
        if args.prove_csv:
            rc = max(rc, prove_from_csv(args.prove_csv))
        if args.pcap:
            rc = max(rc, inspect_pcap(args.pcap))
        return rc

    if args.netem == "real":
        if platform.system() != "Linux":
            parser.error("--netem real requires Linux with tc (iproute2).")
        if hasattr(os, "geteuid") and os.geteuid() != 0:
            parser.error("--netem real requires sudo/root.")
    out_dir = (ROOT / args.out).resolve() if not args.out.is_absolute() else args.out
    return run_delayack(args.netem, args.tasks, out_dir, args.iface, args.port, args.seed)


if __name__ == "__main__":
    raise SystemExit(main())

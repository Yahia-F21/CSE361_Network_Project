"""Phase 2 experiment runner: one hub, four workers, optional netem, crash injection, pcap.

Example (Linux):
    sudo python3 run_experiments.py --netem real --scenarios crash --runs 5 --out results_real/raw

Each run gets its own folder <out>/<UTC time>_<scenario>_seed<N>/ with logs/, metrics/,
commands.txt (the exact tc commands) and capture.pcap. One row per run is appended to
runs.csv next to <out>.
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import shutil
import statistics
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SRC = ROOT / "src"
sys.path.insert(0, str(ROOT / "tests"))
from run_baseline import count_repeated_execution  # noqa: E402

PORT = 5000
WORKERS = 4
KILL_FRACTION = 0.3  # client 1 is killed after 300 of 1,000 results

# netem: arguments for tc netem. hub_outbound_only: impair only packets sent by the hub.
SCENARIOS = {
    "baseline": {},
    "crash": {"kill_client_1": True},
    "loss10": {"netem": "loss 10%"},
    "delayack": {"netem": "delay 150ms", "hub_outbound_only": True},
    "reorder": {"netem": "delay 10ms 10ms"},
}


def netem_commands(scenario, interface, seed):
    """Return the tc commands that apply one scenario."""
    netem = scenario.get("netem")
    if not netem:
        return []
    if "loss" in netem or netem.count("ms") > 1:  # only random impairments take a seed
        netem += f" seed {seed}"
    if not scenario.get("hub_outbound_only"):
        return [f"tc qdisc add dev {interface} root netem {netem}"]
    # Band 4 is outside the default priority map, so only the filter sends packets to it.
    return [
        f"tc qdisc add dev {interface} root handle 1: prio bands 4",
        f"tc qdisc add dev {interface} parent 1:4 handle 40: netem {netem}",
        f"tc filter add dev {interface} parent 1: protocol ip u32 match ip protocol 17 0xff "
        f"match ip sport {PORT} 0xffff flowid 1:4",
    ]


def wait_for_results(log_path, wanted, hub):
    """Block until the hub has logged `wanted` completed tasks. False if the hub ends first."""
    count, rest = 0, b""
    with log_path.open("rb", buffering=0) as log:
        while count < wanted:
            try:
                chunk = log.read(65536)
            except OSError:  # WSL can fail briefly when reading a growing file on /mnt/c
                chunk = b""
            if not chunk:
                if hub.poll() is not None:
                    return False
                time.sleep(0.002)
                continue
            lines = (rest + chunk).split(b"\n")
            rest = lines.pop()
            count += sum(b'"event":"task_completed"' in line for line in lines)
    return True


def check_run(name, summary, tasks, run_dir):
    """Return the list of acceptance criteria that this run did not meet."""
    problems = []
    with (run_dir / "metrics" / "tasks.csv").open(encoding="utf-8", newline="") as file:
        rows = list(csv.DictReader(file))
    if sorted(int(row["task_id"]) for row in rows) != list(range(1, tasks + 1)):
        problems.append("every task must be counted exactly once")
    if summary["clients_crashed"]:
        problems.append(f"{summary['clients_crashed']} client(s) stopped unexpectedly")
    if name == "baseline" and summary["duplicate_executions"]:
        problems.append("duplicate executions in baseline")
    if name == "crash":
        moved = [row for row in rows if int(row["reassignments"])]
        if not moved or any(row["accepted_worker_id"] == "1" for row in moved):
            problems.append("no pending task was moved to clients 2-4")
        # A fast run ends before the 1 s dead-worker limit, so the lease is what must fire.
        if not summary["lease_timeout_count"] + summary["workers_declared_dead"]:
            problems.append("the hub did not detect the timeout")
    if name == "loss10" and not summary["duplicate_results_dropped"]:
        problems.append("duplicate suppression did not trigger")
    return problems


def run_one(name, run_number, seed, args):
    """Start hub and workers, apply netem, kill client 1 if needed, and collect the metrics."""
    scenario = SCENARIOS[name]
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    run_dir = args.out / f"{stamp}_{name}_seed{seed}"
    logs = run_dir / "logs"
    logs.mkdir(parents=True)
    hub, capture, clients, consoles = None, None, {}, []
    commands = netem_commands(scenario, args.interface, seed)
    (run_dir / "commands.txt").write_text(
        "\n".join(commands or ["# no netem in this scenario"]) + "\n", encoding="utf-8")

    def start(command, console_name):
        console = (logs / console_name).open("w", encoding="utf-8")
        consoles.append(console)
        return subprocess.Popen([str(part) for part in command], cwd=ROOT,
                                stdout=console, stderr=subprocess.STDOUT)

    try:
        for command in commands:
            subprocess.run(command.split(), check=True)
        if args.pcap:
            capture = start(["tcpdump", "-i", args.interface, "-n", "-U", "-Z", "root",
                             "-w", run_dir / "capture.pcap", "udp", "port", PORT],
                            "tcpdump_console.txt")
            time.sleep(0.5)
            if capture.poll() is not None:
                raise RuntimeError(f"tcpdump did not start; see {logs / 'tcpdump_console.txt'}")
        hub = start([sys.executable, SRC / "server.py", "--port", PORT, "--tasks", args.tasks,
                     "--min-workers", WORKERS, "--output", run_dir], "server_console.txt")
        time.sleep(0.3)
        for client in range(1, WORKERS + 1):
            clients[client] = start(
                [sys.executable, SRC / "worker.py", "--id", client, "--port", PORT,
                 "--log", logs / f"worker_{client}.jsonl"], f"worker_{client}_console.txt")
        if scenario.get("kill_client_1"):
            kill_at = max(1, int(args.tasks * KILL_FRACTION))
            if wait_for_results(logs / "server.jsonl", kill_at, hub):
                clients.pop(1).kill()  # SIGKILL / TerminateProcess: no goodbye message
        while hub.poll() is None:
            stopped = sum(client.poll() is not None for client in clients.values())
            time.sleep(0.05)
        if hub.returncode != 0:
            raise RuntimeError(f"hub exited with code {hub.returncode}; see {run_dir}")
    finally:
        processes = [p for p in (hub, *clients.values()) if p is not None]
        for process in processes:
            if process.poll() is None:
                process.kill()
            process.wait()
        if capture is not None:
            capture.terminate()  # tcpdump flushes the file on SIGTERM
            capture.wait()
        if commands:
            subprocess.run(["tc", "qdisc", "del", "dev", args.interface, "root"], check=False)
        for console in consoles:
            console.close()

    summary = json.loads((run_dir / "metrics" / "summary.json").read_text(encoding="utf-8"))
    summary["clients_crashed"] = stopped
    summary["duplicate_executions"] = count_repeated_execution(logs)
    problems = check_run(name, summary, args.tasks, run_dir)
    print(f"{name} run {run_number}: {summary['completed_tasks']}/{args.tasks} tasks, "
          f"{summary['total_completion_time_s']} s, "
          f"reassigned={summary['reassigned_task_count']}, "
          f"{'PASS' if not problems else 'FAIL: ' + '; '.join(problems)}", flush=True)
    return {"scenario": name, "run": run_number, "seed": seed, "folder": run_dir.name,
            "accepted": not problems, **summary}


def main():
    parser = argparse.ArgumentParser(description="FleetGuard-RJDAP Phase 2 experiments")
    parser.add_argument("--scenarios", nargs="+", choices=SCENARIOS, default=["crash"])
    parser.add_argument("--runs", type=int, default=5)
    parser.add_argument("--tasks", type=int, default=1000)
    parser.add_argument("--seed", type=int, default=1, help="seed of run 1; run N uses seed+N-1")
    parser.add_argument("--netem", choices=["real", "off"], default="off",
                        help="real = use tc (Linux, root); off = scenarios without netem only")
    parser.add_argument("--interface", default="lo")
    parser.add_argument("--out", type=Path, default=ROOT / "results_real" / "raw")
    args = parser.parse_args()
    args.out = args.out.resolve()
    if args.runs < 1 or not 1 <= args.tasks <= 1000000:
        parser.error("runs >= 1 and 1 <= tasks <= 1,000,000 required")
    if args.netem == "off" and any(SCENARIOS[name].get("netem") for name in args.scenarios):
        parser.error("these scenarios need --netem real")
    if args.netem == "real" and not shutil.which("tc"):
        parser.error("--netem real needs Linux with tc (package iproute2)")
    is_root = hasattr(os, "geteuid") and os.geteuid() == 0
    args.pcap = is_root and shutil.which("tcpdump") is not None
    if not args.pcap:
        print("WARNING: tcpdump or root access is missing, so no pcap files will be saved", flush=True)

    rows = []
    args.out.mkdir(parents=True, exist_ok=True)
    runs_csv = args.out.parent / "runs.csv"
    for name in args.scenarios:
        for number in range(1, args.runs + 1):
            row = run_one(name, number, args.seed + number - 1, args)
            rows.append(row)
            is_new = not runs_csv.exists()
            with runs_csv.open("a", encoding="utf-8", newline="") as file:
                writer = csv.DictWriter(file, fieldnames=row.keys())
                if is_new:
                    writer.writeheader()
                writer.writerow(row)
        counts = [row["reassigned_task_count"] for row in rows if row["scenario"] == name]
        print(f"{name}: reassigned_task_count min/median/max = "
              f"{min(counts)}/{statistics.median(counts)}/{max(counts)}", flush=True)
    return 0 if all(row["accepted"] for row in rows) else 2


if __name__ == "__main__":
    raise SystemExit(main())

"""Run a local UDP baseline with four independent worker processes.

Works on Windows/Linux with standard Python 3; no netem necessary for baseline.
Results include JSONL packet logs and CSV metrics for each run.
"""
from __future__ import annotations

import argparse
import csv
import json
import socket
import statistics
import subprocess
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"


def allocate_udp_port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def count_repeated_execution(log_dir):
    task_execution_counts = Counter()
    for path in sorted(log_dir.glob("worker_*.jsonl")):
        with path.open("r", encoding="utf-8") as file:
            for line in file:
                item = json.loads(line)
                if item.get("event") == "compute_start":
                    task_execution_counts[item["task_id"]] += 1
    return sum(count - 1 for count in task_execution_counts.values() if count > 1)


def one_run(number, root_output, tasks, timeout):
    run_dir = root_output / f"run_{number:02d}"
    (run_dir / "logs").mkdir(parents=True, exist_ok=True)
    port = allocate_udp_port()
    processes = []
    log_handles = []
    server_proc = None
    try:
        server_stdout = (run_dir / "logs" / "server_console.txt").open("w", encoding="utf-8")
        log_handles.append(server_stdout)
        server_proc = subprocess.Popen(
            [sys.executable, str(SRC / "server.py"), "--port", str(port),
             "--tasks", str(tasks), "--output", str(run_dir)],
            cwd=ROOT, stdout=server_stdout, stderr=subprocess.STDOUT,
        )
        processes.append(server_proc)
        time.sleep(0.25)
        for worker_id in range(1, 5):
            client_stdout = (run_dir / "logs" / f"worker_{worker_id}_console.txt").open(
                "w", encoding="utf-8")
            log_handles.append(client_stdout)
            proc = subprocess.Popen(
                [sys.executable, str(SRC / "worker.py"), "--id", str(worker_id),
                 "--port", str(port), "--log", str(run_dir / "logs" / f"worker_{worker_id}.jsonl")],
                cwd=ROOT, stdout=client_stdout, stderr=subprocess.STDOUT,
            )
            processes.append(proc)
        try:
            code = server_proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError(f"Server timed out after {timeout}s; see {run_dir}") from exc
        summary_path = run_dir / "metrics" / "summary.json"
        if not summary_path.exists():
            raise RuntimeError(f"Server exited with {code}, missing metrics; see server_console.txt")
        summary = json.loads(summary_path.read_text(encoding="utf-8"))
        duplicate_exec = count_repeated_execution(run_dir / "logs")
        summary["duplicate_executions_observed"] = duplicate_exec
        summary["run"] = number
        summary["udp_port"] = port
        summary["baseline_acceptance"] = (
            code == 0 and summary["status"] == "PASS"
            and summary["completed_tasks"] == tasks
            and summary["unique_results_counted"] == tasks
            and summary["registered_worker_count"] >= 4
            and duplicate_exec == 0
        )
        # Every run is traceable to its detailed CSV / packet logs.
        summary_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
        print(f"Run {number}: {summary['completed_tasks']}/{tasks} tasks, "
              f"{summary['total_completion_time_s']:.3f}s, "
              f"duplicate computations={duplicate_exec}, "
              f"PASS={summary['baseline_acceptance']}", flush=True)
        if not summary["baseline_acceptance"]:
            raise RuntimeError(f"Baseline acceptance failed in run {number}; see {run_dir}")
        return summary
    finally:
        for proc in processes:
            if proc.poll() is None:
                proc.terminate()
        for proc in processes:
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2)
        for handle in log_handles:
            handle.close()


def main():
    parser = argparse.ArgumentParser(description="Automated 4-worker baseline tester")
    parser.add_argument("--runs", type=int, default=5, help="Five repeated runs by default")
    parser.add_argument("--tasks", type=int, default=1000)
    parser.add_argument("--timeout", type=int, default=90)
    parser.add_argument("--output", type=Path, default=None)
    args = parser.parse_args()
    if args.runs < 1 or args.tasks < 1 or args.tasks > 1000000:
        parser.error("runs >= 1 and 1 <= tasks <= 1,000,000 required")
    if args.output is not None:
        output = args.output.resolve()
    else:
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        output = ROOT / "results" / f"baseline_{timestamp}"
    output.mkdir(parents=True, exist_ok=True)
    print(f"Writing baseline metrics and packet traces to {output}", flush=True)
    summaries = []
    try:
        for run in range(1, args.runs + 1):
            summaries.append(one_run(run, output, args.tasks, args.timeout))
    finally:
        if summaries:
            keys = list(summaries[0].keys())
            with (output / "all_runs.csv").open("w", encoding="utf-8", newline="") as file:
                writer = csv.DictWriter(file, fieldnames=keys)
                writer.writeheader()
                writer.writerows(summaries)
    if not summaries or not all(x["baseline_acceptance"] for x in summaries):
        return 2
    total_times = [x["total_completion_time_s"] for x in summaries]
    aggregate = {
        "runs": len(summaries),
        "tasks_per_run": args.tasks,
        "total_time_min_s": round(min(total_times), 4),
        "total_time_median_s": round(statistics.median(total_times), 4),
        "total_time_max_s": round(max(total_times), 4),
        "all_runs_passed": True,
        "note": "No netem applied; local UDP baseline only.",
    }
    (output / "aggregate.json").write_text(json.dumps(aggregate, indent=2) + "\n", encoding="utf-8")
    print("\nAggregate baseline:", json.dumps(aggregate, indent=2), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

CSE361 - COMPUTER NETWORKS | FALL 2026
PROJECT 2 - RJDAP (Distributed Fleet Defense)
MILESTONE 1 / PHASE 1: UDP PROTOTYPE
============================================================
Project's proposed custom protocol: FleetGuard-RJDAP v1
Team members / IDs: [FILL IN ALL TEAM MEMBERS AND IDS]

DEMO VIDEO LINK (REQUIRED FOR LMS SUBMISSION):
[PASTE A PUBLIC / UNLISTED 5-MINUTE VIDEO URL HERE]
IMPORTANT: Upload your demo recording yourself and set access to
"Anyone with the link can view". Replace the placeholder above.
This package does NOT contain a video or a video-uploaded link.

1) REQUIREMENTS
---------------
- Python 3.10 or newer
- Windows or Linux
- No third-party Python packages are required.
- No administrator privileges are required for the local baseline.
- UDP on localhost (127.0.0.1). Use the default local firewall rules.

2) FASTEST WAY TO RUN THE REQUIRED BASELINE
--------------------------------------------
From the main project folder:

    python tests/run_baseline.py

This runs FIVE independent baseline trials. Each trial automatically:
  a) launches one UDP server / Command Hub;
  b) launches four separate worker processes;
  c) waits for four workers to register;
  d) distributes and acknowledges 1,000 synthetic computation tasks;
  e) checks that all 1,000 unique results were counted exactly once;
  f) checks that no task was computed twice in the baseline;
  g) writes per-packet logs and metric CSVs.

For a QUICK classroom demonstration:

    python tests/run_baseline.py --runs 1 --tasks 30

For one full 1,000-task baseline run:

    python tests/run_baseline.py --runs 1 --tasks 1000

To run protocol unit tests:

    python tests/test_protocol.py -v

Windows PowerShell users: If 'python' is not found, try 'py' instead.
Linux users: If 'python' is not found, try 'python3' instead.

3) MANUALLY RUN SERVER + 4 WORKERS (FIVE TERMINALS)
---------------------------------------------------
In terminal 1:

    python src/server.py --host 127.0.0.1 --port 9000 --tasks 1000 --output results/manual

In each separate terminal 2-5:

    python src/worker.py --id 1 --port 9000
    python src/worker.py --id 2 --port 9000
    python src/worker.py --id 3 --port 9000
    python src/worker.py --id 4 --port 9000

The server finishes after receiving all 1,000 results. Stop worker
terminals using Ctrl+C. Alternatively use the automated baseline script
above, which stops all processes automatically.

4) HOW INIT AND DATA ARE DEMONSTRATED
-------------------------------------
RJDAP's application-level INIT equivalent is WORKER_JOIN.
RJDAP's DATA exchanges are TASK_DISPATCH and TASK_RESULT.
ACK_RESULT acknowledges the corresponding result.
HEARTBEAT periodically advertises a one-byte ready-credit value.

Sequence:
   Worker                 Command Hub
      | -- WORKER_JOIN ------> |
      | -- HEARTBEAT --------> |
      | <----- TASK_DISPATCH - |
      | -- TASK_RESULT ------> |
      | <----- ACK_RESULT ---- |

The server waits until all FOUR workers have joined. Task work consists
of searching a 64-number range for one matching deterministic hash.
The hash is a synthetic workload; it is NOT a cryptographic security tool.

5) PROTOCOL DETAILS
--------------------
- Transport: UDP only.
- Custom fixed binary header: 16 bytes, network byte order.
- Python struct format: !2sBBIHHI
- Fields: Magic (2), Version (1), MsgType (1), Task_ID (4),
  Worker_ID (2), Attempt_Num (2), Payload_Checksum (CRC32, 4).
- Maximum ENTIRE application datagram: 512 bytes; application payload <=496.
- Message types: WORKER_JOIN=1, HEARTBEAT=2, TASK_DISPATCH=3,
  TASK_RESULT=4, ACK_RESULT=5.
- Original feature #1: one-byte Ready Credit on JOIN/HEARTBEAT.
- Original feature #2: ReceiptTag in ACK_RESULT is CRC32(Task_ID || result).
- Idempotence: workers cache results by Task_ID, dispatcher counts a
  task result once; duplicates trigger an ACK, not a second count.
- Task lease: 500 ms until the Hub has measured a worker, then adaptive
  (see section 10). A worker silent for 1 second is declared dead.

See docs/Mini_RFC_Sections_1_to_3.pdf for precise offsets and sample
hexadecimal datagram.

6) RESULT FILES
---------------
Baseline script creates results/baseline_<UTC-time>/ with:
    all_runs.csv                 one summary row per trial
    aggregate.json              min/median/max completion times
    run_01/metrics/summary.csv  summary metrics
    run_01/metrics/summary.json same data + extra trace fields
    run_01/metrics/tasks.csv    one row per completed task
    run_01/logs/server.jsonl    timestamped send/receive logs
    run_01/logs/worker_1.jsonl  worker 1 packet + compute log
    ... workers 2, 3 and 4     same format
    run_01/logs/*console.txt   terminal output/errors

Included with this package: results/baseline_5_runs/ containing five
successful local test runs performed during prototype verification.
The test did NOT use netem; it is Baseline (LAN) only.

7) RECORDING WIRESHARK PCAP (NOT INCLUDED)
------------------------------------------
- Open Wireshark on your machine.
- Select your loopback adapter (Windows: Npcap Loopback Adapter;
  Linux: 'lo') and start packet capture.
- Use the display filter: udp.port == 9000
- Use the manual server/worker steps above, or capture the automated
  script's dynamically assigned UDP port using the server_console.txt.
- Stop recording and save the real capture as a .pcapng or .pcap.
- Do not present application JSONL logs as actual packet captures.

8) IMPORTANT SCOPE NOTES
------------------------
Included now (Milestone 1):
  [x] Proposal (max 3 pages)
  [x] Mini-RFC draft, mandatory Sections 1-3
  [x] UDP JOIN/DATA/ACK server and worker prototype
  [x] Four worker processes and baseline 1,000-task script
  [x] JSONL packet logs, CSV measurements, unit tests
  [ ] YOUR online 5-minute video URL (fill in above)
  [ ] YOUR team members' names and student IDs (fill in above)

Planned for Phase 2 / later grading:
  - Fully document/extend fragmentation + reassembly for larger jobs.
  - netem severe loss, delayed ACK, worker crash tests, plus real pcaps.
  - More adaptive timeouts and worker idle-time instrumentation.
  - At-most-once result accounting is implemented; physical exactly-once
    execution across workers after a crash is not promised by this prototype.

9) SUBMISSION INSTRUCTIONS
--------------------------
1. Add all real group member names / IDs to the proposal and README.
2. Read and personalize the proposed protocol choices / justifications.
3. Run: python tests/run_baseline.py
4. Record a 5-minute demonstration as outlined in DEMO_SCRIPT.txt.
5. Upload the video and paste a working public viewing link above.
6. Zip the project files and submit one copy per group to the LMS.

10) PHASE 2: LEASE TIMEOUT, REASSIGNMENT AND WORKER CRASH TEST
--------------------------------------------------------------
Worker crash test (client 1 is killed after 300 results), with pcap:

    sudo apt install tcpdump iproute2
    sudo python3 run_experiments.py --netem real --scenarios crash --runs 5 --out results_real/raw

Without root or pcap, on Windows or Linux:

    python run_experiments.py --scenarios crash --runs 5

Other scenarios: baseline, loss10, delayack, reorder. The last three need
--netem real. The script adds and removes the tc rules on 'lo', and saves
the exact commands in commands.txt in each run folder. If a run is
interrupted hard, remove the rules with: sudo tc qdisc del dev lo root

Where to look in a run folder:
    logs/server.jsonl     events dispatch (with lease_ms), task_put_back
                          (with reason), worker_dead, worker_back
    metrics/tasks.csv     attempts and reassignments of each task
    capture.pcap          UDP port 5000
results_real/runs.csv has one row per run.

Unit tests: python -m unittest discover -s tests

Reference: CSE361 Project Description.pdf (Fall 2026), Project 2,
Phase 1 requirements and originality guidance.

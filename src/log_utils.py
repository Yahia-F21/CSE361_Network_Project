"""JSONL packet/event logging with UTC timestamps for a reproducible demonstration."""
import json
from datetime import datetime, timezone
from pathlib import Path


class EventLogger:
    def __init__(self, path, actor):
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        self.file = path.open("w", encoding="utf-8", buffering=1)
        self.actor = actor

    def log(self, event, **fields):
        record = {
            "timestamp_utc": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
            "actor": self.actor,
            "event": event,
            **fields,
        }
        self.file.write(json.dumps(record, separators=(",", ":"), sort_keys=True) + "\n")

    def packet(self, direction, packet, addr, bytes_count, note=""):
        self.log("packet_" + direction, message_type=packet.message_type.name,
                 task_id=packet.task_id, worker_id=packet.worker_id,
                 attempt=packet.attempt, payload_checksum=packet.checksum,
                 payload_bytes=len(packet.payload), datagram_bytes=bytes_count,
                 address=f"{addr[0]}:{addr[1]}", note=note)

    def close(self):
        self.file.close()

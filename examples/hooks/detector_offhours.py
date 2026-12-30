#!/usr/bin/env python3
"""flare-guard detector plugin example.

A detector plugin is any program that
  * reads file events from stdin, one JSON object per line, and
  * prints alerts to stdout, one JSON object per line.

This one raises an alert when
  1. anything reads a decoy or a secret-looking file between 01:00 and 05:00
     local time (when you are presumably asleep), or
  2. one process reads more than 40 different documents within 30 seconds
     (bulk collection).

config.toml:

    [[hooks.detector]]
    name = "offhours"
    command = "python"
    args = ["C:\\\\path\\\\to\\\\detector_offhours.py"]

Event line (input):
    {"type":"event","time_ms":1767000000000,"event":"open",
     "path":"C:\\\\Users\\\\me\\\\Documents\\\\x.docx","pid":4242,
     "process":{"pid":4242,"ppid":900,"name":"node.exe","exe":"C:\\\\...\\\\node.exe"},
     "decoy":false}
The first line is {"type":"hello",...}. Ignore unknown types and fields.

Alert line (output):
    {"type":"alert","rule":"offhours-read","severity":"high",
     "message":"...","pid":4242,"path":"C:\\\\..."}
`rule` may use letters, digits, '-' and '_'. `severity` is one of
info, low, medium, high, critical. Anything else you print is ignored.

Plugin alerts go through the same response policy, allowlist and safety
limits as built-in alerts. A plugin only ever sees events from this machine.
"""
import json
import sys
import time
from collections import defaultdict, deque

DOC_EXT = (".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".pdf", ".hwp", ".hwpx", ".txt")
SECRET_WORDS = ("wallet", "seed", "password", "secret", ".env", "id_rsa", "id_ed25519", "keystore", "비밀번호", "지갑")
BULK_FILES = 40
BULK_WINDOW_MS = 30_000

recent = defaultdict(deque)      # pid -> deque of (time_ms, path)
reported = {}                    # (rule, pid) -> time_ms of last alert


def emit(rule, severity, message, event):
    key = (rule, event.get("pid"))
    now = event.get("time_ms", 0)
    if now - reported.get(key, -10**12) < 60_000:
        return
    reported[key] = now
    print(json.dumps({"type": "alert", "rule": rule, "severity": severity, "message": message,
                      "pid": event.get("pid"), "path": event.get("path")}), flush=True)


for line in sys.stdin:
    try:
        ev = json.loads(line)
    except ValueError:
        continue
    if ev.get("type") != "event" or ev.get("event") not in ("open", "access"):
        continue
    path = ev.get("path", "")
    lower = path.lower()
    name = (ev.get("process") or {}).get("name", "unknown program")

    hour = time.localtime(ev.get("time_ms", 0) / 1000).tm_hour
    if 1 <= hour < 5 and (ev.get("decoy") or any(w in lower for w in SECRET_WORDS)):
        emit("offhours-read", "high", f"{name} read {path} in the middle of the night", ev)

    if lower.endswith(DOC_EXT) and ev.get("pid") is not None:
        q = recent[ev["pid"]]
        q.append((ev["time_ms"], lower))
        while q and ev["time_ms"] - q[0][0] > BULK_WINDOW_MS:
            q.popleft()
        if len({p for _, p in q}) > BULK_FILES:
            emit("bulk-document-read", "medium",
                 f"{name} read more than {BULK_FILES} documents in {BULK_WINDOW_MS // 1000} seconds", ev)
            q.clear()

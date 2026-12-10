#!/usr/bin/env python3
"""ProVigil plugin kit: push records from any system into ProVigil.

Make an ingest key on the Log Sources page (one key per source), then run, for example:

    PROVIGIL_URL=https://provigil.example.com PROVIGIL_KEY=pvk_... \
        python3 provigil_push.py records.json

The file can be a JSON array, one JSON object, or one JSON object per line. Each record is
sent as one line; ProVigil reads it with your parsers (Log Sources -> Parsers). Windows event
records (Winlogbeat / NXLog JSON) go through the Windows event analysis.

Use `push(records)` from your own code the same way. Only the Python standard library is used.
"""
import json
import os
import sys
import urllib.request

BATCH = 5000


def push(records, url=None, key=None, source_type="generic"):
    """Sends records (dicts or strings) in batches; returns how many ProVigil accepted."""
    url = (url or os.environ["PROVIGIL_URL"]).rstrip("/") + "/api/siem/ingest"
    key = key or os.environ["PROVIGIL_KEY"]
    sent = 0
    for i in range(0, len(records), BATCH):
        lines = [r if isinstance(r, str) else json.dumps(r, separators=(",", ":")) for r in records[i:i + BATCH]]
        body = json.dumps({"source_type": source_type, "raw_log": "\n".join(lines)}).encode()
        req = urllib.request.Request(url, data=body, method="POST", headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {key}",
        })
        with urllib.request.urlopen(req, timeout=60) as resp:
            sent += json.load(resp).get("count", 0)
    return sent


def read_records(path):
    text = open(path, encoding="utf-8").read().strip()
    try:
        data = json.loads(text)
        return data if isinstance(data, list) else [data]
    except json.JSONDecodeError:
        return [json.loads(line) for line in text.splitlines() if line.strip()]


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: provigil_push.py <records.json>")
    print(f"accepted {push(read_records(sys.argv[1]))} records")

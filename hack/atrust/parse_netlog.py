#!/usr/bin/env python3
"""Parse a Chromium net-log (--log-net-log=...) into events and pull out
requests/responses to a given host, including request headers such as
x-sdp-env.

Chromium's net-log is a JSON object that is streamed: the "events" array is
never closed if the process is killed, so the file is not valid JSON at exit.
This script parses the header and then the events incrementally.

Usage:
  parse_netlog.py <netlog.json> [--host SUBSTR] [--dump-urls] [--env]
"""
import argparse
import json
import sys


def parse(path):
    raw = open(path, "r", encoding="utf8", errors="replace").read()
    i = raw.find('"events":')
    if i < 0:
        raise SystemExit("no events array found")
    j = raw.find("[", i)

    header = raw[:i].strip().rstrip(",")
    try:
        hdr = json.loads(header + "}")
    except json.JSONDecodeError:
        hdr = {}

    dec = json.JSONDecoder()
    events = []
    pos = j + 1
    n = len(raw)
    while pos < n:
        ch = raw[pos]
        if ch in " \t\r\n,":
            pos += 1
            continue
        if ch == "]":
            break
        try:
            obj, end = dec.raw_decode(raw, pos)
        except json.JSONDecodeError:
            break
        events.append(obj)
        pos = end
    return hdr, events


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("path")
    ap.add_argument("--host", default=None)
    ap.add_argument("--dump-urls", action="store_true")
    ap.add_argument("--env", action="store_true", help="print x-sdp-env headers")
    ap.add_argument("--out", default=None, help="write events json here")
    args = ap.parse_args()

    hdr, events = parse(args.path)
    types = (hdr.get("constants") or {}).get("logEventTypes") or {}
    inv = {v: k for k, v in types.items()}
    print(f"events: {len(events)}", file=sys.stderr)

    if args.out:
        json.dump(events, open(args.out, "w"))
        print(f"wrote {args.out}", file=sys.stderr)

    # index events by source id
    byid = {}
    for e in events:
        sid = (e.get("source") or {}).get("id")
        if sid is not None:
            byid.setdefault(sid, []).append(e)

    if args.dump_urls:
        for e in events:
            if e.get("type") == 100:  # URL_REQUEST_START_JOB
                u = (e.get("params") or {}).get("url", "")
                if not args.host or args.host in u:
                    print(u)

    if args.env:
        for e in events:
            if e.get("type") != 164:  # SEND_REQUEST_HEADERS
                continue
            hs = (e.get("params") or {}).get("headers") or []
            env = [h for h in hs if h.lower().startswith("x-sdp-env")]
            if not env:
                continue
            sid = (e.get("source") or {}).get("id")
            url = ""
            for x in byid.get(sid, []):
                if x.get("type") == 100:
                    url = (x.get("params") or {}).get("url", "")
            val = env[0].split(":", 1)[1].strip()
            print(f"{url}\n  x-sdp-env len={len(val)}  {val[:80]}...")


if __name__ == "__main__":
    main()

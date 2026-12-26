#!/usr/bin/env python3
"""Stands in for masscan in the tests. FAKE_MASSCAN picks how it behaves."""
import json
import os
import signal
import sys
import time

out = sys.argv[sys.argv.index("-oJ") + 1]
mode = os.environ.get("FAKE_MASSCAN", "ok")
if os.environ.get("FAKE_ARGS"):
    with open(os.environ["FAKE_ARGS"], "w") as f:
        json.dump(sys.argv[1:], f)


def finish(*_):
    with open(os.environ["FAKE_JSON"]) as src, open(out, "w") as dst:
        dst.write(src.read())
    sys.exit(0)


if mode == "denied":
    sys.stderr.write("[-] FAIL: permission denied\n[hint]: need to sudo or run as root\n")
    sys.exit(1)
if mode == "hang":  # Seen with masscan 1.3.2 on a quiet network: done, but still counting down.
    signal.signal(signal.SIGINT, finish)
    for n in range(8, 400):
        sys.stderr.write(f"rate:  0.00-kpps, 100.00% done, waiting -{n}-secs, found=2       \r")
        sys.stderr.flush()
        time.sleep(0.02)
sys.stderr.write("Scanning 2 hosts [1001 ports/host]\nrate:  0.00-kpps, 100.00% done, waiting 0-secs, found=2       \r")
finish()

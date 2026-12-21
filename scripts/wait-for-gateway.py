#!/usr/bin/env python3
"""Wait until the loopback Denbox gateway accepts TCP connections."""

from __future__ import annotations

import argparse
import socket
import time


def wait_for_gateway(host: str, port: int, timeout: float, interval: float = 0.1) -> bool:
    deadline = time.monotonic() + timeout
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        try:
            with socket.create_connection((host, port), timeout=min(1.0, remaining)):
                return True
        except OSError:
            time.sleep(min(interval, max(0.0, remaining)))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8775)
    parser.add_argument("--timeout", type=float, default=30.0)
    args = parser.parse_args()
    if not 1 <= args.port <= 65535 or args.timeout <= 0:
        parser.error("port must be 1-65535 and timeout must be positive")
    if wait_for_gateway(args.host, args.port, args.timeout):
        print(f"ready {args.host}:{args.port}")
        return 0
    print(f"timed out waiting for {args.host}:{args.port}")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())

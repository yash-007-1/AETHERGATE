"""Load test a running AetherGate and check that budgets hold under concurrency.

    python scripts/loadtest.py --url http://127.0.0.1:8000 --admin-key KEY \
        --requests 2000 --concurrency 32 --budget 500

Issues ``--grants`` grants (default 1) with ``--budget`` calls each, fires
``--requests`` calls spread evenly across them from ``--concurrency`` threads,
and checks that each grant allowed exactly as many calls as its budget permits.
One grant is the worst case: every call contends for the same row lock.
Uses the demo ``calculator_add`` tool, or ``--tool``/``--args`` for your own.
"""

from __future__ import annotations

import argparse
import json
import statistics
import sys
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor

import httpx


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--url", default="http://127.0.0.1:8000")
    p.add_argument("--admin-key", required=True)
    p.add_argument("--requests", type=int, default=2000)
    p.add_argument("--concurrency", type=int, default=32)
    p.add_argument("--budget", type=int, default=500, help="calls allowed per grant")
    p.add_argument("--grants", type=int, default=1, help="spread calls over this many grants")
    p.add_argument("--tool", default="calculator_add")
    p.add_argument("--args", default='{"a": 1, "b": 2}')
    a = p.parse_args()

    admin = httpx.Client(base_url=a.url, headers={"Authorization": f"Bearer {a.admin_key}"}, timeout=30)
    grants = []
    for i in range(a.grants):
        res = admin.post(
            "/v1/grants",
            json={
                "agent_id": f"loadtest-{i}",
                "task": "load test",
                "scopes": [{"tool": a.tool}],
                "max_calls": a.budget,
                "ttl_seconds": 3600,
            },
        )
        res.raise_for_status()
        grants.append(res.json())
    args = json.loads(a.args)

    local = threading.local()

    def call(i: int) -> tuple[int, str, float]:
        if not hasattr(local, "client"):
            local.client = httpx.Client(base_url=a.url, timeout=60)
        token = grants[i % a.grants]["token"]
        start = time.perf_counter()
        r = local.client.post(
            "/v1/execute",
            json={"tool": a.tool, "args": args},
            headers={"Authorization": f"Bearer {token}"},
        )
        return r.status_code, r.json().get("reason") or r.json().get("status"), time.perf_counter() - start

    started = time.perf_counter()
    with ThreadPoolExecutor(max_workers=a.concurrency) as pool:
        results = list(pool.map(call, range(a.requests)))
    elapsed = time.perf_counter() - started

    statuses = Counter(code for code, _, _ in results)
    reasons = Counter(reason for _, reason, _ in results)
    latencies = sorted(lat * 1000 for _, _, lat in results)
    used = [admin.get(f"/v1/grants/{g['grant_id']}").json()["calls_used"] for g in grants]
    per_grant = [len(range(i, a.requests, a.grants)) for i in range(a.grants)]
    expected = [min(a.budget, n) for n in per_grant]

    print(f"requests:     {a.requests} in {elapsed:.2f}s ({a.requests / elapsed:.0f} req/s, {a.concurrency} threads)")
    print(
        f"latency ms:   p50 {statistics.median(latencies):.1f}  p95 {latencies[int(len(latencies) * 0.95)]:.1f}  "
        f"p99 {latencies[int(len(latencies) * 0.99)]:.1f}  max {latencies[-1]:.1f}"
    )
    print(f"HTTP status:  {dict(sorted(statuses.items()))}")
    print(f"outcomes:     {dict(reasons)}")
    print(f"budget:       {sum(used)} used, {sum(expected)} expected ({a.grants} grants x {a.budget})")

    ok = statuses.get(200, 0) == sum(expected) and used == expected and set(statuses) <= {200, 403}
    print("RESULT:       " + ("PASS - budget held exactly" if ok else "FAIL"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

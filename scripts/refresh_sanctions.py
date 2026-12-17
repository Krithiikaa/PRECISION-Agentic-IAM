#!/usr/bin/env python3
"""Download the official UN and OFAC sanctions lists into the running system.

    cd backend && .venv/bin/python ../scripts/refresh_sanctions.py

Runs as `sanctions-list-service`, the machine principal whose only role is
`sanctions_admin`. The API downloads both lists itself (this script sends no
list data), verifies them, supersedes the previous download of each source and
re-screens every customer whose KYC is still open.

Run it before onboarding customers: until a list is loaded every screening is
UNAVAILABLE, and an UNAVAILABLE screening blocks KYC verification. Re-run it
regularly; both publishers update their lists without notice.
"""
from __future__ import annotations

import json
import pathlib
import sys
import urllib.error
import urllib.request

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import cp_sign                                                  # noqa: E402

API = "http://localhost:8000"


def main() -> int:
    path = "/api/v1/sanctions/refresh"
    data, headers = cp_sign.signed(cp_sign.SANCTIONS_SERVICE, "POST", path, None)
    request = urllib.request.Request(API + path, data=data, method="POST", headers=headers)
    print("Downloading the UN Consolidated List and the OFAC SDN list (this takes a minute)...")
    try:
        with urllib.request.urlopen(request, timeout=900) as response:
            status, body = response.status, json.loads(response.read())
    except urllib.error.HTTPError as exc:
        status, raw = exc.code, exc.read()
        try:
            body = json.loads(raw)
        except json.JSONDecodeError:
            print(f"HTTP {status}: {raw[:300]!r}")
            return 1
    except urllib.error.URLError as exc:
        print(f"Cannot reach the IAM API at {API}: {exc}")
        return 1
    for r in body.get("results", []):
        if r.get("status") == "LOADED":
            print(f"  {r['source']:<9} LOADED   published {r['published']}  "
                  f"{r['record_count']} records ({r['individual_count']} individuals)  "
                  f"sha256 {r['sha256'][:16]}...")
        else:
            print(f"  {r.get('source', '?'):<9} REFUSED  {r.get('reason', body)}")
    if "results" not in body:
        print(f"HTTP {status}: {body}")
        return 1
    print(f"Re-screened {body.get('rescreened_customers', 0)} customer(s) with open KYC.")
    return 0 if status == 200 else 1


if __name__ == "__main__":
    sys.exit(main())

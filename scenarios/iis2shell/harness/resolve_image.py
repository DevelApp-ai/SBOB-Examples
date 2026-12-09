#!/usr/bin/env python3
"""Resolve the newest PRE-PATCH .NET Framework ASP.NET base image tag from MCR.

NemesIIS (CVE-2026-142748) was patched 2026-12-08, so the lab needs an image whose
OS patch timestamp is strictly before 2026-12-08. Tags look like:
  4.8-20261209-windowsservercore-ltsc2025   (post-patch, reject)
  4.8-20261201-windowsservercore-ltsc2025   (pre-patch, accept)

Usage: resolve_image.py [--patch-cutoff 20261208] [--os ltsc2025]   prints the tag.
Anonymous MCR auth: bearer token from the oauth2 endpoint, then paginated tag list.
"""
import argparse
import json
import re
import sys
import urllib.request

REPO = "dotnet/framework/aspnet"


def http_json(url: str, headers: dict | None = None) -> bytes:
    req = urllib.request.Request(url, headers=headers or {})
    with urllib.request.urlopen(req, timeout=30) as r:
        return r.read()


def get_token() -> str:
    url = f"https://mcr.microsoft.com/oauth2/token?service=mcr.microsoft.com&scope=repository:{REPO}:pull"
    return json.loads(http_json(url))["access_token"]


def list_tags(token: str) -> list[str]:
    tags: list[str] = []
    last = ""
    for _ in range(50):
        url = f"https://mcr.microsoft.com/v2/{REPO}/tags/list?n=1000"
        if last:
            url += f"&last={last}"
        data = json.loads(http_json(url, {"Authorization": f"Bearer {token}"}))
        batch = data.get("tags", [])
        tags.extend(batch)
        if not batch:
            break
        last = batch[-1]
        link = None  # n=1000 covers the whole repo; pagination via last is enough
    return tags


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--patch-cutoff", default="20261208")
    ap.add_argument("--os", default="ltsc2025", help="image OS tag suffix, e.g. ltsc2025 / ltsc2022")
    ap.add_argument("--min-tag", default="4.8")
    args = ap.parse_args()

    token = get_token()
    tags = list_tags(token)
    pat = re.compile(rf"^{re.escape(args.min_tag)}-(\d{{8}})-windowsservercore-{re.escape(args.os)}$")
    cands = []
    for t in tags:
        m = pat.match(t)
        if m and m.group(1) < args.patch_cutoff:
            cands.append((m.group(1), t))
    if not cands:
        print(f"FAIL: no pre-{args.patch_cutoff} {args.os} tag found", file=sys.stderr)
        return 1
    cands.sort()
    tag = cands[-1][1]
    print(tag)
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Resolve the newest PRE-PATCH .NET Framework ASP.NET base image tag from MCR.

NemesIIS (CVE-2026-142748) was patched 2026-12-08, so the lab needs an image whose
OS patch timestamp is strictly before 2026-12-08. Tags look like:
  4.8-20261209-windowsservercore-ltsc2025   (post-patch, reject)
  4.8-20261201-windowsservercore-ltsc2025   (pre-patch, accept)

Usage: resolve_image.py [--patch-cutoff 20261208] [--os ltsc2025]   prints the tag.
Anonymous MCR auth: bearer token from the oauth2 endpoint, then the v2 tags list.
"""
import argparse
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

REPO = "dotnet/framework/aspnet"
UA = {"User-Agent": "sbob-examples-iis-lane/1.0 (github-actions)"}


def http(url: str, headers: dict | None = None) -> bytes:
    req = urllib.request.Request(url, headers={**UA, **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.read()
    except urllib.error.HTTPError as e:
        body = e.read(300).decode("utf-8", "replace")
        raise RuntimeError(f"HTTP {e.code} for {url}: {body}") from e


def get_token() -> str | None:
    q = urllib.parse.urlencode({
        "service": "mcr.microsoft.com",
        "scope": f"repository:{REPO}:pull",
    })
    try:
        data = json.loads(http(f"https://mcr.microsoft.com/oauth2/token?{q}"))
        return data.get("access_token") or data.get("token")
    except Exception as e:
        print(f"WARN: token fetch failed ({e}); trying anonymous tag list", file=sys.stderr)
        return None


def list_tags(token: str | None) -> list[str]:
    tags: list[str] = []
    last = ""
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    for _ in range(50):
        url = f"https://mcr.microsoft.com/v2/{REPO}/tags/list?n=1000"
        if last:
            url += f"&last={urllib.parse.quote(last)}"
        data = json.loads(http(url, headers))
        batch = data.get("tags", [])
        if not batch:
            break
        tags.extend(batch)
        last = batch[-1]
    return tags


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--patch-cutoff", default="20261208")
    ap.add_argument("--os", default="ltsc2025", help="image OS tag suffix, e.g. ltsc2025 / ltsc2022")
    ap.add_argument("--min-tag", default="4.8")
    args = ap.parse_args()

    token = get_token()
    tags = list_tags(token)
    print(f"fetched {len(tags)} tags from MCR", file=sys.stderr)
    if not tags:
        print("FAIL: empty tag list from MCR", file=sys.stderr)
        return 1
    pat = re.compile(rf"^{re.escape(args.min_tag)}(?:\.[0-9]+)*-(\d{{8}})-windowsservercore-{re.escape(args.os)}$")
    cands = []
    for t in tags:
        m = pat.match(t)
        if m and m.group(1) < args.patch_cutoff:
            cands.append((m.group(1), t))
    if not cands:
        print(f"FAIL: no pre-{args.patch_cutoff} {args.os} tag among {len(tags)} tags", file=sys.stderr)
        return 1
    cands.sort()
    tag = cands[-1][1]
    print(tag)
    return 0


if __name__ == "__main__":
    sys.exit(main())

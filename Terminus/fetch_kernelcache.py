#!/usr/bin/env python3
"""Fetch only the exact-build kernelcache from the iPhone17,5 27.0 IPSW.

Terminus resolves KASLR and the ANE carrier geometry against this exact file.
Bundling it removes the runtime download (and any chance of resolving against
a different build's kernelcache).
"""
import sys

URL = ("https://updates.cdn-apple.com/2026FallFCS/"
       "d79065c6-1467-4207-b204-4c8f9d080aa1/"
       "iPhone17,5_27.0_24A437_Restore.ipsw")
MEMBER = "kernelcache.release.v59"


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: fetch_kernelcache.py <output path>", file=sys.stderr)
        return 2
    import remotezip
    with remotezip.RemoteZip(URL) as archive:
        data = archive.read(MEMBER)
    if len(data) < (1 << 20):
        print(f"kernelcache too small: {len(data)}", file=sys.stderr)
        return 1
    with open(sys.argv[1], "wb") as handle:
        handle.write(data)
    print(f"kernelcache {MEMBER}: {len(data)} bytes -> {sys.argv[1]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

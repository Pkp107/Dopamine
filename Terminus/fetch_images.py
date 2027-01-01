#!/usr/bin/env python3
"""Fetch the exact kernelcache, SPTM and TXM images from the iPhone17,5 27.0 IPSW.

Terminus derives KASLR and the ANE carrier geometry from the kernelcache, and
Dopamine's XPF needs the SPTM/TXM images to pick the SPTM symbol set (without
them it falls back to the non-SPTM finders and fails on 27.0).

Usage: fetch_images.py <output-directory>
Writes <out>/kernelcache, <out>/sptm.img4, <out>/txm.img4
"""
import plistlib
import sys
import time

URL = ("https://updates.cdn-apple.com/2026FallFCS/"
       "d79065c6-1467-4207-b204-4c8f9d080aa1/"
       "iPhone17,5_27.0_24A437_Restore.ipsw")
DEVICE_CLASS = "v59ap"
OUTPUTS = {
    "KernelCache": "kernelcache",
    "Ap,SecurePageTableMonitor": "sptm.img4",
    "Ap,TrustedExecutionMonitor": "txm.img4",
}


def fetch_once(out_dir: str) -> int:
    import os

    import remotezip

    with remotezip.RemoteZip(URL) as archive:
        manifest = plistlib.loads(archive.read("BuildManifest.plist"))
        identity = None
        for candidate in manifest["BuildIdentities"]:
            info = candidate.get("Info", {})
            if info.get("DeviceClass") != DEVICE_CLASS:
                continue
            if info.get("Variant", "").startswith("Research"):
                continue
            identity = candidate
            break
        if identity is None:
            print("no matching build identity", file=sys.stderr)
            return 1
        manifest_entries = identity["Manifest"]
        for key, name in OUTPUTS.items():
            entry = manifest_entries.get(key)
            if not entry:
                print(f"missing {key} in manifest", file=sys.stderr)
                return 1
            member = entry["Info"]["Path"]
            data = archive.read(member)
            if len(data) < 1024:
                print(f"{key} too small ({len(data)} bytes)", file=sys.stderr)
                return 1
            path = os.path.join(out_dir, name)
            with open(path, "wb") as handle:
                handle.write(data)
            print(f"{member} -> {path} ({len(data)} bytes)")
    return 0


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: fetch_images.py <output-directory>", file=sys.stderr)
        return 2
    out_dir = sys.argv[1]
    # The Apple CDN occasionally answers a range request with 501
    # ("Unsupported client range"); the same request succeeds a little later.
    last = 1
    for attempt in range(1, 7):
        try:
            return fetch_once(out_dir)
        except Exception as error:  # remotezip.RemoteIOError, HTTPError, ...
            last = 1
            print(f"fetch_images attempt {attempt} failed: {error}",
                  file=sys.stderr)
            if attempt < 6:
                time.sleep(5 * attempt)
    return last


if __name__ == "__main__":
    raise SystemExit(main())

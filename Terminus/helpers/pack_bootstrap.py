#!/usr/bin/env python3
# Packs every Mach-O executable/dylib from the Procursus bootstrap and the
# basebin tar into framework-shaped bundles inside Dopamine.app/Frameworks so
# that the IPA signer (ESign) re-signs them with the user's Apple Development
# certificate. A manifest maps each signed copy back to its /var/jb path so the
# root child can overwrite the ad-hoc originals at runtime.
#
# Usage: pack_bootstrap.py <Dopamine.app> <repo root>

import io
import os
import struct
import sys
import tarfile

try:
    import zstandard
except Exception:
    zstandard = None

MACHO_MAGICS = {
    b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf", b"\xfe\xed\xfa\xce",
    b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca",
}


class Packer:
    def __init__(self, app):
        self.app = app
        self.out_dir = os.path.join(app, "Frameworks")
        os.makedirs(self.out_dir, exist_ok=True)
        self.manifest = []
        self.next_idx = 1

    def add(self, name, data, dest_rel):
        base = os.path.basename(dest_rel)
        idx = "PB%04d" % self.next_idx
        self.next_idx += 1
        fw_dir = os.path.join(self.out_dir, idx + ".framework")
        os.makedirs(fw_dir, exist_ok=True)
        with open(os.path.join(fw_dir, idx), "wb") as f:
            f.write(data)
        plist = f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
\t<key>CFBundleDevelopmentRegion</key><string>en</string>
\t<key>CFBundleExecutable</key><string>{idx}</string>
\t<key>CFBundleIdentifier</key><string>com.parth.terminus.pb.{idx}</string>
\t<key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
\t<key>CFBundleName</key><string>{idx}</string>
\t<key>CFBundlePackageType</key><string>FMWK</string>
\t<key>CFBundleShortVersionString</key><string>1.0</string>
\t<key>CFBundleVersion</key><string>1</string>
\t<key>MinimumOSVersion</key><string>15.0</string>
</dict>
</plist>
"""
        with open(os.path.join(fw_dir, "Info.plist"), "w") as f:
            f.write(plist)
        self.manifest.append("%s\t%s\t%s" % (idx, dest_rel, base))

    def feed_tar(self, tf, prefix_map):
        count = 0
        for member in tf:
            if not member.isfile():
                continue
            name = member.name
            while name.startswith("./"):
                name = name[2:]
            dest = None
            for src_prefix, dst_prefix in prefix_map:
                if name.startswith(src_prefix):
                    dest = dst_prefix + name[len(src_prefix):]
                    break
            if dest is None:
                continue
            f = tf.extractfile(member)
            if f is None:
                continue
            data = f.read()
            if data[:4] not in MACHO_MAGICS:
                continue
            self.add(name, data, dest)
            count += 1
        return count

    def finish(self):
        with open(os.path.join(self.out_dir, "PB_manifest.txt"), "w") as f:
            f.write("\n".join(self.manifest) + "\n")
        print("pack_bootstrap: packed %d Mach-O files" % len(self.manifest))


def main():
    app = sys.argv[1]
    repo = sys.argv[2]

    packer = Packer(app)

    # Procursus bootstrap (zstd compressed tar shipped as an app resource).
    boot_zst = os.path.join(app, "bootstrap_1900.tar.zst")
    if os.path.exists(boot_zst) and zstandard is not None:
        dctx = zstandard.ZstdDecompressor()
        with open(boot_zst, "rb") as raw:
            with dctx.stream_reader(raw) as reader:
                with tarfile.open(fileobj=reader, mode="r|") as tf:
                    n = packer.feed_tar(tf, [("var/jb/", "")])
        print("pack_bootstrap: bootstrap Mach-O count %d" % n)
    else:
        print("pack_bootstrap: bootstrap_1900.tar.zst missing or zstandard unavailable")

    # basebin (plain tar built by BaseBin/Makefile, entries under basebin/).
    basebin_tar = os.path.join(repo, "BaseBin", "basebin.tar")
    if os.path.exists(basebin_tar):
        with open(basebin_tar, "rb") as raw:
            with tarfile.open(fileobj=raw, mode="r|") as tf:
                n = packer.feed_tar(tf, [("basebin/", "basebin/")])
        print("pack_bootstrap: basebin Mach-O count %d" % n)
    else:
        print("pack_bootstrap: basebin.tar missing")

    # Sileo 2.5.1 from the app's bundled sileo.deb: apply the two iOS 27 fixes
    # (giveMeRoot path check + Sileo persona-spawn fallback), ship the app tree
    # as resources and pack the two binaries for ESign signing.
    pack_sileo(packer, repo)

    packer.finish()


def read_ar_member(blob, wanted):
    if blob[:8] != b"!<arch>\n":
        return None
    off = 8
    while off + 60 <= len(blob):
        hdr = blob[off:off + 60]
        name = hdr[0:16].decode("ascii", "replace").strip()
        size = int(hdr[48:58].decode("ascii").strip() or "0")
        data = blob[off + 60:off + 60 + size]
        if name.rstrip("/") == wanted:
            return data
        off += 60 + size + (size & 1)
    return None


def patch_sileo(blob):
    if len(blob) != 4539872:
        return None
    buf = bytearray(blob)
    patches = {0x9ea4: bytes.fromhex("667b0b94"), 0x170110: bytes.fromhex("cbe20594")}
    fallback = bytes.fromhex("00008052")
    for off, orig in patches.items():
        if bytes(buf[off:off + 4]) != orig:
            return None
        buf[off:off + 4] = fallback
    return bytes(buf)


def build_givemeroot_bridge(repo, out_path):
    """Compile the Terminus giveMeRoot bridge (forwards to the root daemon).

    Needs the iOS SDK toolchain (CI runs on macOS with xcrun). Returns True on
    success and leaves the binary at out_path."""
    import subprocess
    src = os.path.join(repo, "Terminus", "helpers", "givemeroot_bridge.c")
    if not os.path.exists(src):
        print("pack_bootstrap: givemeroot_bridge.c missing")
        return False
    cmd = ["xcrun", "--sdk", "iphoneos", "clang", "-arch", "arm64",
           "-miphoneos-version-min=15.0", "-O2", "-o", out_path, src]
    try:
        r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    except Exception as e:
        print("pack_bootstrap: bridge compile could not run: %s" % e)
        return False
    if r.returncode != 0:
        print("pack_bootstrap: bridge compile failed: %s" % r.stdout.decode("utf-8", "replace")[-600:])
        return False
    with open(out_path, "rb") as f:
        head = f.read(4)
    return head in MACHO_MAGICS


def patch_givemeroot(blob):
    if len(blob) != 52336:
        return None
    buf = bytearray(blob)
    old_path = b"/Applications/Sileo.app/Sileo\x00"
    new_path = b"/var/jb/Applications/Sileo.app/Sileo\x00"
    path_offset, ref_a, ref_b = 0x4700, 0x4004, 0x40a0
    if bytes(buf[0x44b4:0x44b4 + len(old_path)]) != old_path:
        return None
    if any(buf[path_offset:path_offset + 128]):
        return None
    ins = lambda v: (v & ~(0xfff << 10)) | (0x700 << 10)
    from struct import pack, unpack
    if unpack("<I", buf[ref_a:ref_a + 4])[0] != 0x9112d000:
        return None
    if unpack("<I", buf[ref_b:ref_b + 4])[0] != 0x9112d000:
        return None
    buf[ref_a:ref_a + 4] = pack("<I", ins(0x9112d000))
    buf[ref_b:ref_b + 4] = pack("<I", ins(0x9112d000))
    buf[path_offset:path_offset + len(new_path)] = new_path
    return bytes(buf)


def pack_sileo(packer, repo):
    import lzma
    deb_path = os.path.join(repo, "Application", "Dopamine", "Resources", "sileo.deb")
    if not os.path.exists(deb_path):
        print("pack_bootstrap: sileo.deb missing")
        return
    with open(deb_path, "rb") as f:
        blob = f.read()
    data_xz = read_ar_member(blob, "data.tar.xz")
    if not data_xz:
        print("pack_bootstrap: sileo data.tar.xz not found")
        return
    tar_bytes = lzma.decompress(data_xz)
    tf = tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:")
    dst_root = os.path.join(packer.app, "Frameworks", "SileoData", "Sileo.app")
    if os.path.exists(os.path.dirname(dst_root)):
        import shutil
        shutil.rmtree(os.path.dirname(dst_root))
    prefix = "var/jb/Applications/Sileo.app/"
    sileo_bin = gm_bin = None
    for m in tf:
        if not m.isfile():
            continue
        name = m.name.lstrip("./")
        if not name.startswith(prefix):
            continue
        rel = name[len(prefix):]
        if rel == "Sileo" or rel == "giveMeRoot" or rel.startswith("_CodeSignature/"):
            # The two Mach-Os are packed separately (dev-signed); a signature
            # directory would belong to the original ad-hoc binaries.
            if rel == "Sileo":
                sileo_bin = tf.extractfile(m).read()
            elif rel == "giveMeRoot":
                gm_bin = tf.extractfile(m).read()
            continue
        out = os.path.join(dst_root, rel)
        os.makedirs(os.path.dirname(out), exist_ok=True)
        data = tf.extractfile(m).read()
        with open(out, "wb") as f:
            f.write(data)
    if sileo_bin and gm_bin:
        ps = patch_sileo(sileo_bin)
        # giveMeRoot is our own bridge now: it forwards root commands to the
        # launchd-spawned root daemon (CONFIG_SETUID=0 makes the stock setuid
        # helper unable to gain root).
        import tempfile
        bridge_path = os.path.join(tempfile.gettempdir(), "terminus-givemeroot-bridge")
        pg = None
        if build_givemeroot_bridge(repo, bridge_path):
            with open(bridge_path, "rb") as f:
                pg = f.read()
            print("pack_bootstrap: giveMeRoot replaced with Terminus root-daemon bridge (%d bytes)" % len(pg))
        else:
            pg = patch_givemeroot(gm_bin)
            print("pack_bootstrap: WARNING giveMeRoot bridge build failed; using stock patched giveMeRoot")
        if ps and pg:
            packer.add("sileo", ps, "Applications/Sileo.app/Sileo")
            packer.add("givemeroot", pg, "Applications/Sileo.app/giveMeRoot")
            print("pack_bootstrap: sileo + giveMeRoot patched and packed")
        else:
            print("pack_bootstrap: sileo patch mismatch (not packing binaries)")
    else:
        print("pack_bootstrap: sileo binaries not found in deb")


if __name__ == "__main__":
    main()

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

    packer.finish()


if __name__ == "__main__":
    main()

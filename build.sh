#!/bin/bash
# Plato X premium build pipeline (runs on GitHub Actions macOS runner)
set -euo pipefail
cd "$(dirname "$0")"

echo "=== [1/6] ldid ==="
command -v ldid >/dev/null || brew install ldid
ldid -V || true

echo "=== [2/6] unpack decrypted payload ==="
if [ ! -d work/Payload/PlatoVPN.app ]; then
  mkdir -p work
  SRC=""
  for c in ../platox_payload.zip ./platox_payload.zip; do
    [ -f "$c" ] && SRC="$c" && break
  done
  [ -n "$SRC" ] || { echo "platox_payload.zip not found"; exit 1; }
  unzip -q "$SRC" -d work
  # zip may contain PlatoVPN.app/ at root level -> normalize to Payload/
  if [ -d work/PlatoVPN.app ] && [ ! -d work/Payload/PlatoVPN.app ]; then
    mkdir -p work/Payload && mv work/PlatoVPN.app work/Payload/
  fi
fi
[ -d work/Payload/PlatoVPN.app ] || { echo "Payload missing"; exit 1; }

echo "=== [3/6] build libplatoxpremium.dylib ==="
SDK="$(xcrun --sdk iphoneos --show-sdk-path)"
clang -arch arm64 -dynamiclib -fobjc-arc -O2 \
  -isysroot "$SDK" \
  -miphoneos-version-min=15.0 \
  -framework Foundation \
  -Wl,-install_name,@executable_path/Frameworks/libplatoxpremium.dylib \
  -o libplatoxpremium.dylib premium.m
file libplatoxpremium.dylib
ldid -S libplatoxpremium.dylib

echo "=== [4/6] patch PlatoVPN binary ==="
python3 patch_platox.py work/Payload/PlatoVPN.app/PlatoVPN PlatoVPN.patched --verify
cp work/Payload/PlatoVPN.app/PlatoVPN PlatoVPN.orig
python3 patch_platox.py work/Payload/PlatoVPN.app/PlatoVPN PlatoVPN.patched
cp PlatoVPN.patched work/Payload/PlatoVPN.app/PlatoVPN

echo "=== [5/6] sign ==="
# entitlements from ORIGINAL binary
ldid -e PlatoVPN.orig > platovpn_ents.plist || true
cat platovpn_ents.plist
cp libplatoxpremium.dylib work/Payload/PlatoVPN.app/Frameworks/
rm -rf work/Payload/PlatoVPN.app/_CodeSignature
ldid -S libplatoxpremium.dylib work/Payload/PlatoVPN.app/Frameworks/libplatoxpremium.dylib
ldid -Splatovpn_ents.plist work/Payload/PlatoVPN.app/PlatoVPN

# strip UISupportedDevices so TrollStore installs on any device
python3 - <<'PYEOF'
import plistlib, sys
p = 'work/Payload/PlatoVPN.app/Info.plist'
with open(p, 'rb') as f:
    d = plistlib.load(f)
d.pop('UISupportedDevices', None)
with open(p, 'wb') as f:
    plistlib.dump(d, f)
print('Info.plist UISupportedDevices stripped')
PYEOF

echo "=== [6/6] verify + package ==="
otool -l work/Payload/PlatoVPN.app/PlatoVPN | grep -A2 LC_LOAD_DYLIB | tail -3
otool -l work/Payload/PlatoVPN.app/PlatoVPN | grep cryptid
# quick byte check of the gate
python3 - <<'PYEOF'
d = open('work/Payload/PlatoVPN.app/PlatoVPN','rb').read()
assert d[0x1d84ac:0x1d84ac+8].hex() == '20008052c0035fd6', 'gate patch missing!'
print('gate patch verified in packaged binary')
PYEOF

cd work
mkdir -p ../out
# zip: Mach-O/dylib 0755 + STORED for big files, everything else deflated
python3 - <<'PYEOF'
import zipfile, os, stat
zf = zipfile.ZipFile('../out/PlatoX_2.1.1_premium.ipa', 'w', zipfile.ZIP_DEFLATED)
n = 0
for root, dirs, files in os.walk('Payload'):
    for f in files:
        p = os.path.join(root, f)
        rel = os.path.relpath(p, '.')
        st = os.stat(p)
        zi = zipfile.ZipInfo(rel, (2026, 1, 1, 0, 0, 0, 0, 0, 0))
        b = rel.split('/')[-1]
        if (st.st_size > 4*1024*1024) or b in ('PlatoVPN', 'libplatoxpremium.dylib') or '.appex/' in rel or '.framework/' in rel:
            zi.compress_type = zipfile.ZIP_STORED
        zi.external_attr = (0o755 if (st.st_mode & 0o111 or b in ('PlatoVPN','libplatoxpremium.dylib')) else 0o644) << 16
        with open(p, 'rb') as fh:
            zf.writestr(zi, fh.read())
        n += 1
zf.close()
print('zipped', n, 'files')
PYEOF
ls -la ../out/

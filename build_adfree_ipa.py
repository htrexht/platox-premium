#!/usr/bin/env python3
"""Build Plato X ad-free premium IPA using local zig + ldid (no macOS/GitHub needed)."""
import os, sys, zipfile, shutil, subprocess, struct

ROOT = r'C:\Users\shelleyzlz\AppData\Local\Temp\opencode\platox'
TMP = r'C:\Users\shelleyzlz\AppData\Local\Temp\opencode'
BLD = ROOT + r'\build'
ORIG = r'C:\Users\shelleyzlz\Desktop\platox\com.platoxvpn.apple_2.1.1_decrypted\Payload\PlatoVPN.app\PlatoVPN'
IPA_BASE = r'C:\Users\shelleyzlz\Desktop\platox\dist\PlatoX_2.1.1_premium.ipa'
IPA_OUT = r'C:\Users\shelleyzlz\Desktop\platox\dist\PlatoX_2.1.1_premium_adfree.ipa'
LDID = TMP + r'\ldid.exe'
ZIG = r'C:\Users\shelleyzlz\AppData\Roaming\Python\Python315\site-packages\ziglang\zig.exe'

sys.path.insert(0, BLD)
sys.path.insert(0, ROOT)
import patch_platox, patch_ads_static

def run(cmd, **kw):
    print('[+]', ' '.join(str(c) for c in cmd))
    r = subprocess.run(cmd, capture_output=True, text=True, **kw)
    if r.returncode != 0:
        print('  stdout:', r.stdout[-1500:])
        print('  stderr:', r.stderr[-1500:])
        raise SystemExit('command failed: %s' % cmd[0])
    if r.stdout.strip():
        print('  ', r.stdout.strip()[:500])
    if r.stderr.strip():
        print('  ', r.stderr.strip()[:500])
    return r

def main():
    assert os.path.exists(ZIG), 'zig not found: ' + ZIG
    assert os.path.exists(LDID), 'ldid not found: ' + LDID

    # 1. patch main binary
    d = bytearray(open(ORIG, 'rb').read())
    patch_platox.patch(ORIG, BLD + r'\_adfree_stage1.bin')
    d = bytearray(open(BLD + r'\_adfree_stage1.bin', 'rb').read())
    n = patch_ads_static.apply(d)
    main_out = BLD + r'\PlatoVPN.adfree.bin'
    open(main_out, 'wb').write(d)
    print('[+] static ad patches:', n)

    # 2. export entitlements from current signed IPA main binary
    ents = BLD + r'\ents'   # NO extension (ldid -S truncates at first '.')
    with zipfile.ZipFile(IPA_BASE) as z:
        cur_main = z.read('Payload/PlatoVPN.app/PlatoVPN')
    tmp_main = BLD + r'\_cur_main.bin'
    open(tmp_main, 'wb').write(cur_main)
    r = subprocess.run([LDID, '-e', tmp_main], capture_output=True)
    open(ents, 'wb').write(r.stdout)
    print('[+] entitlements bytes:', len(r.stdout), r.stdout[:80])

    # 3. ldid sign patched main binary
    run([LDID, '-S' + ents, main_out])
    signed_main = open(main_out, 'rb').read()
    print('[+] signed main size:', len(signed_main))

    # 4. compile new safe dylib with zig
    dylib_out = BLD + r'\libplatoxpremium.dylib'
    run([ZIG, 'cc', '-target', 'aarch64-ios.15.0', '-dynamiclib', '-nostdlib', '-O2',
         '-fno-builtin', '-fno-stack-protector', '-Wl,-undefined,dynamic_lookup',
         '-Wl,-install_name,@executable_path/Frameworks/libplatoxpremium.dylib',
         '-o', dylib_out, BLD + r'\premium.c'])
    run([LDID, '-S' + ents, dylib_out])
    print('[+] signed dylib size:', os.path.getsize(dylib_out))

    # 5. assemble new IPA from existing base IPA, replacing main + dylib
    with zipfile.ZipFile(IPA_BASE) as zin, zipfile.ZipFile(IPA_OUT, 'w') as zout:
        for info in zin.infolist():
            data = zin.read(info.filename)
            if info.filename == 'Payload/PlatoVPN.app/PlatoVPN':
                data = signed_main
            elif info.filename == 'Payload/PlatoVPN.app/Frameworks/libplatoxpremium.dylib':
                data = open(dylib_out, 'rb').read()
            zi = zipfile.ZipInfo(info.filename, date_time=info.date_time)
            zi.compress_type = info.compress_type
            zi.external_attr = info.external_attr
            zi.create_system = info.create_system
            zout.writestr(zi, data)
    print('[+] wrote', IPA_OUT, os.path.getsize(IPA_OUT))

    # 6. quick check
    with zipfile.ZipFile(IPA_OUT) as z:
        assert z.testzip() is None
        m = z.read('Payload/PlatoVPN.app/PlatoVPN')
        print('[+] gate:', m[0x1D84AC:0x1D84AC+8].hex())
        print('[+] popup:', m[0xAB2C4:0xAB2C4+4].hex())
        print('[+] adsample:', m[0x4E9A9C-0x100000000:0x4E9A9C-0x100000000+4].hex())

if __name__ == '__main__':
    main()

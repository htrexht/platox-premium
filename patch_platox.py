#!/usr/bin/env python3
"""
Plato X (PlatoVPN) 2.1.1 premium patch + LC_LOAD_DYLIB injector.

Patches (guarded - script aborts if bytes don't match):
  1. Membership gate sub_1001D84AC @ file off 0x1D84AC
     (reads MGUserInfo.memberType, switches over "none"/"trial"/"premium",
      returns true for trial/premium; 30 call sites app-wide)
     -> replaced with: mov w0, #1 ; ret   (always member/premium)
  2. LC_LOAD_DYLIB @executable_path/Frameworks/libplatoxpremium.dylib
     appended into header padding at file offset 0x3C88 (888 zero bytes
     between end of load commands and first section __text @ 0x4000).

Works on both Windows and macOS (pure stdlib).
"""
import struct, sys, os, shutil, json

GATE_OFF      = 0x1D84AC
GATE_ORIG     = bytes.fromhex('f85fbca9f65701a9')  # stp x28,x27,[sp,#-0x20]! prologue
GATE_PATCH    = bytes.fromhex('20008052c0035fd6')                  # mov w0,#1 ; ret

POPUP_OFF     = 0xAB2C4   # showExpirePayAlertView() entry (MGMain2ViewController+Other.swift)
POPUP_ORIG    = bytes.fromhex('fc6fbaa9')         # stp x28,x27,[sp,#-0x10]!
POPUP_PATCH   = bytes.fromhex('c0035fd6')          # ret

CMD_END_OFF   = 0x3C88          # 32 + sizeofcmds(0x3C68)
FIRST_SEC_OFF = 0x4000
DYLIB_PATH    = b'@executable_path/Frameworks/libplatoxpremium.dylib'

def patch(src, dst, verify_only=False):
    d = bytearray(open(src, 'rb').read())

    # --- sanity: header ---
    magic, = struct.unpack_from('<I', d, 0)
    assert magic == 0xFEEDFACF, 'not a 64-bit LE mach-o: %08x' % magic
    ncmds, sizeofcmds = struct.unpack_from('<II', d, 16)
    assert ncmds == 148 and sizeofcmds == 0x3C68, \
        'unexpected header: ncmds=%d sizeofcmds=0x%x' % (ncmds, sizeofcmds)
    assert 32 + sizeofcmds == CMD_END_OFF

    # --- sanity: cryptid must be 0 (decrypted dump) ---
    off = 32
    cryptid = None
    for _ in range(ncmds):
        cmd, size = struct.unpack_from('<II', d, off)
        if cmd == 0x2C:  # LC_ENCRYPTION_INFO_64
            cryptid = struct.unpack_from('<I', d, off + 16)[0]
        off += size
    assert cryptid == 0, 'cryptid=%d - binary is still FairPlay encrypted' % cryptid

    # --- patch 1: membership gate ---
    if d[GATE_OFF:GATE_OFF+8] == GATE_ORIG:
        d[GATE_OFF:GATE_OFF+8] = GATE_PATCH
        print('[+] patched membership gate @ 0x%X (mov w0,#1; ret)' % GATE_OFF)
    elif d[GATE_OFF:GATE_OFF+8] == GATE_PATCH:
        print('[=] membership gate already patched')
    else:
        raise SystemExit('[-] gate bytes mismatch: %s' % d[GATE_OFF:GATE_OFF+8].hex())

    # --- patch 2: never show "membership expired" paywall popup ---
    if d[POPUP_OFF:POPUP_OFF+4] == POPUP_ORIG:
        d[POPUP_OFF:POPUP_OFF+4] = POPUP_PATCH
        print('[+] disabled showExpirePayAlertView popup @ 0x%X (ret)' % POPUP_OFF)
    elif d[POPUP_OFF:POPUP_OFF+4] == POPUP_PATCH:
        print('[=] showExpirePayAlertView popup already disabled')
    else:
        raise SystemExit('[-] popup bytes mismatch: %s' % d[POPUP_OFF:POPUP_OFF+4].hex())

    if verify_only:
        return

    # --- patch 2: LC_LOAD_DYLIB in header padding ---
    if d[CMD_END_OFF:FIRST_SEC_OFF].count(0) != FIRST_SEC_OFF - CMD_END_OFF:
        raise SystemExit('[-] header padding is not zero - aborting')
    # build LC_LOAD_DYLIB
    name_off = 24
    path_padded = DYLIB_PATH + b'\0'
    while len(path_padded) % 8:
        path_padded += b'\0'
    cmdsize = name_off + len(path_padded)
    lc = struct.pack('<IIIIII', 0xC, cmdsize, name_off, 2, 0x10000, 0x10000) + path_padded
    assert cmdsize <= FIRST_SEC_OFF - CMD_END_OFF, 'not enough padding'
    d[CMD_END_OFF:CMD_END_OFF+cmdsize] = lc
    struct.pack_into('<I', d, 16, ncmds + 1)
    struct.pack_into('<I', d, 20, sizeofcmds + cmdsize)
    print('[+] injected LC_LOAD_DYLIB (%d bytes) @ 0x%X' % (cmdsize, CMD_END_OFF))

    open(dst, 'wb').write(d)
    print('[+] wrote %s (%d bytes)' % (dst, len(d)))

if __name__ == '__main__':
    if len(sys.argv) < 3:
        print('usage: patch_platox.py <PlatoVPN binary> <out> [--verify]')
        sys.exit(1)
    patch(sys.argv[1], sys.argv[2], '--verify' in sys.argv)

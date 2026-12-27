#!/usr/bin/env python3
"""
PlatoVPN 2.1.1 - static ad-blocking patches (file-level, safe for TrollStore).

All IMP addresses verified via Zword ObjC ABI metadata + Mach-O function_starts.
Patch forms:
  - trampoline in header padding: call completion(nil) then return (no app hang)
  - `ret` for void present/show/loadRequest methods

Must be applied BEFORE ldid re-signing.
"""
import struct

# header padding: LC_LOAD_DYLIB @0x3C88..0x3CD8 (80B); trampolines @0x3CE0..0x3D40
TRAMP_X2 = 0x3CE0   # completion block in x2
TRAMP_X3 = 0x3D00   # completion block in x3
TRAMP_X4 = 0x3D20   # completion block in x4

TRAMP_CODE = {
    # Block layout: isa@0, flags@8, reserved@12, invoke@16 => load [xN, #16]
    # Zero BOTH x1 and x2 before invoke: completion signatures are (ad, NSError*) or (NSError*);
    # leaving x2 as the original unitID/request arg makes the app treat it as NSError -> crash.
    TRAMP_X2: bytes.fromhex('c20000b4' '480840f9' 'e00302aa' '010080d2' '020080d2' '00011fd6' 'c0035fd6'),
    TRAMP_X3: bytes.fromhex('c30000b4' '680840f9' 'e00303aa' '010080d2' '020080d2' '00011fd6' 'c0035fd6'),
    TRAMP_X4: bytes.fromhex('c40000b4' '880840f9' 'e00304aa' '010080d2' '020080d2' '00011fd6' 'c0035fd6'),
}
# cbz xN,#0x18 ; ldr x8,[xN,#16] ; mov x0,xN ; mov x1,#0 ; mov x2,#0 ; br x8 ; ret

RET = 0xD65F03C0

# (VA, 'x2'/'x3'/'x4'/'ret', comment)
PATCHES = [
    # --- AdMob init ---
    (0x1004e9a9c, 'x2', '-[GADMobileAds startWithCompletionHandler:]'),
    # --- AdMob full-screen loads: 2-arg completion (ad, NSError*) ->
    #     plain `ret` (do NOT invoke completion: nil ad + nil error hits `ad!` trap;
    #     garbage error is bridged as SwiftError -> crash) ---
    (0x10045a090, 'ret', '+[GADAppOpenAd loadWithAdUnitID:request:completionHandler:]'),
    (0x1004bacdc, 'ret', '+[GADInterstitialAd loadWithAdUnitID:request:completionHandler:]'),
    (0x1004d1124, 'ret', '+[GADRewardedAd loadWithAdUnitID:request:completionHandler:]'),
    (0x10046ee24, 'ret', '+[GADRewardedInterstitialAd loadWithAdUnitID:request:completionHandler:]'),
    # --- AdMob loadWithAdResponseString (2-arg completion -> ret) ---
    (0x10045a2c0, 'ret', '+[GADAppOpenAd loadWithAdResponseString:completionHandler:]'),
    (0x1004badfc, 'ret', '+[GADInterstitialAd loadWithAdResponseString:completionHandler:]'),
    (0x1004d131c, 'ret', '+[GADRewardedAd loadWithAdResponseString:completionHandler:]'),
    (0x10046f01c, 'ret', '+[GADRewardedInterstitialAd loadWithAdResponseString:completionHandler:]'),
    # --- AdMob banner / native ---
    (0x100448474, 'ret', '-[GADBannerView loadRequest:]'),
    (0x100448538, 'ret', '-[GADBannerView loadWithAdResponseString:]'),
    (0x100457e40, 'ret', '-[GADAdLoader loadRequest:]'),
    (0x100457b64, 'ret', '-[GADAdLoader loadRequestWithTarget:]'),
    # --- AdMob present ---
    (0x10045a554, 'ret', '-[GADAppOpenAd presentFromRootViewController:]'),
    (0x1004bb168, 'ret', '-[GADInterstitialAd presentFromRootViewController:]'),
    (0x1004d1740, 'ret', '-[GADRewardedAd presentFromRootViewController:userDidEarnRewardHandler:]'),
    (0x10046f2b4, 'ret', '-[GADRewardedInterstitialAd presentFromRootViewController:userDidEarnRewardHandler:]'),
    # --- Yandex ---
    (0x1005358bc, 'x2', '+[YMAYandexAds initializeSDKWithCompletionHandler:]'),
    # Yandex loader callbacks are 2-arg (ad, NSError*) -> ret (do not call completion)
    (0x10052c628, 'ret', '-[YMAInterstitialAdLoader loadAdWith:completionHandler:]'),
    (0x10052ec40, 'ret', '-[YMARewardedAdLoader loadAdWith:completionHandler:]'),
    (0x10052cd58, 'ret', '-[YMAInterstitialAdLoader _loadAdWithAdUnitID:readyResponse:completion:]'),
    (0x10052f334, 'ret', '-[YMARewardedAdLoader _loadAdWithAdUnitID:readyResponse:completion:]'),
    (0x100528ca0, 'ret', '-[YMABannerAdView loadAdWithRequest:]'),
    (0x10052b5fc, 'ret', '-[YMAInterstitialAd showFromViewController:]'),
    (0x10052da08, 'ret', '-[YMARewardedAd showFromViewController:]'),
    # --- UMP consent ---
    (0x100514980, 'x3', '-[UMPConsentInformation requestConsentInfoUpdateWithParameters:completionHandler:]'),
    # UMP form load callbacks are 2-arg (form, NSError*) -> ret (do not call completion)
    (0x100518ae8, 'ret', '+[UMPConsentForm loadWithCompletionHandler:]'),
    (0x100518b00, 'ret', '+[UMPConsentForm loadWithOrigin:completionHandler:]'),
    (0x100518f9c, 'x3', '+[UMPConsentForm loadAndPresentIfRequiredFromViewController:completionHandler:]'),
    (0x10051916c, 'x3', '+[UMPConsentForm presentPrivacyOptionsFormFromViewController:completionHandler:]'),
    (0x1005194c4, 'x3', '-[UMPConsentForm presentFromViewController:completionHandler:]'),
    (0x10051992c, 'ret', '-[UMPConsentForm presentView:fromViewController:]'),
]


def branch_to(pc, target):
    off = (target - pc) >> 2
    assert -0x2000000 <= off <= 0x1FFFFFF, 'branch out of range'
    return (0x14000000 | (off & 0x3FFFFFF)) & 0xFFFFFFFF


def apply(d):
    """d: bytearray of main binary; returns count of patched sites."""
    # install trampolines in header padding (keys are FILE OFFSETS; verify zero first)
    for off, code in TRAMP_CODE.items():
        assert len(code) <= 32, 'trampoline too long @%x' % off
        assert d[off:off + len(code)] == b'\0' * len(code), 'tramp area not zero @%x' % off
        d[off:off + len(code)] = code
    tramp = {'x2': 0x100000000 + TRAMP_X2, 'x3': 0x100000000 + TRAMP_X3, 'x4': 0x100000000 + TRAMP_X4}
    for va, kind, comment in PATCHES:
        off = va - 0x100000000
        insn = RET if kind == 'ret' else branch_to(va, tramp[kind])
        struct.pack_into('<I', d, off, insn)
    return len(PATCHES)


if __name__ == '__main__':
    import sys
    src, dst = sys.argv[1], sys.argv[2]
    d = bytearray(open(src, 'rb').read())
    n = apply(d)
    open(dst, 'wb').write(d)
    print('[+] applied %d static ad patches -> %s' % (n, dst))

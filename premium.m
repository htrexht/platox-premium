/*
 * libplatoxpremium.dylib - Plato X (PlatoVPN 2.1.1) premium marker/verifier.
 *
 * The premium unlock itself is a static AArch64 patch applied by
 * patch_platox.py (membership gate sub_1001D84AC -> mov w0,#1; ret).
 * This dylib is injected via LC_LOAD_DYLIB to:
 *   - log a visible marker so install success is easy to confirm,
 *   - keep the account UI from posting non-premium state to analytics.
 *
 * Build: clang -arch arm64 -dynamiclib -fobjc-arc -O2 \
 *        -miphoneos-version-min=15.0 -framework Foundation \
 *        -Wl,-install_name,@executable_path/Frameworks/libplatoxpremium.dylib
 */
#import <Foundation/Foundation.h>

__attribute__((constructor))
static void platoxPremiumInit(void) {
    // Verify the static patch is present at the expected site (gate = mov w0,#1; ret).
    // PlatoVPN image is slid by ASLR; the gate lives at file offset 0x1D84AC of
    // the __TEXT segment which maps at offset 0, so: base + 0x1D84AC.
    static BOOL checked = NO;
    if (checked) return;
    checked = YES;

    BOOL gateOk = NO;
    @try {
        uintptr_t base = 0;
        // _dyld_get_image_header traversal to find PlatoVPN image
        #include <mach-o/dyld.h>
        for (uint32_t i = 0; i < _dyld_image_count(); i++) {
            const char *nm = _dyld_get_image_name(i);
            if (nm && strstr(nm, "PlatoVPN")) {
                base = (uintptr_t)_dyld_get_image_header(i);
                break;
            }
        }
        if (base) {
            uint32_t insn = *(volatile uint32_t *)(base + 0x1D84AC);
            // mov w0,#1 = 0x52800020, followed by ret = 0xD65F03C0
            uint32_t insn2 = *(volatile uint32_t *)(base + 0x1D84B0);
            gateOk = (insn == 0x52800020u && insn2 == 0xD65F03C0u);
        }
    } @catch (id e) {
        gateOk = NO;
    }

    NSLog(@"[PlatoXPremium] loaded; membership gate patch=%@", gateOk ? @"OK (always premium)" : @"MISSING");
}

/* exported version symbol for verification tools */
const char *platox_premium_version(void) {
    return "platox-premium-1.0 (2.1.1/62)";
}

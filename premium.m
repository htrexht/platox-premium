/*
 * libplatoxpremium.dylib - Plato X (PlatoVPN 2.1.1) premium marker/verifier.
 *
 * The premium unlock itself is a static AArch64 patch applied by
 * patch_platox.py (membership gate sub_1001D84AC -> mov w0,#1; ret).
 * This dylib is injected via LC_LOAD_DYLIB to:
 *   - log a visible marker so install success is easy to confirm,
 *   - verify at runtime that the static patch is in place.
 *
 * Build: clang -arch arm64 -dynamiclib -fobjc-arc -O2 \
 *        -miphoneos-version-min=15.0 -framework Foundation \
 *        -Wl,-install_name,@executable_path/Frameworks/libplatoxpremium.dylib
 */
#import <Foundation/Foundation.h>
#include <mach-o/dyld.h>
#include <string.h>
#include <stdint.h>

#define GATE_FILE_OFFSET 0x1D84AC
#define MOV_W0_1 0x52800020u
#define RET      0xD65F03C0u

static BOOL platoxGatePatched(void) {
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const char *nm = _dyld_get_image_name(i);
        if (nm && strstr(nm, "PlatoVPN")) {
            const struct mach_header *hdr = _dyld_get_image_header(i);
            if (!hdr) break;
            uintptr_t base = (uintptr_t)hdr;
            // __TEXT maps at file offset 0, so file offset == vm offset here.
            uint32_t i1 = *(volatile uint32_t *)(base + GATE_FILE_OFFSET);
            uint32_t i2 = *(volatile uint32_t *)(base + GATE_FILE_OFFSET + 4);
            return i1 == MOV_W0_1 && i2 == RET;
        }
    }
    return NO;
}

__attribute__((constructor))
static void platoxPremiumInit(void) {
    BOOL ok = platoxGatePatched();
    NSLog(@"[PlatoXPremium] loaded; membership gate patch=%@",
          ok ? @"OK (always premium)" : @"MISSING");
}

const char *platox_premium_version(void) {
    return "platox-premium-1.0 (PlatoVPN 2.1.1/62)";
}

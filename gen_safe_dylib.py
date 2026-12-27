#!/usr/bin/env python3
"""Generate safe premium.m (read-only patch verifier; no __TEXT writes, no IMP swizzling)."""
import struct, sys
sys.path.insert(0, r'C:\Users\shelleyzlz\AppData\Local\Temp\opencode\platox')
import patch_ads_static as A

tramp = {'x2': 0x100000000 + A.TRAMP_X2, 'x3': 0x100000000 + A.TRAMP_X3,
         'x4': 0x100000000 + A.TRAMP_X4}

lines = []
for va, kind, comment in A.PATCHES:
    word = 0xD65F03C0 if kind == 'ret' else A.branch_to(va, tramp[kind])
    lines.append('    { 0x%06x, 0x%08x }, /* %s */' % (va - 0x100000000, word, comment.replace('*/', '')))

src = '''/*
 * libplatoxpremium.c v2.0-safe - Plato X (PlatoVPN 2.1.1) premium verifier.
 *
 * SECURITY: this dylib NEVER writes to __TEXT and NEVER calls method_setImplementation.
 * All behavior changes (membership gate, expired popup, AdMob/Yandex/UMP ad blocking)
 * are FILE-LEVEL static patches applied by patch_platox.py + patch_ads_static.py
 * and then signed with ldid. This dylib only performs read-only verification and
 * logs a marker to stderr, so no iOS SDK headers are needed.
 *
 * Build (Zig cross-compile on Windows, no macOS needed):
 *   zig cc -target aarch64-ios.15.0 -dynamiclib -nostdlib -O2 -fno-builtin \\
 *     -fno-stack-protector -Wl,-undefined,dynamic_lookup \\
 *     -Wl,-install_name,@executable_path/Frameworks/libplatoxpremium.dylib \\
 *     -o libplatoxpremium.dylib premium.c
 */
typedef unsigned long       size_t;
typedef unsigned int        uint32_t;
typedef unsigned long long  uint64_t;
typedef unsigned long       uintptr_t;

struct mach_header_64 {
    uint32_t magic;
    int      cputype;
    int      cpusubtype;
    uint32_t filetype;
    uint32_t ncmds;
    uint32_t sizeofcmds;
    uint32_t flags;
    uint32_t reserved;
};

/* NOTE: real Mach-O symbols are __dyld_image_count / __dyld_get_image_* (double underscore) */
extern uint32_t dyld_image_count(void) __asm__("__dyld_image_count");
extern const char *dyld_get_image_name(uint32_t image_index) __asm__("__dyld_get_image_name");
extern const struct mach_header_64 *dyld_get_image_header(uint32_t image_index) __asm__("__dyld_get_image_header");
extern long write(int fd, const void *buf, size_t n);

#define GATE_OFF  0x1D84ACu
#define POPUP_OFF 0xAB2C4u

static const struct { uint32_t off; uint32_t word; } kAdPatches[] = {
''' + '\n'.join(lines) + '''
};

static uintptr_t g_base;

static void log_text(const char *s) {
    size_t n = 0;
    while (s[n]) ++n;
    write(2, s, n);
}

static uint32_t rd32(uint32_t off) {
    return *(volatile uint32_t *)(g_base + (uintptr_t)off);
}

static int strequal(const char *a, const char *b) {
    while (*a && *a == *b) { ++a; ++b; }
    return *a == 0 && *b == 0;
}

static int contains_plato(const char *s) {
    while (*s) {
        if (*s == 'P' && s[1] == 'l' && s[2] == 'a' && s[3] == 't' && s[4] == 'o')
            return 1;
        ++s;
    }
    return 0;
}

__attribute__((constructor))
static void platoxPremiumInit(void) {
    for (uint32_t i = 0; i < dyld_image_count(); i++) {
        const char *nm = dyld_get_image_name(i);
        if (nm && contains_plato(nm)) {
            const struct mach_header_64 *hdr = dyld_get_image_header(i);
            if (hdr && hdr->magic == 0xFEEDFACFu) {
                g_base = (uintptr_t)hdr;
                break;
            }
        }
    }
    log_text("[PlatoXPremium] v2.0-safe loaded | ");
    if (!g_base) {
        log_text("main image NOT FOUND\\n");
        return;
    }
    int gate = (rd32(GATE_OFF) == 0x52800020u && rd32(GATE_OFF + 4) == 0xD65F03C0u);
    int popup = (rd32(POPUP_OFF) == 0xD65F03C0u);
    int ok = 0;
    unsigned total = sizeof(kAdPatches) / sizeof(kAdPatches[0]);
    for (unsigned i = 0; i < total; i++) {
        if (rd32(kAdPatches[i].off) == kAdPatches[i].word) ok++;
    }
    log_text(gate ? "gate=OK " : "gate=MISSING ");
    log_text(popup ? "popup=OK " : "popup=MISSING ");
    log_text("ad_patches=");
    log_text(ok == (int)total ? "ALL" : "PARTIAL");
    log_text("\\n");
}

const char *platox_premium_version(void) {
    return "platox-premium-2.0-safe (PlatoVPN 2.1.1/62, static ad blocking)";
}
'''

open(r'C:\Users\shelleyzlz\AppData\Local\Temp\opencode\platox\build\premium.c', 'w', encoding='utf8').write(src)
print('generated premium.c with', len(lines), 'ad patch checks')

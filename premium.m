/*
 * libplatoxpremium.dylib - Plato X (PlatoVPN 2.1.1) premium tweak.
 *
 * Static part (applied by patch_platox.py to PlatoVPN main binary):
 *   1. Membership gate sub_1001D84AC -> mov w0,#1; ret   (always premium)
 *   2. showExpirePayAlertView() entry -> ret              (no "expired" paywall popup)
 *   3. LC_LOAD_DYLIB @executable_path/Frameworks/libplatoxpremium.dylib
 *
 * Dynamic part (this file, runs at process start via LC_LOAD_DYLIB):
 *   - blocks AdMob / Yandex / UMP ad entry points so no ads load or show.
 *
 * Build (GitHub Actions macOS runner):
 *   clang -arch arm64 -dynamiclib -fobjc-arc -O2 \
 *         -miphoneos-version-min=15.0 -framework Foundation \
 *         -Wl,-install_name,@executable_path/Frameworks/libplatoxpremium.dylib
 */
#import <Foundation/Foundation.h>
#include <mach-o/dyld.h>
#include <objc/runtime.h>
#include <objc/message.h>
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
            uint32_t i1 = *(volatile uint32_t *)(base + GATE_FILE_OFFSET);
            uint32_t i2 = *(volatile uint32_t *)(base + GATE_FILE_OFFSET + 4);
            return i1 == MOV_W0_1 && i2 == RET;
        }
    }
    return NO;
}

/* ---------- ad blocking helpers ---------- */

static void platoxHookClassMethod(Class cls, SEL sel, IMP newImp, IMP *oldImp) {
    Method m = class_getClassMethod(cls, sel);
    if (!m) {
        NSLog(@"[PlatoXPremium] class method not found: %s +[%s]", sel_getName(sel), class_getName(cls));
        return;
    }
    if (oldImp) *oldImp = method_getImplementation(m);
    method_setImplementation(m, newImp);
    NSLog(@"[PlatoXPremium] hooked class method +[%s %s]", class_getName(cls), sel_getName(sel));
}

static void platoxHookInstanceMethod(Class cls, SEL sel, IMP newImp, IMP *oldImp) {
    Method m = class_getInstanceMethod(cls, sel);
    if (!m) {
        NSLog(@"[PlatoXPremium] instance method not found: %s -[%s]", sel_getName(sel), class_getName(cls));
        return;
    }
    if (oldImp) *oldImp = method_getImplementation(m);
    method_setImplementation(m, newImp);
    NSLog(@"[PlatoXPremium] hooked instance method -[%s %s]", class_getName(cls), sel_getName(sel));
}

/* completion(id NSError*) helpers: call immediately with nil => ad treated as not loaded */
static void callCompletionNil(id block) {
    if (!block) return;
    typedef void (*invoke_t)(id, id);
    ((invoke_t)block)(nil);
}

static IMP origGADStart = NULL;
static void platoxGADStart(id self, SEL _cmd, id completion) {
    NSLog(@"[PlatoXPremium] suppressed GADMobileAds start");
    callCompletionNil(completion);
}

static IMP origGADInterstitialLoad = NULL;
static void platoxGADInterstitialLoad(id self, SEL _cmd, id unitId, id request, id completion) {
    NSLog(@"[PlatoXPremium] suppressed GADInterstitialAd load");
    callCompletionNil(completion);
}

static IMP origGADRewardedLoad = NULL;
static void platoxGADRewardedLoad(id self, SEL _cmd, id unitId, id request, id completion) {
    NSLog(@"[PlatoXPremium] suppressed GADRewardedInterstitialAd load");
    callCompletionNil(completion);
}

static IMP origGADBannerLoad = NULL;
static void platoxGADBannerLoad(id self, SEL _cmd, id request) {
    NSLog(@"[PlatoXPremium] suppressed GADBannerView loadRequest");
}

static IMP origGADNativeLoad = NULL;
static void platoxGADNativeLoad(id self, SEL _cmd, id unitId, id request, id completion) {
    NSLog(@"[PlatoXPremium] suppressed GADNativeAd load");
    callCompletionNil(completion);
}

static IMP origGADPresent = NULL;
static void platoxGADPresent(id self, SEL _cmd, id vc, id completion) {
    NSLog(@"[PlatoXPremium] suppressed GAD present");
    callCompletionNil(completion);
}

static IMP origUMPConsentRequest = NULL;
static void platoxUMPConsentRequest(id self, SEL _cmd, id parameters, id completion) {
    NSLog(@"[PlatoXPremium] suppressed UMP consent request");
    callCompletionNil(completion);
}

static IMP origUMPFormLoad = NULL;
static void platoxUMPFormLoad(id self, SEL _cmd, id completion) {
    NSLog(@"[PlatoXPremium] suppressed UMP consent form load");
    callCompletionNil(completion);
}

static IMP origUMPFormPresent = NULL;
static void platoxUMPFormPresent(id self, SEL _cmd, id vc, id completion) {
    NSLog(@"[PlatoXPremium] suppressed UMP consent form present");
    callCompletionNil(completion);
}

/* generic no-op IMP for "suppress entirely" hooks */
static IMP origYandexMobilize = NULL;
static void platoxNoop0(id self, SEL _cmd) {
    NSLog(@"[PlatoXPremium] suppressed %s", sel_getName(_cmd));
}

static IMP origYandexLoadAd = NULL;

static void hookOrLog(Class cls, SEL sel, IMP newImp, IMP *old, int isClass) {
    if (!cls) return;
    if (isClass) platoxHookClassMethod(cls, sel, newImp, old);
    else platoxHookInstanceMethod(cls, sel, newImp, old);
}

__attribute__((constructor))
static void platoxPremiumInit(void) {
    NSLog(@"[PlatoXPremium] lib loaded");
    BOOL ok = platoxGatePatched();
    NSLog(@"[PlatoXPremium] membership gate patch=%@", ok ? @"OK (always premium)" : @"MISSING");

    /* ---------- AdMob ---------- */
    Class c = objc_getClass("GADMobileAds");
    hookOrLog(c, sel_registerName("startWithCompletionHandler:"), (IMP)platoxGADStart, &origGADStart, 1);

    c = objc_getClass("GADInterstitialAd");
    hookOrLog(c, sel_registerName("loadWithAdUnitID:request:completionHandler:"), (IMP)platoxGADInterstitialLoad, &origGADInterstitialLoad, 1);

    c = objc_getClass("GADRewardedInterstitialAd");
    hookOrLog(c, sel_registerName("loadWithAdUnitID:request:completionHandler:"), (IMP)platoxGADRewardedLoad, &origGADRewardedLoad, 1);

    c = objc_getClass("GADNativeAd");
    hookOrLog(c, sel_registerName("loadWithAdUnitID:request:completionHandler:"), (IMP)platoxGADNativeLoad, &origGADNativeLoad, 1);

    c = objc_getClass("GADBannerView");
    hookOrLog(c, sel_registerName("loadRequest:"), (IMP)platoxGADBannerLoad, &origGADBannerLoad, 0);

    c = objc_getClass("GADInterstitialAd");
    hookOrLog(c, sel_registerName("presentFromRootViewController:completionHandler:"), (IMP)platoxGADPresent, &origGADPresent, 0);

    /* ---------- UMP consent ---------- */
    c = objc_getClass("UMPConsentInformation");
    hookOrLog(c, sel_registerName("requestConsentInfoUpdateWithParameter:completionHandler:"), (IMP)platoxUMPConsentRequest, &origUMPConsentRequest, 0);

    c = objc_getClass("UMPConsentForm");
    hookOrLog(c, sel_registerName("loadWithCompletionHandler:"), (IMP)platoxUMPFormLoad, &origUMPFormLoad, 0);
    hookOrLog(c, sel_registerName("presentFromViewController:dismissCompletion:"), (IMP)platoxUMPFormPresent, &origUMPFormPresent, 0);

    /* ---------- Yandex ---------- */
    c = objc_getClass("YMAYandexAds");
    hookOrLog(c, sel_registerName("mobilizeWithAppID:consent:"), (IMP)platoxNoop0, &origYandexMobilize, 1);
    hookOrLog(c, sel_registerName("mobilizeWithAppID:"), (IMP)platoxNoop0, &origYandexMobilize, 1);

    c = objc_getClass("YMAInterstitialAdLoader");
    hookOrLog(c, sel_registerName("loadAd:"), (IMP)platoxNoop0, &origYandexLoadAd, 0);

    NSLog(@"[PlatoXPremium] ad hooks installed");
}

const char *platox_premium_version(void) {
    return "platox-premium-2.0 (PlatoVPN 2.1.1/62)";
}

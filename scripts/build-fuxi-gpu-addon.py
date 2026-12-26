#!/usr/bin/env python3
"""Build NativeAdrenoMetal (Turnip Darwin + metal2vulkan) GPU addon and owner trust bundle for fuxi iOS 27.

Reuses UniXNU/scripts/build-boot-runtime.py's exact plugin build, addon packaging, and codesign
CDHash verification without requiring a decrypted OS DMG mount.
"""
import argparse
import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


def adapt_fuxi_plugin(source):
    # Include <mach-o/loader.h> for QuartzCore __TEXT,__text scanning in backboardd.
    dlfcn_inc = '#include <dlfcn.h>'
    if source.count(dlfcn_inc) != 1:
        raise SystemExit('Cannot locate <dlfcn.h> include in NativeAdrenoMetalPlugin.mm')
    source = source.replace(dlfcn_inc, dlfcn_inc + '\n#include <execinfo.h>\n#include <mach-o/loader.h>\n#include <os/log.h>', 1)

    # Dynamic V57AP (iOS 27) fb-bgra=1 helper: locate IOMFBDisplay::framebuffer_pixel_format's
    # CADeviceIsVirtualized branch inside QuartzCore's __TEXT,__text without hardcoding J820AP
    # addresses, and fail closed unless exactly one candidate matches.
    patch_fn_anchor = '[[maybe_unused]] static unsigned patchFramebufferBranch(uintptr_t site) {'
    if source.count(patch_fn_anchor) != 1:
        raise SystemExit('Cannot locate patchFramebufferBranch in NativeAdrenoMetalPlugin.mm')
    fuxi_bgra_helper = r'''[[maybe_unused]] static bool fuxiHasFourCC(const uint32_t *insns, size_t lo, size_t hi, uint32_t fourcc) {
    const uint32_t lo16 = fourcc & 0xffffu, hi16 = (fourcc >> 16) & 0xffffu;
    const uint32_t movzLo = 0x52800000u | (lo16 << 5), movkHi = 0x72a00000u | (hi16 << 5);
    const uint32_t movzHi = 0x52a00000u | (hi16 << 5), movkLo = 0x72800000u | (lo16 << 5);
    for (size_t i = lo; i + 1 < hi; ++i) {
        const uint32_t a = insns[i], b = insns[i + 1];
        const uint32_t rd = a & 31u;
        if ((a & 0xffffffe0u) == movzLo && (b & 0xffffffe0u) == movkHi && (b & 31u) == rd) return true;
        if ((a & 0xffffffe0u) == movzHi && (b & 0xffffffe0u) == movkLo && (b & 31u) == rd) return true;
        // Also allow 1 intervening instruction between movz and movk.
        if (i + 2 < hi) {
            const uint32_t c = insns[i + 2];
            if ((a & 0xffffffe0u) == movzLo && (c & 0xffffffe0u) == movkHi && (c & 31u) == rd) return true;
            if ((a & 0xffffffe0u) == movzHi && (c & 0xffffffe0u) == movkLo && (c & 31u) == rd) return true;
        }
    }
    return false;
}
[[maybe_unused]] static unsigned patchFuxiFramebufferBranch(Gpu &gpu, void *caStartSym) {
    if (!caStartSym) return 0x6E40;
#if __has_feature(ptrauth_calls)
    void *rawSym = ptrauth_strip(caStartSym, ptrauth_key_function_pointer);
#else
    void *rawSym = caStartSym;
#endif
    Dl_info dli = {};
    if (!dladdr(rawSym, &dli) || !dli.dli_fbase) return 0x6E40;
    const auto *mh = reinterpret_cast<const struct mach_header_64 *>(dli.dli_fbase);
    if (mh->magic != MH_MAGIC_64) return 0x6E40;
    const uint8_t *cmdPtr = reinterpret_cast<const uint8_t *>(mh + 1);
    intptr_t slide = 0;
    uintptr_t textStart = 0;
    size_t textSize = 0;
    for (uint32_t c = 0; c < mh->ncmds; ++c) {
        const auto *lc = reinterpret_cast<const struct load_command *>(cmdPtr);
        if (lc->cmd == LC_SEGMENT_64) {
            const auto *seg = reinterpret_cast<const struct segment_command_64 *>(lc);
            if (!strncmp(seg->segname, "__TEXT", 16)) {
                slide = reinterpret_cast<intptr_t>(mh) - static_cast<intptr_t>(seg->vmaddr);
                const auto *secs = reinterpret_cast<const struct section_64 *>(seg + 1);
                for (uint32_t s = 0; s < seg->nsects; ++s) {
                    if (!strncmp(secs[s].sectname, "__text", 16)) {
                        textStart = static_cast<uintptr_t>(static_cast<intptr_t>(secs[s].addr) + slide);
                        textSize = static_cast<size_t>(secs[s].size);
                        break;
                    }
                }
                break;
            }
        }
        cmdPtr += lc->cmdsize;
    }
    const uintptr_t symAddr = reinterpret_cast<uintptr_t>(rawSym);
    if (!textStart || textSize < 4096 || symAddr < textStart || symAddr >= textStart + textSize) return 0x6E40;
    const auto *insns = reinterpret_cast<const uint32_t *>(textStart);
    const size_t count = textSize / 4;
    uintptr_t foundSite = 0;
    uint32_t foundWord = 0;
    unsigned foundCount = 0;
    auto scan = [&](bool strict) {
        foundSite = 0; foundWord = 0; foundCount = 0;
        for (size_t i = 8; i + 8 < count; ++i) {
            const uint32_t w = insns[i];
            if (strict) {
                if (w != 0x37000608u) continue;
            } else {
                if ((w & 0xfff80000u) != 0x37000000u) continue;
                const uint32_t imm14 = (w >> 5) & 0x3fffu;
                if (imm14 == 0 || imm14 >= 0x100u) continue;
            }
            const uint32_t rt = w & 31u;
            bool hasLdrb = false;
            for (size_t back = 1; back <= 6 && !hasLdrb; ++back) {
                const uint32_t p = insns[i - back];
                // ldrb wRt, [xRn, #imm12]
                if ((p & 0xffc0001fu) == (0x39400000u | rt)) {
                    const uint32_t rn = (p >> 5) & 31u;
                    for (size_t b2 = back + 1; b2 <= back + 8 && b2 <= i; ++b2) {
                        const uint32_t q = insns[i - b2];
                        // adrp xRn, #page
                        if ((q & 0x9f00001fu) == (0x90000000u | rn)) { hasLdrb = true; break; }
                    }
                }
            }
            if (!hasLdrb) continue;
            const size_t lo = i > 256 ? i - 256 : 0;
            const size_t hi = (i + 256 < count) ? i + 256 : count;
            if (!fuxiHasFourCC(insns, lo, hi, 0x52476841u)) continue; // 'RGhA'
            if (!fuxiHasFourCC(insns, lo, hi, 0x42475241u) && !fuxiHasFourCC(insns, lo, hi, 0x26424741u)) continue; // 'BGRA' or '&BGA'
            foundSite = textStart + i * 4;
            foundWord = w;
            ++foundCount;
        }
    };
    scan(true);
    if (foundCount != 1) scan(false);
    if (foundCount != 1) {
        os_log_error(OS_LOG_DEFAULT, "fuxi fb-bgra scan: matches=%u (expected 1)", foundCount);
        return 0x6E41;
    }
    const uint64_t unslid = static_cast<uint64_t>(static_cast<intptr_t>(foundSite) - slide);
    if (foundWord == 0xd503201fu) return 0x6E42;
    const vm_address_t page = foundSite & ~(uintptr_t)(vm_page_size - 1);
    if (vm_protect(mach_task_self(), page, vm_page_size, FALSE, VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY) != KERN_SUCCESS) return 0x6E51;
    const uint32_t nop = 0xd503201fu;
    const bool wrote = vm_write(mach_task_self(), foundSite, (vm_offset_t)&nop, sizeof nop) == KERN_SUCCESS;
    const bool restored = vm_protect(mach_task_self(), page, vm_page_size, FALSE, VM_PROT_READ | VM_PROT_EXECUTE) == KERN_SUCCESS;
    sys_icache_invalidate((void *)foundSite, sizeof nop);
    os_log_error(OS_LOG_DEFAULT, "fuxi fb-bgra patched unslid=0x%llx word=0x%08x wrote=%d rest=%d",
                 (unsigned long long)unslid, foundWord, wrote ? 1 : 0, restored ? 1 : 0);
    if (!wrote) return 0x6E52;
    if (!restored) return 0x6E53;
    char msg[64];
    snprintf(msg, sizeof msg, "BGRA %llx %08x", (unsigned long long)unslid, foundWord);
    streamText(gpu, msg);
    return 0x6E42;
}
'''
    source = source.replace(patch_fn_anchor, fuxi_bgra_helper + patch_fn_anchor, 1)

    # Match the service published by GpuPowerProbe, including when other
    # IOAcceleratorES providers are present in the iOS registry.
    service_selection = '        setenv("TU_DARWIN_SERVICE", "AGXAccelerator", 1);'
    if source.count(service_selection) != 1:
        raise SystemExit('Cannot locate the AdrenoMetal Turnip service selection')
    entry = '        if (!nativeIsRenderServer()) return device = clientDevice(port);'
    if source.count(entry) != 1:
        raise SystemExit('Cannot locate the AdrenoMetal render-server initialization')
    source = source.replace(entry, service_selection + '\n' + entry, 1)

    # Disable in-process background shader priming inside backboardd by default (opt-in via gpu-prime=1):
    # on iOS 27 (V57AP), native-metal-prime compiles giant unused OS .metallib shaders inside backboardd
    # until Mesa Turnip ir3_spill exhausts backboardd's allocator (~15 min uptime) and dereferences NULL
    # (SIGSEGV at libvulkan_freedreno+0x24f9cc/d4 -> backboardd respawn -> lockscreen respring).
    # On-demand shader compilation and persistent disk caching remain active.
    prime_guard = '        if (!bootArgSet("gpu-prime=0")) pthread_create(&primer, &attributes, [](void *) -> void * {'
    if source.count(prime_guard) != 1:
        raise SystemExit('Cannot locate native-metal-prime guard in NativeAdrenoMetalPlugin.mm')
    source = source.replace(
        prime_guard,
        '        if (bootArgSet("gpu-prime=1")) pthread_create(&primer, &attributes, [](void *) -> void * {',
        1,
    )

    # Capture the error from the actual attempt. A skipped directory or an
    # Objective-C exception does not set the bridge's thread-local error.
    order = '        static const unsigned order[] = {6, 5, 4, 0, 1, 2, 3};'
    attempt = '                device = native_bridge_metal_open(turnip, candidates[i], registryID, nullptr);'
    caught = '            } @catch (NSException *exception) {\n                device = nil;'
    for anchor, addition in (
        (order, '\n        std::string publishError = "no writable cache directory";'),
        (attempt, '\n                if (!device) publishError = nmb_last_error();'),
        (caught, '\n                publishError = exception.name.UTF8String ?: "Objective-C exception";'),
    ):
        if source.count(anchor) != 1:
            raise SystemExit('Cannot locate the AdrenoMetal render-server cache attempt')
        source = source.replace(anchor, anchor + addition, 1)

    old_report = (
        '            char text[64];\n'
        '            snprintf(text, sizeof text, "PUB no device: %.40s", nmb_last_error());\n'
        '            streamText(*gpu, text);'
    )
    # The marker stream fits 63 characters, including the PID and phase.
    new_report = r'''            const char *reason = publishError.c_str();
            const int pid = getpid();
            os_log_error(OS_LOG_DEFAULT, "NativeAdrenoMetal publish pid=%d: %{public}s", pid, reason);
            constexpr char prefix[] = "no bundled Vulkan device meets the runtime contract: ";
            if (!strncmp(reason, prefix, sizeof(prefix) - 1)) reason += sizeof(prefix) - 1;
            constexpr char enumerate[] = "vkEnumeratePhysicalDevices";
            const char *call = strstr(reason, enumerate);
            if (call) {
                reason = call + sizeof(enumerate) - 1;
                reason += strspn(reason, "\" ,:");
            }
            if (!*reason) reason = "no further detail";
            const char *phase = call ? "ENUM " : "";
            char text[64];
            if (snprintf(text, sizeof text, "PUB %d %s%s", pid, phase, reason) >= int(sizeof text))
                snprintf(text, sizeof text, "PUB %d %s%.8s..%.33s", pid, phase, reason, reason + strlen(reason) - 33);
            streamText(*gpu, text);'''
    if source.count(old_report) != 1:
        raise SystemExit('Cannot locate the AdrenoMetal device-open failure report')
    source = source.replace(old_report, new_report, 1)

    # fuxi panel brightness (docs/zh/porting/display.md, "iPadOS 27 virtual platform"): the board sets ADT vmm-present, so CoreBrightness
    # in backboardd picks VMBLControl, which drops every brightness request. UniXNU scripts/appsync/BacklightMode.m makes initBLControl:
    # take the physical mode (1 instead of 3); fuxi loads no AppSync, and this plugin already runs in backboardd, so the same swizzle
    # goes here. Inactive unless the method has the ABI BacklightMode.m expects.
    source += r'''
#include <objc/runtime.h>
#include <dlfcn.h>
#include <stdlib.h>
static BOOL (*fuxiOriginalInitBLControl)(id, SEL, long long);
static BOOL fuxiInitBLControl(id self, SEL command, long long mode) {
    return fuxiOriginalInitBLControl(self, command, mode == 3 ? 1 : mode);
}
__attribute__((constructor)) static void fuxiBacklightMode(void) {
    if (strcmp(getprogname(), "backboardd")) return;
    @autoreleasepool {
        dlopen("/System/Library/PrivateFrameworks/CoreBrightness.framework/CoreBrightness", RTLD_NOW);
        Method method = class_getInstanceMethod(objc_getClass("BrightnessSystemInternal"), sel_registerName("initBLControl:"));
        char type[16] = "";
        if (method) method_getArgumentType(method, 2, type, sizeof(type));
        if (!method || method_getNumberOfArguments(method) != 3 || !type[0] || !strchr("qQlL", type[0])) {
            NSLog(@"[fuxi backlight] initBLControl: ABI mismatch; inactive");
            return;
        }
        fuxiOriginalInitBLControl = (BOOL (*)(id, SEL, long long))method_setImplementation(method, (IMP)fuxiInitBLControl);
        NSLog(@"[fuxi backlight] physical brightness control selected");
    }
}
'''
    # fuxi status bar: V57AP is an island phone, so StatusKitUI (SpringBoard) and UIKit (apps) pick a DynamicSplit provider laid out
    # around the island of a 1206-pixel-wide screen; on this 1080x2400 panel only the battery shows. Both frameworks carry Split1080,
    # the provider of 1080-pixel-wide notch screens: when the chosen class is a DynamicSplit one or the Fallback, use that instead.
    source += r'''
static char fuxiChosenProvider[48] = "none";
static char fuxiLiveProvider[40] = "none";
static Class (*fuxiOriginalSTUIProvider)(id, SEL);
static Class (*fuxiOriginalUIKitProvider)(id, SEL);
static Class fuxiPreferredSplitClass(const char *primary, const char *fallback) {
    Class c = objc_getClass(primary);
    return c ? c : objc_getClass(fallback);
}
static BOOL fuxiScreenIsWide(id screen) {
    if (!screen) {
        Class screenClass = objc_getClass("UIScreen");
        if (screenClass) screen = ((id (*)(id, SEL))objc_msgSend)((id)screenClass, sel_registerName("mainScreen"));
    }
    if (!screen) return NO;
    SEL nbSel = sel_registerName("nativeBounds");
    if ([screen respondsToSelector:nbSel]) {
        CGRect nb = ((CGRect (*)(id, SEL))objc_msgSend)(screen, nbSel);
        double w = nb.size.width < nb.size.height ? nb.size.width : nb.size.height;
        if (w >= 1200.0) return YES;
    }
    if ([screen respondsToSelector:@selector(bounds)]) {
        CGRect b = ((CGRect (*)(id, SEL))objc_msgSend)(screen, @selector(bounds));
        double w = b.size.width < b.size.height ? b.size.width : b.size.height;
        if (w >= 395.0) return YES;
    }
    return NO;
}
static BOOL fuxiShouldReplaceProvider(const char *name, id screen) {
    if (strstr(name, "Fallback")) return YES;
    if (strstr(name, "DynamicSplit") && !fuxiScreenIsWide(screen)) return YES;
    return NO;
}
static Class fuxiPickProvider(Class chosen, const char *split1125, const char *split1080) {
    const char *name = chosen ? class_getName(chosen) : "";
    const char *tail = strstr(name, "Provider_");
    strlcpy(fuxiChosenProvider, tail ? tail + 9 : name, sizeof fuxiChosenProvider);
    if (fuxiShouldReplaceProvider(name, nil)) {
        Class replacement = fuxiPreferredSplitClass(split1125, split1080);
        if (replacement) return replacement;
    }
    return chosen;
}
static Class fuxiSTUIProvider(id self, SEL command) {
    return fuxiPickProvider(fuxiOriginalSTUIProvider(self, command),
                            "STUIStatusBarVisualProvider_Split1125",
                            "STUIStatusBarVisualProvider_Split1080");
}
static Class fuxiUIKitProvider(id self, SEL command) {
    return fuxiPickProvider(fuxiOriginalUIKitProvider(self, command),
                            "_UIStatusBarVisualProvider_Split1125",
                            "_UIStatusBarVisualProvider_Split1080");
}
// Status bars made before this plugin loaded keep the provider they picked: on their next layout, one whose provider is a DynamicSplit
// or the Fallback is reset once (resetVisualProvider asks _visualProviderClass again, now hooked).
static void (*fuxiOriginalSTUILayout)(id, SEL);
static void (*fuxiOriginalUIKitLayout)(id, SEL);
static char fuxiResetKey;
static void fuxiResetIfNeeded(id self) {
    {
        id live = ((id (*)(id, SEL))objc_msgSend)(self, sel_registerName("visualProvider"));
        const char *n = live ? object_getClassName(live) : "nil";
        const char *t = strstr(n, "Provider_");
        strlcpy(fuxiLiveProvider, t ? t + 9 : n, sizeof fuxiLiveProvider);
    }
    if (objc_getAssociatedObject(self, &fuxiResetKey)) return;
    objc_setAssociatedObject(self, &fuxiResetKey, @YES, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    id provider = ((id (*)(id, SEL))objc_msgSend)(self, sel_registerName("visualProvider"));
    const char *name = provider ? object_getClassName(provider) : "";
    const char *tail = strstr(name, "Provider_");
    strlcpy(fuxiChosenProvider, tail ? tail + 9 : name, sizeof fuxiChosenProvider);
    if (fuxiShouldReplaceProvider(name, nil) && [self respondsToSelector:sel_registerName("resetVisualProvider")])
        ((void (*)(id, SEL))objc_msgSend)(self, sel_registerName("resetVisualProvider"));
}
// Round 16+: on narrow override canvases (360pt/375pt), nudge leading/trailing regions inward and slightly down so time and
// battery/Wi-Fi clear the corner radius without crowding the center punch-hole. On native 402pt (1206x2622) DynamicSplit, leave intact.
static int fuxiNudged;
static void fuxiNudgeRegions(id bar) {
    SEL regionsSel = sel_registerName("regions");
    if (![bar respondsToSelector:regionsSel]) return;
    double barW = 0;
    if ([bar respondsToSelector:@selector(bounds)]) {
        CGRect b = ((CGRect (*)(id, SEL))objc_msgSend)(bar, @selector(bounds));
        barW = b.size.width;
    }
    if (barW >= 395.0) return;
    const double magX = (barW >= 370.0) ? 12.0 : 18.0;
    const double magY = (barW >= 370.0) ? 6.0 : 7.0;
    id regions = ((id (*)(id, SEL))objc_msgSend)(bar, regionsSel);
    NSArray *list = [regions isKindOfClass:[NSDictionary class]] ? [(NSDictionary *)regions allValues] :
                    [regions isKindOfClass:[NSArray class]] ? (NSArray *)regions : nil;
    for (id region in list) {
        if (![region respondsToSelector:@selector(identifier)] || ![region respondsToSelector:sel_registerName("contentView")]) continue;
        id ident = ((id (*)(id, SEL))objc_msgSend)(region, @selector(identifier));
        if (![ident isKindOfClass:[NSString class]]) continue;
        NSString *name = [(NSString *)ident lowercaseString];
        double dx = 0;
        if ([name containsString:@"leading"]) dx = magX;
        else if ([name containsString:@"trailing"]) dx = -magX;
        else continue;
        id view = ((id (*)(id, SEL))objc_msgSend)(region, sel_registerName("contentView"));
        Class viewClass = objc_getClass("UIView");
        SEL setTransform = sel_registerName("setTransform:");
        if (!view || !viewClass || ![view isKindOfClass:viewClass] || ![view respondsToSelector:setTransform]) continue;
        struct FuxiAffine { double a, b, c, d, tx, ty; } move = {1, 0, 0, 1, dx, magY};
        ((void (*)(id, SEL, struct FuxiAffine))objc_msgSend)(view, setTransform, move);
        ++fuxiNudged;
    }
}
static void fuxiSTUILayout(id self, SEL command) {
    fuxiResetIfNeeded(self);
    fuxiOriginalSTUILayout(self, command);
    fuxiNudgeRegions(self);
}
static void fuxiUIKitLayout(id self, SEL command) {
    fuxiResetIfNeeded(self);
    fuxiOriginalUIKitLayout(self, command);
    fuxiNudgeRegions(self);
}
// The provider class is picked in two steps: the status bar's _visualProviderClass gives a family (iOS, Phone, Split, DynamicSplit),
// then the family's +visualProviderSubclassForScreen:visualProviderInfo: picks one for the screen. Each family's class method is
// wrapped: a Fallback or DynamicSplit answer becomes Split1125 (preferred for 375pt canvas) or Split1080.
static int fuxiSubclassHooks;
static void fuxiHookSubclassPicker(const char *family, const char *split1125, const char *split1080) {
    Class meta = objc_getMetaClass(family);
    SEL picker = sel_registerName("visualProviderSubclassForScreen:visualProviderInfo:");
    Method m = meta ? class_getInstanceMethod(meta, picker) : NULL;
    if (!m || method_getImplementation(m) == NULL) return;
    // Only a method this class itself defines (not inherited) is wrapped, once.
    unsigned count = 0; BOOL own = NO;
    Method *list = class_copyMethodList(meta, &count);
    for (unsigned i = 0; i < count; ++i) if (list[i] == m) own = YES;
    free(list);
    if (!own) return;
    typedef Class (*Picker)(id, SEL, id, id);
    __block Picker original = (Picker)method_getImplementation(m);
    const char *primary = split1125;
    const char *fallback = split1080;
    IMP wrapped = imp_implementationWithBlock(^Class(id cls, id screen, id info) {
        Class chosen = original(cls, picker, screen, info);
        const char *name = chosen ? class_getName(chosen) : "";
        const char *tail = strstr(name, "Provider_");
        strlcpy(fuxiChosenProvider, tail ? tail + 9 : name, sizeof fuxiChosenProvider);
        if (fuxiShouldReplaceProvider(name, screen)) {
            Class replacement = fuxiPreferredSplitClass(primary, fallback);
            if (replacement) return replacement;
        }
        return chosen;
    });
    if (method_setImplementation(m, wrapped)) ++fuxiSubclassHooks;
}
// Whatever path picks the Fallback, its instances are made by +allocWithZone:; that answer becomes a Split1125/Split1080 instance.
static int fuxiAllocSwaps;
static void fuxiHookFallbackAlloc(const char *fallback, const char *split1125, const char *split1080) {
    Class meta = objc_getMetaClass(fallback);
    Class target = fuxiPreferredSplitClass(split1125, split1080);
    if (!meta || !target) return;
    SEL sel = sel_registerName("allocWithZone:");
    IMP swap = imp_implementationWithBlock(^id(id cls, void *zone) {
        (void)cls;
        ++fuxiAllocSwaps;
        return ((id (*)(id, SEL, void *))objc_msgSend)((id)target, sel, zone);
    });
    Method m = class_getInstanceMethod(meta, sel);
    if (m && !class_addMethod(meta, sel, swap, method_getTypeEncoding(m))) {
        unsigned count = 0; BOOL own = NO;
        Method *list = class_copyMethodList(meta, &count);
        for (unsigned i = 0; i < count; ++i) if (list[i] == m) own = YES;
        free(list);
        if (own) method_setImplementation(m, swap);
    }
}
// Round 14+: inspect the active Split provider's notch/bar geometry for diagnostics.
static double fuxiNotchW = -1, fuxiNotchH = -1, fuxiBarH = -1, fuxiLead = -1;
static void fuxiHookSplitGeometry(const char *name) {
    Class meta = objc_getMetaClass(name);
    if (!meta) return;
    SEL notch = sel_registerName("notchSize"), height = sel_registerName("height");
    Method mn = class_getInstanceMethod(meta, notch), mh = class_getInstanceMethod(meta, height);
    Method ml = class_getInstanceMethod(meta, sel_registerName("leadingCenteringOffset"));
    if (ml) fuxiLead = ((double (*)(id, SEL))method_getImplementation(ml))((id)objc_getClass(name), sel_registerName("leadingCenteringOffset"));
    if (mn) {
        __block CGSize (*original)(id, SEL) = (CGSize (*)(id, SEL))method_getImplementation(mn);
        method_setImplementation(mn, imp_implementationWithBlock(^CGSize(id cls) {
            CGSize size = original(cls, notch);
            fuxiNotchW = size.width; fuxiNotchH = size.height;
            return size;
        }));
    }
    if (mh) {
        __block CGFloat (*original)(id, SEL) = (CGFloat (*)(id, SEL))method_getImplementation(mh);
        method_setImplementation(mh, imp_implementationWithBlock(^CGFloat(id cls) {
            CGFloat value = original(cls, height);
            fuxiBarH = value;
            return value;
        }));
    }
}
static void fuxiHookStatusBars(void) {
    static BOOL allocHooked;
    static BOOL geometryHooked;
    if (!geometryHooked && (objc_getClass("STUIStatusBarVisualProvider_Split1125") || objc_getClass("STUIStatusBarVisualProvider_Split1080"))) {
        geometryHooked = YES;
        fuxiHookSplitGeometry("STUIStatusBarVisualProvider_Split1125");
        fuxiHookSplitGeometry("_UIStatusBarVisualProvider_Split1125");
        fuxiHookSplitGeometry("STUIStatusBarVisualProvider_Split1080");
        fuxiHookSplitGeometry("_UIStatusBarVisualProvider_Split1080");
    }
    if (!allocHooked && objc_getClass("STUIStatusBarVisualProvider_Fallback")) {
        allocHooked = YES;
        fuxiHookFallbackAlloc("STUIStatusBarVisualProvider_Fallback", "STUIStatusBarVisualProvider_Split1125", "STUIStatusBarVisualProvider_Split1080");
        fuxiHookFallbackAlloc("_UIStatusBarVisualProvider_Fallback", "_UIStatusBarVisualProvider_Split1125", "_UIStatusBarVisualProvider_Split1080");
    }
    if (!fuxiSubclassHooks) {
        static const char *const stui[] = {"STUIStatusBarVisualProvider_iOS", "STUIStatusBarVisualProvider_Phone",
                                           "STUIStatusBarVisualProvider_Split", "STUIStatusBarVisualProvider_DynamicSplit"};
        static const char *const uikit[] = {"_UIStatusBarVisualProvider_iOS", "_UIStatusBarVisualProvider_Phone",
                                            "_UIStatusBarVisualProvider_Split", "_UIStatusBarVisualProvider_DynamicSplit"};
        for (unsigned i = 0; i < 4; ++i) {
            fuxiHookSubclassPicker(stui[i], "STUIStatusBarVisualProvider_Split1125", "STUIStatusBarVisualProvider_Split1080");
            fuxiHookSubclassPicker(uikit[i], "_UIStatusBarVisualProvider_Split1125", "_UIStatusBarVisualProvider_Split1080");
        }
    }
    SEL layout = sel_registerName("layoutSubviews");
    if (!fuxiOriginalSTUILayout && objc_getClass("STUIStatusBar")) {
        Class c = objc_getClass("STUIStatusBar");
        Method m = class_getInstanceMethod(c, layout);
        if (m) {
            if (class_addMethod(c, layout, (IMP)fuxiSTUILayout, method_getTypeEncoding(m))) fuxiOriginalSTUILayout = (void (*)(id, SEL))method_getImplementation(m);
            else fuxiOriginalSTUILayout = (void (*)(id, SEL))method_setImplementation(m, (IMP)fuxiSTUILayout);
        }
    }
    if (!fuxiOriginalUIKitLayout && objc_getClass("_UIStatusBar")) {
        Class c = objc_getClass("_UIStatusBar");
        Method m = class_getInstanceMethod(c, layout);
        if (m) {
            if (class_addMethod(c, layout, (IMP)fuxiUIKitLayout, method_getTypeEncoding(m))) fuxiOriginalUIKitLayout = (void (*)(id, SEL))method_getImplementation(m);
            else fuxiOriginalUIKitLayout = (void (*)(id, SEL))method_setImplementation(m, (IMP)fuxiUIKitLayout);
        }
    }
    SEL selector = sel_registerName("_visualProviderClass");
    if (!fuxiOriginalSTUIProvider) {
        Method m = class_getInstanceMethod(objc_getClass("STUIStatusBar"), selector);
        if (m && method_getNumberOfArguments(m) == 2) fuxiOriginalSTUIProvider = (Class (*)(id, SEL))method_setImplementation(m, (IMP)fuxiSTUIProvider);
    }
    if (!fuxiOriginalUIKitProvider) {
        Method m = class_getInstanceMethod(objc_getClass("_UIStatusBar"), selector);
        if (m && method_getNumberOfArguments(m) == 2) fuxiOriginalUIKitProvider = (Class (*)(id, SEL))method_setImplementation(m, (IMP)fuxiUIKitProvider);
    }
}
// Probe: a parked thread whose name says whether the hooks are in and which provider the frameworks chose; the kernel's stall
// diagnostics print "fx..." thread names of the watched processes (BootProcessProbe.c).
#include <pthread.h>
#include <objc/message.h>
#include <math.h>
static void *fuxiStatusBarReport(void *unused) {
    (void)unused;
    for (;;) {
        char name[64];
        snprintf(name, sizeof name, "fx A%d %s g%d h%.0f l%.0f", fuxiAllocSwaps, fuxiLiveProvider, fuxiNudged, fuxiBarH, fuxiLead);
        pthread_setname_np(name);
        sleep(5);
    }
    return NULL;
}
// Round 15+ brightness: V57AP has an always-on display, so CoreBrightness (in backboardd) moves to its AOD/DisplayOff state when
// the screen locks and stops sending brightness-nits after wake. Besides answering NO for AOD support, hook BrightnessSystemInternal
// / BLControl property writes in backboardd to forward slider positions (fuxi-slider) and display power transitions
// (fuxi-display-power) directly to AppleARMBacklight (FuxiBacklight) via IOKit so brightness stays responsive after lock/wake.
static int fuxiAodHooks, fuxiAodAsked, fuxiAodWas = -1, fuxiAodEnAsked, fuxiAodEnWas = -1;
static int fuxiBlPropHooks, fuxiBlCopyHooks, fuxiBlSliders, fuxiBlCopyFixes, fuxiBlOffs, fuxiBlOns;
static double fuxiLastBrightness = 0.5;
static double fuxiLastSentLevel = -1.0;
static BOOL fuxiHasBrightness = NO;
static BOOL fuxiDisplayOn = YES;
static unsigned fuxiBlService;
static int (*fuxiSetCFProp)(unsigned, void *, void *);
static void fuxiEnsureBacklightService(void) {
    if (fuxiBlService && fuxiSetCFProp) return;
    static void *iokit = NULL;
    if (!iokit) iokit = dlopen("/System/Library/Frameworks/IOKit.framework/IOKit", RTLD_NOW | RTLD_LOCAL);
    if (!iokit) return;
    if (!fuxiSetCFProp) fuxiSetCFProp = (int (*)(unsigned, void *, void *))dlsym(iokit, "IORegistryEntrySetCFProperty");
    auto matching = (void *(*)(const char *))dlsym(iokit, "IOServiceMatching");
    auto getService = (unsigned (*)(unsigned, void *))dlsym(iokit, "IOServiceGetMatchingService");
    if (!fuxiSetCFProp || !matching || !getService) return;
    unsigned svc = getService(0, matching("AppleARMBacklight"));
    if (svc) fuxiBlService = svc;
}
static void fuxiSendBacklightU32(NSString *key, uint32_t value) {
    fuxiEnsureBacklightService();
    if (!fuxiBlService || !fuxiSetCFProp) return;
    NSNumber *num = [NSNumber numberWithUnsignedInt:value];
    fuxiSetCFProp(fuxiBlService, (__bridge void *)key, (__bridge void *)num);
}
static void fuxiSendBacklightDiag(NSString *msg) {
    static int sent = 0;
    if (!msg || __atomic_fetch_add(&sent, 1, __ATOMIC_RELAXED) >= 72) return;
    fuxiEnsureBacklightService();
    if (!fuxiBlService || !fuxiSetCFProp) return;
    fuxiSetCFProp(fuxiBlService, (__bridge void *)@"fuxi-bl-diag", (__bridge void *)msg);
}
static BOOL fuxiIsBrightnessKey(id keyObj) {
    if (![keyObj isKindOfClass:[NSString class]]) return NO;
    NSString *key = (NSString *)keyObj;
    return [key isEqualToString:@"DisplayBrightness"] || [key isEqualToString:@"DisplayBrightness2"] ||
           [key isEqualToString:@"DisplayBrightnessTarget"] || [key isEqualToString:@"DisplayBrightnessSliderPosition"] ||
           [key isEqualToString:@"Brightness"] || [key isEqualToString:@"DisplayBrightnessAuto"] ||
           [key isEqualToString:@"DisplayNitsKey"] || [key isEqualToString:@"DisplayBrightnessNits"];
}
static NSString *fuxiDescribeVal(id val) {
    if (!val) return @"nil";
    if ([val isKindOfClass:[NSNumber class]]) return [NSString stringWithFormat:@"num(%.3f)", [(NSNumber *)val doubleValue]];
    if ([val isKindOfClass:[NSDictionary class]]) {
        NSDictionary *d = (NSDictionary *)val;
        NSMutableString *s = [NSMutableString stringWithString:@"dict{"];
        int n = 0;
        for (id k in d) {
            if (n++ >= 5) { [s appendString:@".."]; break; }
            if (n > 1) [s appendString:@","];
            id v = d[k];
            if ([v isKindOfClass:[NSNumber class]]) [s appendFormat:@"%@=%.3f", k, [(NSNumber *)v doubleValue]];
            else [s appendFormat:@"%@=%s", k, object_getClassName(v)];
        }
        [s appendString:@"}"];
        return s;
    }
    return [NSString stringWithFormat:@"%s", object_getClassName(val)];
}
static id fuxiPatchBrightnessResult(id keyObj, id result, const char *tag) {
    if (!fuxiIsBrightnessKey(keyObj)) return result;
    if (fuxiBlOffs > 0) {
        static int postLogs = 0;
        if (__atomic_fetch_add(&postLogs, 1, __ATOMIC_RELAXED) < 8)
            fuxiSendBacklightDiag([NSString stringWithFormat:@"%s %@=%@ on=%d last=%.3f", tag, keyObj, fuxiDescribeVal(result), (int)fuxiDisplayOn, fuxiLastBrightness]);
    }
    // Always preserve the user's slider position even when DisplayBrightnessFactor drops to 0 during display sleep:
    // hardware OLED blanking goes directly through fuxi-display-power, while letting CBDisplayModuleiOS broadcast
    // Brightness=0.000 at lock leaves Control Center's slider stuck at minimum upon every wake.
    if (!fuxiHasBrightness || fuxiLastBrightness <= 0.005 || !result)
        return result;
    const double nits = 2.0 + 498.0 * fuxiLastBrightness * fuxiLastBrightness * fuxiLastBrightness;
    if ([result isKindOfClass:[NSNumber class]]) {
        if ([(NSNumber *)result doubleValue] < 0.001) {
            ++fuxiBlCopyFixes;
            NSString *k = (NSString *)keyObj;
            if ([k containsString:@"Nits"]) return [NSNumber numberWithDouble:nits];
            return [NSNumber numberWithDouble:fuxiLastBrightness];
        }
    } else if ([result isKindOfClass:[NSDictionary class]]) {
        NSDictionary *dict = (NSDictionary *)result;
        NSArray *fracKeys = @[@"Brightness", @"DisplayBrightness", @"DisplayBrightnessSliderPosition", @"BrightnessLevel"];
        NSArray *nitsKeys = @[@"NitsPhysical", @"Nits", @"DisplayBrightnessNits"];
        BOOL changed = NO;
        NSMutableDictionary *patched = nil;
        for (NSString *fk in fracKeys) {
            id v = dict[fk];
            if ([v isKindOfClass:[NSNumber class]] && [(NSNumber *)v doubleValue] < 0.001) {
                if (!patched) patched = [dict mutableCopy];
                patched[fk] = [NSNumber numberWithDouble:fuxiLastBrightness];
                changed = YES;
            }
        }
        for (NSString *nk in nitsKeys) {
            id v = dict[nk];
            if ([v isKindOfClass:[NSNumber class]] && [(NSNumber *)v doubleValue] < 0.001) {
                if (!patched) patched = [dict mutableCopy];
                patched[nk] = [NSNumber numberWithDouble:nits];
                changed = YES;
            }
        }
        if (changed) {
            ++fuxiBlCopyFixes;
            return patched;
        }
    }
    return result;
}
static double fuxiNitsToSliderLevel(double nits) {
    if (nits <= 2.0) return 0.0;
    if (nits >= 500.0) return 1.0;
    return cbrt((nits - 2.0) / 498.0);
}
static double fuxiExtractBrightnessLevel(id keyObj, id val) {
    if (!val) return -1.0;
    NSString *key = [keyObj isKindOfClass:[NSString class]] ? (NSString *)keyObj : nil;
    if ([val isKindOfClass:[NSNumber class]]) {
        double d = [(NSNumber *)val doubleValue];
        if (!isfinite(d) || d < 0.0) return -1.0;
        if (key && [key containsString:@"Nits"]) return fuxiNitsToSliderLevel(d);
        if (d <= 1.0) return d;
        if (d <= 2000.0) return fuxiNitsToSliderLevel(d);
        return -1.0;
    }
    if ([val isKindOfClass:[NSDictionary class]]) {
        NSDictionary *dict = (NSDictionary *)val;
        id b = dict[@"Brightness"] ?: dict[@"DisplayBrightness"] ?: dict[@"DisplayBrightnessSliderPosition"] ?: dict[@"BrightnessLevel"];
        if ([b isKindOfClass:[NSNumber class]]) {
            double d = [(NSNumber *)b doubleValue];
            if (isfinite(d) && d >= 0.0 && d <= 1.0) return d;
        }
        id n = dict[@"NitsPhysical"] ?: dict[@"Nits"] ?: dict[@"DisplayBrightnessNits"] ?: dict[@"SDRBrightness"];
        if ([n isKindOfClass:[NSNumber class]]) {
            double d = [(NSNumber *)n doubleValue];
            if (isfinite(d) && d > 0.0 && d <= 2000.0) return fuxiNitsToSliderLevel(d);
        }
    }
    return -1.0;
}
static double fuxiExtractSliderFraction(id keyObj, id val) {
    if (!val) return -1.0;
    NSString *key = [keyObj isKindOfClass:[NSString class]] ? (NSString *)keyObj : nil;
    if (key && [key containsString:@"Nits"]) return -1.0;
    if ([val isKindOfClass:[NSNumber class]]) {
        double d = [(NSNumber *)val doubleValue];
        if (isfinite(d) && d >= 0.0 && d <= 1.0) return d;
        return -1.0;
    }
    if ([val isKindOfClass:[NSDictionary class]]) {
        NSDictionary *dict = (NSDictionary *)val;
        id b = dict[@"Brightness"] ?: dict[@"DisplayBrightness"] ?: dict[@"DisplayBrightnessSliderPosition"] ?: dict[@"BrightnessLevel"];
        if ([b isKindOfClass:[NSNumber class]]) {
            double d = [(NSNumber *)b doubleValue];
            if (isfinite(d) && d >= 0.0 && d <= 1.0) return d;
        }
    }
    return -1.0;
}
static void fuxiForwardAutoBrightness(const char *tag, id keyObj, id val) {
    (void)tag;
    if (!fuxiDisplayOn) return;
    NSString *key = [keyObj isKindOfClass:[NSString class]] ? (NSString *)keyObj : nil;
    if (key && [key isEqualToString:@"DisplayBrightnessAuto"]) return;
    const double level = fuxiExtractSliderFraction(keyObj, val);
    if (level < 0.002 || level > 1.0) return;
    if (fuxiLastSentLevel >= 0.0 && fabs(level - fuxiLastSentLevel) < 0.0015) return;
    fuxiLastBrightness = level;
    fuxiHasBrightness = YES;
    fuxiLastSentLevel = level;
    uint32_t scaled = (uint32_t)(level * 65535.0 + 0.5);
    if (scaled > 65535u) scaled = 65535u;
    ++fuxiBlSliders;
    fuxiSendBacklightU32(@"fuxi-slider", scaled);
}
static void fuxiObserveBrightnessProp(id keyObj, id propObj) {
    if (![keyObj isKindOfClass:[NSString class]]) return;
    NSString *key = (NSString *)keyObj;
    if ([key isEqualToString:@"DisplayBrightness"] || [key isEqualToString:@"DisplayBrightness2"] ||
        [key isEqualToString:@"DisplayBrightnessTarget"]) {
        double level = fuxiExtractBrightnessLevel(keyObj, propObj);
        if (level >= 0.0 && level <= 1.0) {
            fuxiLastBrightness = level;
            fuxiHasBrightness = YES;
            fuxiLastSentLevel = level;
            uint32_t scaled = (uint32_t)(level * 65535.0 + 0.5);
            if (scaled > 65535u) scaled = 65535u;
            ++fuxiBlSliders;
            fuxiSendBacklightU32(@"fuxi-slider", scaled);
        }
    } else if ([key isEqualToString:@"DisplayBrightnessFactor"] || [key isEqualToString:@"DisplayBrightnessFactorWithFade"]) {
        double factor = -1.0;
        if ([propObj isKindOfClass:[NSNumber class]]) {
            factor = [(NSNumber *)propObj doubleValue];
        } else if ([propObj isKindOfClass:[NSDictionary class]]) {
            NSDictionary *dict = (NSDictionary *)propObj;
            id f = dict[@"DisplayBrightnessFactor"] ?: dict[@"Factor"];
            if ([f isKindOfClass:[NSNumber class]]) factor = [(NSNumber *)f doubleValue];
        }
        if (factor >= 0.0) {
            const BOOL on = factor > 0.001;
            const BOOL wasOn = fuxiDisplayOn;
            fuxiDisplayOn = on;
            if (on) {
                uint32_t dimScaled = factor >= 0.999 ? 65535u : (uint32_t)(factor * 65535.0 + 0.5);
                if (!wasOn) {
                    ++fuxiBlOns;
                    fuxiSendBacklightDiag([NSString stringWithFormat:@"set %@=%@", key, fuxiDescribeVal(propObj)]);
                    fuxiSendBacklightU32(@"fuxi-display-power", 1u);
                }
                if (dimScaled < 65535u || wasOn) {
                    fuxiSendBacklightU32(@"fuxi-dim-factor", dimScaled);
                }
            } else {
                ++fuxiBlOffs;
                fuxiSendBacklightDiag([NSString stringWithFormat:@"set %@=%@", key, fuxiDescribeVal(propObj)]);
                fuxiSendBacklightU32(@"fuxi-display-power", 0u);
            }
        }
    } else if ([key isEqualToString:@"DisplayMode"] || [key isEqualToString:@"DisplayPower"] || [key isEqualToString:@"DisplayState"]) {
        if ([propObj isKindOfClass:[NSNumber class]]) {
            const long long val = [(NSNumber *)propObj longLongValue];
            const BOOL on = val != 0;
            fuxiDisplayOn = on;
            if (on) ++fuxiBlOns; else ++fuxiBlOffs;
            fuxiSendBacklightDiag([NSString stringWithFormat:@"set %@=%lld", key, val]);
            fuxiSendBacklightU32(@"fuxi-display-power", on ? 1u : 0u);
        }
    } else if ([key hasPrefix:@"Display"] || [key hasPrefix:@"Brightness"] || [key hasPrefix:@"AOD"]) {
        static int miscLogs = 0;
        if (__atomic_fetch_add(&miscLogs, 1, __ATOMIC_RELAXED) < 12)
            fuxiSendBacklightDiag([NSString stringWithFormat:@"set %@=%@", key, fuxiDescribeVal(propObj)]);
    }
}
static void fuxiHookBoolGetter(const char *cls, const char *name, int *asked, int *was) {
    Class c = objc_getClass(cls);
    SEL sel = sel_registerName(name);
    Method m = c ? class_getInstanceMethod(c, sel) : NULL;
    if (!m) return;
    __block BOOL (*original)(id, SEL) = (BOOL (*)(id, SEL))method_getImplementation(m);
    method_setImplementation(m, imp_implementationWithBlock(^BOOL(id self) {
        *was = original(self, sel);
        ++*asked;
        return NO;
    }));
    ++fuxiAodHooks;
}
static void fuxiHookNotifyMethods(Class cls, const char *clsName) {
    if (!cls) return;
    unsigned int count = 0;
    Method *list = class_copyMethodList(cls, &count);
    if (!list) return;
    NSMutableString *found = [NSMutableString stringWithFormat:@"%s:", clsName];
    int shown = 0;
    for (unsigned int i = 0; i < count; ++i) {
        Method m = list[i];
        SEL sel = method_getName(m);
        const char *name = sel_getName(sel);
        if (!name) continue;
        const BOOL interesting = strstr(name, "notify") || strstr(name, "Notify") || strstr(name, "Notification") ||
                                 strstr(name, "copyProp") || strstr(name, "Factor") || strstr(name, "DisplayMode");
        if (interesting && shown++ < 10) [found appendFormat:@" %s", name];
        const BOOL isNotif = !strncmp(name, "notifyClientsForProperty", 24) ||
                             !strncmp(name, "sendNotification", 16) ||
                             !strncmp(name, "notifyPropertyChanged", 21);
        if (!isNotif) continue;
        const unsigned int nargs = method_getNumberOfArguments(m);
        if (nargs != 4 && nargs != 5) continue;
        char rtype[16] = "", a2[16] = "", a3[16] = "", a4[16] = "";
        method_getReturnType(m, rtype, sizeof rtype);
        method_getArgumentType(m, 2, a2, sizeof a2);
        method_getArgumentType(m, 3, a3, sizeof a3);
        if (nargs == 5) method_getArgumentType(m, 4, a4, sizeof a4);
        if (rtype[0] != 'v' || a2[0] != '@' || a3[0] != '@') continue;
        if (nargs == 4) {
            __block void (*orig)(id, SEL, id, id) = (void (*)(id, SEL, id, id))method_getImplementation(m);
            method_setImplementation(m, imp_implementationWithBlock(^void(id self, id arg0, id arg1) {
                if (fuxiIsBrightnessKey(arg0)) {
                    fuxiForwardAutoBrightness(clsName, arg0, arg1);
                    orig(self, sel, arg0, fuxiPatchBrightnessResult(arg0, arg1, "notif"));
                } else if (fuxiIsBrightnessKey(arg1)) {
                    fuxiForwardAutoBrightness(clsName, arg1, arg0);
                    orig(self, sel, fuxiPatchBrightnessResult(arg1, arg0, "notif"), arg1);
                } else {
                    orig(self, sel, arg0, arg1);
                }
            }));
        } else {
            if (a4[0] != '@') continue;
            __block void (*orig)(id, SEL, id, id, id) = (void (*)(id, SEL, id, id, id))method_getImplementation(m);
            method_setImplementation(m, imp_implementationWithBlock(^void(id self, id arg0, id arg1, id arg2) {
                if (fuxiIsBrightnessKey(arg0)) {
                    fuxiForwardAutoBrightness(clsName, arg0, arg1);
                    orig(self, sel, arg0, fuxiPatchBrightnessResult(arg0, arg1, "notif3"), arg2);
                } else if (fuxiIsBrightnessKey(arg1)) {
                    fuxiForwardAutoBrightness(clsName, arg1, arg0);
                    orig(self, sel, fuxiPatchBrightnessResult(arg1, arg0, "notif3"), arg1, arg2);
                } else {
                    orig(self, sel, arg0, arg1, arg2);
                }
            }));
        }
        ++fuxiBlCopyHooks;
        fuxiSendBacklightDiag([NSString stringWithFormat:@"hooked %s.%s", clsName, name]);
    }
    if (shown) fuxiSendBacklightDiag(found);
    free(list);
}
static void fuxiHookBrightnessProps(void) {
    static BOOL hooked;
    if (hooked) return;
    Class bsi = objc_getClass("BrightnessSystemInternal");
    Class blc = objc_getClass("BLControl");
    Class cbd = objc_getClass("CBDisplayModuleiOS");
    if (!bsi && !blc) return;
    if (bsi) {
        SEL s3 = sel_registerName("setProperty:forKey:client:");
        Method m3 = class_getInstanceMethod(bsi, s3);
        if (m3 && method_getNumberOfArguments(m3) == 5) {
            __block BOOL (*orig)(id, SEL, id, id, id) = (BOOL (*)(id, SEL, id, id, id))method_getImplementation(m3);
            method_setImplementation(m3, imp_implementationWithBlock(^BOOL(id self, id prop, id key, id client) {
                fuxiObserveBrightnessProp(key, prop);
                return orig(self, s3, prop, key, client);
            }));
            ++fuxiBlPropHooks;
        }
        SEL s2 = sel_registerName("setProperty:forKey:");
        Method m2 = class_getInstanceMethod(bsi, s2);
        if (m2 && method_getNumberOfArguments(m2) == 4) {
            __block BOOL (*orig)(id, SEL, id, id) = (BOOL (*)(id, SEL, id, id))method_getImplementation(m2);
            method_setImplementation(m2, imp_implementationWithBlock(^BOOL(id self, id prop, id key) {
                fuxiObserveBrightnessProp(key, prop);
                return orig(self, s2, prop, key);
            }));
            ++fuxiBlPropHooks;
        }
        SEL c3 = sel_registerName("copyPropertyForKey:client:");
        Method mc3 = class_getInstanceMethod(bsi, c3);
        if (mc3 && method_getNumberOfArguments(mc3) == 4) {
            __block void *(*orig)(id, SEL, id, id) = (void *(*)(id, SEL, id, id))method_getImplementation(mc3);
            method_setImplementation(mc3, imp_implementationWithBlock(^void *(id self, id key, id client) {
                id obj = (__bridge_transfer id)orig(self, c3, key, client);
                id patched = fuxiPatchBrightnessResult(key, obj, "copy");
                return (__bridge_retained void *)patched;
            }));
            ++fuxiBlCopyHooks;
        }
        SEL c2 = sel_registerName("copyPropertyForKey:");
        Method mc2 = class_getInstanceMethod(bsi, c2);
        if (mc2 && method_getNumberOfArguments(mc2) == 3) {
            __block void *(*orig)(id, SEL, id) = (void *(*)(id, SEL, id))method_getImplementation(mc2);
            method_setImplementation(mc2, imp_implementationWithBlock(^void *(id self, id key) {
                id obj = (__bridge_transfer id)orig(self, c2, key);
                id patched = fuxiPatchBrightnessResult(key, obj, "copy");
                return (__bridge_retained void *)patched;
            }));
            ++fuxiBlCopyHooks;
        }
        fuxiHookNotifyMethods(bsi, "BSI");
    }
    if (blc) {
        if (!fuxiBlPropHooks) {
            SEL sb = sel_registerName("setPropertyWithKey:property:client:");
            Method mb = class_getInstanceMethod(blc, sb);
            if (mb && method_getNumberOfArguments(mb) == 5) {
                __block BOOL (*orig)(id, SEL, id, id, id) = (BOOL (*)(id, SEL, id, id, id))method_getImplementation(mb);
                method_setImplementation(mb, imp_implementationWithBlock(^BOOL(id self, id key, id prop, id client) {
                    fuxiObserveBrightnessProp(key, prop);
                    return orig(self, sb, key, prop, client);
                }));
                ++fuxiBlPropHooks;
            }
        }
        SEL cb = sel_registerName("copyPropertyWithKey:client:");
        Method mcb = class_getInstanceMethod(blc, cb);
        if (mcb && method_getNumberOfArguments(mcb) == 4) {
            __block void *(*orig)(id, SEL, id, id) = (void *(*)(id, SEL, id, id))method_getImplementation(mcb);
            method_setImplementation(mcb, imp_implementationWithBlock(^void *(id self, id key, id client) {
                id obj = (__bridge_transfer id)orig(self, cb, key, client);
                id patched = fuxiPatchBrightnessResult(key, obj, "blc-copy");
                return (__bridge_retained void *)patched;
            }));
            ++fuxiBlCopyHooks;
        }
        fuxiHookNotifyMethods(blc, "BLC");
    }
    if (cbd) {
        fuxiHookNotifyMethods(cbd, "CBD");
        // Disable DisplaySyncBrightnessTransactions so CoreBrightness clocks auto-brightness ramps with
        // its built-in 60 Hz dispatch timer instead of CBFrameLink (CADisplayLink).
        SEL ssp = sel_registerName("setProperty:forKey:");
        Method msp = class_getInstanceMethod(cbd, ssp);
        if (msp && method_getNumberOfArguments(msp) == 4) {
            __block BOOL (*orig)(id, SEL, id, id) = (BOOL (*)(id, SEL, id, id))method_getImplementation(msp);
            method_setImplementation(msp, imp_implementationWithBlock(^BOOL(id self, id prop, id key) {
                if ([key isKindOfClass:[NSString class]] && [(NSString *)key isEqualToString:@"DisplaySyncBrightnessTransactions"]) {
                    return orig(self, ssp, @NO, key);
                }
                return orig(self, ssp, prop, key);
            }));
            ++fuxiBlCopyHooks;
        }
        SEL sinit = sel_registerName("initWithBacklight:andContext:");
        Method minit = class_getInstanceMethod(cbd, sinit);
        if (minit && method_getNumberOfArguments(minit) == 4) {
            char a2[16] = "", a3[16] = "";
            method_getArgumentType(minit, 2, a2, sizeof a2);
            method_getArgumentType(minit, 3, a3, sizeof a3);
            if ((a2[0] == 'I' || a2[0] == 'i') && a3[0] == '@') {
                __block id (*orig)(id, SEL, unsigned int, id) = (id (*)(id, SEL, unsigned int, id))method_getImplementation(minit);
                method_setImplementation(minit, imp_implementationWithBlock(^id(id self, unsigned int bl, id ctx) {
                    id ret = orig(self, sinit, bl, ctx);
                    if (ret) {
                        BOOL ok = ((BOOL (*)(id, SEL, id, id))objc_msgSend)(ret, ssp, @NO, @"DisplaySyncBrightnessTransactions");
                        fuxiSendBacklightDiag([NSString stringWithFormat:@"CBD.init disableSync=%d", (int)ok]);
                    }
                    return ret;
                }));
                ++fuxiBlCopyHooks;
            }
        }
        SEL sstart = sel_registerName("start");
        Method mstart = class_getInstanceMethod(cbd, sstart);
        if (mstart && method_getNumberOfArguments(mstart) == 2) {
            __block void (*orig)(id, SEL) = (void (*)(id, SEL))method_getImplementation(mstart);
            method_setImplementation(mstart, imp_implementationWithBlock(^void(id self) {
                BOOL ok = ((BOOL (*)(id, SEL, id, id))objc_msgSend)(self, ssp, @NO, @"DisplaySyncBrightnessTransactions");
                fuxiSendBacklightDiag([NSString stringWithFormat:@"CBD.start disableSync=%d", (int)ok]);
                orig(self, sstart);
            }));
            ++fuxiBlCopyHooks;
        }
    }
    Class cbdisp = objc_getClass("CBDisplayModule");
    if (cbdisp) fuxiHookNotifyMethods(cbdisp, "CBDisp");
    Class cbm = objc_getClass("CBModule");
    if (cbm) fuxiHookNotifyMethods(cbm, "CBM");
    if (fuxiBlPropHooks) hooked = YES;
}
static BOOL (*fuxiOriginalAddAls)(id, SEL, void *);
static BOOL fuxiAddAls(id self, SEL command, void *service) {
    static CFNumberRef (*registryID)(void *);
    static Boolean (*conforms)(void *, uint32_t, uint32_t);
    static CFMutableDictionaryRef (*idMatching)(uint64_t), (*nameMatching)(const char *);
    static uint32_t (*lookup)(uint32_t, CFDictionaryRef);
    static int (*entryID)(uint32_t, uint64_t *), (*drop)(uint32_t);
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        registryID = (CFNumberRef (*)(void *))dlsym(RTLD_DEFAULT, "IOHIDServiceClientGetRegistryID");
        conforms = (Boolean (*)(void *, uint32_t, uint32_t))dlsym(RTLD_DEFAULT, "IOHIDServiceClientConformsTo");
        idMatching = (CFMutableDictionaryRef (*)(uint64_t))dlsym(RTLD_DEFAULT, "IORegistryEntryIDMatching");
        nameMatching = (CFMutableDictionaryRef (*)(const char *))dlsym(RTLD_DEFAULT, "IOServiceMatching");
        lookup = (uint32_t (*)(uint32_t, CFDictionaryRef))dlsym(RTLD_DEFAULT, "IOServiceGetMatchingService");
        entryID = (int (*)(uint32_t, uint64_t *))dlsym(RTLD_DEFAULT, "IORegistryEntryGetRegistryEntryID");
        drop = (int (*)(uint32_t))dlsym(RTLD_DEFAULT, "IOObjectRelease");
    });
    if (!service || !registryID || !conforms || !idMatching || !nameMatching || !lookup || !entryID || !drop || !conforms(service, 0xff00, 4))
        return fuxiOriginalAddAls(self, command, service);
    CFNumberRef *slot = (CFNumberRef *)((uint8_t *)service + 0x10), own = registryID(service);
    uint64_t value = 0, entry = 0;
    if (own && *slot == own) CFNumberGetValue(own, kCFNumberSInt64Type, &value);
    uint32_t real = value ? lookup(0, idMatching(value)) : 0;
    uint32_t panel = real ? 0 : lookup(0, nameMatching("AppleARMBacklight"));
    if (panel) entryID(panel, &entry);
    if (real) drop(real);
    if (panel) drop(panel);
    if (!value || !entry) return fuxiOriginalAddAls(self, command, service);
    CFNumberRef other = CFNumberCreate(NULL, kCFNumberSInt64Type, &entry);
    *slot = other;
    const BOOL result = fuxiOriginalAddAls(self, command, service);
    *slot = own;
    CFRelease(other);
    return result;
}
static void fuxiHookAls(void) {
    static BOOL done;
    if (done) return;
    Method method = class_getInstanceMethod(objc_getClass("CBABModuleiOS"), sel_registerName("addHIDServiceClient:"));
    char type[32] = "";
    if (method) method_getArgumentType(method, 2, type, sizeof(type));
    if (!method || method_getNumberOfArguments(method) != 3 || type[0] != '^') return;
    done = YES;
    fuxiOriginalAddAls = (BOOL (*)(id, SEL, void *))method_setImplementation(method, (IMP)fuxiAddAls);
}
static void fuxiHookAod(void) {
    fuxiHookBrightnessProps();
    fuxiHookAls();
    static BOOL done;
    if (done || !objc_getClass("CBAODState")) return;
    done = YES;
    fuxiHookBoolGetter("CBAODState", "isAODSupported", &fuxiAodAsked, &fuxiAodWas);
    fuxiHookBoolGetter("CBAODModule", "aodEnabled", &fuxiAodEnAsked, &fuxiAodEnWas);
}
static void *fuxiAodReport(void *unused) {
    (void)unused;
    for (;;) {
        char name[64];
        snprintf(name, sizeof name, "fx bl h%d/%d/%d sl%d f%d p%d/%d",
                 fuxiAodHooks, fuxiBlPropHooks, fuxiBlCopyHooks, fuxiBlSliders, fuxiBlCopyFixes, fuxiBlOffs, fuxiBlOns);
        pthread_setname_np(name);
        sleep(5);
    }
    return NULL;
}
static void (*fuxiOrigMetalLayerSetPF)(id, SEL, NSUInteger);
static void fuxiMetalLayerSetPF(id self, SEL cmd, NSUInteger pf) {
    // AdrenoMetal reports supportsExtendedXR10Formats=NO; map Apple-proprietary XR10 extended-range
    // formats (BGRA10_XR=552, BGRA10_XR_sRGB=553, BGR10_XR=554, BGR10_XR_sRGB=555) to RGBA16Float (115),
    // which both QuartzCore and AdrenoMetal support natively, preventing Weather's CAMetalLayerInvalid crash.
    if (pf >= 552 && pf <= 555) pf = 115;
    fuxiOrigMetalLayerSetPF(self, cmd, pf);
}
static void fuxiHookMetalLayer(void) {
    if (fuxiOrigMetalLayerSetPF) return;
    Class cls = objc_getClass("CAMetalLayer");
    if (!cls) return;
    Method m = class_getInstanceMethod(cls, sel_registerName("setPixelFormat:"));
    if (m && method_getNumberOfArguments(m) == 3) {
        fuxiOrigMetalLayerSetPF = (void (*)(id, SEL, NSUInteger))method_setImplementation(m, (IMP)fuxiMetalLayerSetPF);
    }
}
static id (*fuxiOrigHdrMetalCtxInit)(id, SEL);
static id fuxiHdrMetalCtxInit(id self, SEL cmd) {
    // ImageIO's HDRImageConverter_Metal only skips Metal when [MTLDevice name] contains
    // "Paravirtual" or "Intel" (neither supports argument buffers). On AdrenoMetal,
    // MTLArgumentEncoder is unimplemented so constantDataAtIndex:3 returns NULL -> SIGSEGV
    // (far=0x20) on HDR/GainMap/HEIC thumbnails in Files/Photos. Returning nil from
    // -[HDRMetalContext init] triggers ImageIO's built-in SIMD CPU fallback cleanly.
    (void)cmd;
    if (self) CFRelease((__bridge CFTypeRef)self);
    return nil;
}
static void fuxiHookImageIOHdr(void) {
    if (fuxiOrigHdrMetalCtxInit) return;
    Class cls = objc_getClass("HDRMetalContext");
    if (!cls) return;
    Method m = class_getInstanceMethod(cls, sel_registerName("init"));
    if (m && method_getNumberOfArguments(m) == 2) {
        fuxiOrigHdrMetalCtxInit = (id (*)(id, SEL))method_setImplementation(m, (IMP)fuxiHdrMetalCtxInit);
    }
}
// Xiaomi 13 (fuxi) has a physically smaller screen corner radius (~92 px on 1080x2400) than
// iPhone 17 V57AP (62 pt = 186 px on 1206x2622). Alongside native /product/display-corner-radius
// (24/1 = 24.0 pt in board.toml for MobileGestalt), clamping UIKit/FrontBoard display corner
// radius getters to 24.0 pt ensures even hardcoded screen-type tables stay behind fuxi's bezel.
static const CGFloat kFuxiDisplayCornerRadiusMax = 24.0;
static void fuxiCapDisplayCornerRadius(const char *clsName, const char *selName) {
    Class cls = objc_getClass(clsName);
    if (!cls) return;
    SEL sel = sel_registerName(selName);
    Method m = class_getInstanceMethod(cls, sel);
    if (!m || method_getNumberOfArguments(m) != 2) return;
    char retType[16] = {};
    method_getReturnType(m, retType, sizeof retType);
    if (retType[0] != 'd') return;
    unsigned count = 0;
    BOOL own = NO;
    Method *list = class_copyMethodList(cls, &count);
    for (unsigned i = 0; i < count; ++i) {
        if (list[i] == m) { own = YES; break; }
    }
    free(list);
    if (!own) return;
    __block CGFloat (*orig)(id, SEL) = (CGFloat (*)(id, SEL))method_getImplementation(m);
    IMP wrapped = imp_implementationWithBlock(^CGFloat(id obj) {
        CGFloat r = orig(obj, sel);
        return (r > kFuxiDisplayCornerRadiusMax) ? kFuxiDisplayCornerRadiusMax : r;
    });
    method_setImplementation(m, wrapped);
}
static void fuxiHookDisplayCornerRadius(void) {
    static BOOL uiScreenHooked, traitHooked, fbsHooked, windowSceneHooked;
    if (!uiScreenHooked && objc_getClass("UIScreen")) {
        uiScreenHooked = YES;
        fuxiCapDisplayCornerRadius("UIScreen", "_displayCornerRadius");
        fuxiCapDisplayCornerRadius("UIScreen", "_displayCornerRadiusIgnoringZoom");
        fuxiCapDisplayCornerRadius("UIScreen", "displayCornerRadius");
        fuxiCapDisplayCornerRadius("UIScreen", "displayCornerRadiusIgnoringZoom");
    }
    if (!traitHooked && objc_getClass("UITraitCollection")) {
        traitHooked = YES;
        fuxiCapDisplayCornerRadius("UITraitCollection", "displayCornerRadius");
    }
    if (!fbsHooked && objc_getClass("FBSDisplayConfiguration")) {
        fbsHooked = YES;
        fuxiCapDisplayCornerRadius("FBSDisplayConfiguration", "emulatedDisplayCornerRadius");
        fuxiCapDisplayCornerRadius("FBSDisplayConfiguration", "displayCornerRadius");
    }
    if (!windowSceneHooked && objc_getClass("UIWindowScene")) {
        windowSceneHooked = YES;
        fuxiCapDisplayCornerRadius("UIWindowScene", "_displayCornerRadius");
        fuxiCapDisplayCornerRadius("UIWindowScene", "displayCornerRadius");
    }
}
// One-time migration on persistent Data partitions created by older Data seeds: remove the bring-up
// SBDisableAutoDim / SBDontDimOrLockOnAC / SBDisableIdleSleep keys once so native iOS Auto-Lock works
// out of the box without ever overwriting the user's subsequent Settings -> Display -> Auto-Lock choice.
static void fuxiMigrateAutoLockPrefs(void) {
    CFStringRef domain = CFSTR("com.apple.springboard");
    CFPropertyListRef done = CFPreferencesCopyAppValue(CFSTR("FuxiAutoLockMigrated"), domain);
    if (!done) {
        CFPreferencesSetAppValue(CFSTR("SBDisableAutoDim"), NULL, domain);
        CFPreferencesSetAppValue(CFSTR("SBDontDimOrLockOnAC"), NULL, domain);
        CFPreferencesSetAppValue(CFSTR("SBDisableIdleSleep"), NULL, domain);
        CFPreferencesSetAppValue(CFSTR("FuxiAutoLockMigrated"), kCFBooleanTrue, domain);
        CFPreferencesAppSynchronize(domain);
    } else {
        CFRelease(done);
    }
    CFPropertyListRef vDim = CFPreferencesCopyAppValue(CFSTR("SBDisableAutoDim"), domain);
    CFPropertyListRef vAc = CFPreferencesCopyAppValue(CFSTR("SBDontDimOrLockOnAC"), domain);
    CFPropertyListRef vSlp = CFPreferencesCopyAppValue(CFSTR("SBDisableIdleSleep"), domain);
    os_log_t log = os_log_create("org.unixnu.fuxi.autolock", "sb");
    os_log_error(log, "FuxiAutoLock: SB prefs dim=%{public}@ ac=%{public}@ sleep=%{public}@",
                 (__bridge id)vDim ?: @"(nil)", (__bridge id)vAc ?: @"(nil)", (__bridge id)vSlp ?: @"(nil)");
    if (vDim) CFRelease(vDim);
    if (vAc) CFRelease(vAc);
    if (vSlp) CFRelease(vSlp);
}
static char fuxiIdleSigKey;
static NSString *fuxiIdleConfigSignature(id cfg) {
    if (!cfg) return @"nil";
    SEL idSel = @selector(identifier);
    SEL toSel = sel_registerName("attentionLostTimeouts");
    SEL mkSel = sel_registerName("eventMask");
    SEL siSel = sel_registerName("samplingInterval");
    SEL sdSel = sel_registerName("samplingDelay");
    id ident = [cfg respondsToSelector:idSel] ? ((id (*)(id, SEL))objc_msgSend)(cfg, idSel) : nil;
    id timeouts = [cfg respondsToSelector:toSel] ? ((id (*)(id, SEL))objc_msgSend)(cfg, toSel) : nil;
    unsigned long long mask = [cfg respondsToSelector:mkSel] ? ((unsigned long long (*)(id, SEL))objc_msgSend)(cfg, mkSel) : 0ull;
    double si = [cfg respondsToSelector:siSel] ? ((double (*)(id, SEL))objc_msgSend)(cfg, siSel) : 0.0;
    double sd = [cfg respondsToSelector:sdSel] ? ((double (*)(id, SEL))objc_msgSend)(cfg, sdSel) : 0.0;
    NSMutableArray *sortedTo = [NSMutableArray array];
    if ([timeouts isKindOfClass:[NSSet class]]) {
        for (id n in (NSSet *)timeouts) [sortedTo addObject:[NSString stringWithFormat:@"%.3f", [n doubleValue]]];
    } else if ([timeouts isKindOfClass:[NSArray class]]) {
        for (id n in (NSArray *)timeouts) [sortedTo addObject:[NSString stringWithFormat:@"%.3f", [n doubleValue]]];
    } else if (timeouts) {
        [sortedTo addObject:[timeouts description]];
    }
    [sortedTo sortUsingSelector:@selector(compare:)];
    return [NSString stringWithFormat:@"%@|%@|0x%llx|%.3f|%.3f",
            ident ?: @"", [sortedTo componentsJoinedByString:@","], mask, si, sd];
}
static BOOL fuxiFilterIdleTimerConfig(id client, id cfg, BOOL shouldReset) {
    if (!cfg || ![cfg respondsToSelector:@selector(identifier)]) return shouldReset;
    id ident = ((id (*)(id, SEL))objc_msgSend)(cfg, @selector(identifier));
    if (![ident isKindOfClass:[NSString class]] ||
        ![(NSString *)ident containsString:@"GlobalBacklightIdleTimer"]) {
        return shouldReset;
    }
    // fuxi has no TrueDepth/Pearl sensor; disable attention detection on the GlobalBacklightIdleTimer
    // configuration before sending to backboardd so AttentionAwareness uses pure HID inactivity timers.
    SEL setAttn = sel_registerName("setActivateAttentionDetection:");
    if ([cfg respondsToSelector:setAttn]) {
        ((void (*)(id, SEL, BOOL))objc_msgSend)(cfg, setAttn, NO);
    }
    NSString *sig = fuxiIdleConfigSignature(cfg);
    NSString *prev = (NSString *)objc_getAssociatedObject(client, &fuxiIdleSigKey);
    const BOOL sameConfig = prev && [prev isEqualToString:sig];
    if (!sameConfig) {
        objc_setAssociatedObject(client, &fuxiIdleSigKey, sig, OBJC_ASSOCIATION_COPY_NONATOMIC);
    }
    static os_log_t sIdleLog = NULL;
    if (!sIdleLog) sIdleLog = os_log_create("org.unixnu.fuxi.autolock", "sb");
    if (shouldReset && sameConfig) {
        // SpringBoard on V57AP re-sends the identical GlobalBacklightIdleTimer config with shouldReset=YES
        // every ~1.0s, which resets backboardd's attention-lost countdown to 0 before the 20s/30s Auto-Lock
        // timeouts can ever fire. Real touches and button presses reset AWRemoteClient directly inside
        // backboardd via Digitizer|Button HID events; genuine timeout/mode changes alter `sig` (or
        // suspend/resume clears it) and still pass shouldReset=YES untouched.
        static uint32_t sSuppressed = 0;
        uint32_t idx = __atomic_fetch_add(&sSuppressed, 1u, __ATOMIC_RELAXED);
        if (idx < 6u) {
            void *bt[8] = {};
            int nbt = backtrace(bt, 8);
            NSMutableString *frames = [NSMutableString string];
            for (int i = 1; i < nbt && i < 6; ++i) {
                Dl_info dli = {};
                if (dladdr(bt[i], &dli) && dli.dli_sname) {
                    [frames appendFormat:@"%s%s", i > 1 ? " <- " : "", dli.dli_sname];
                } else {
                    [frames appendFormat:@"%s%p", i > 1 ? " <- " : "", bt[i]];
                }
            }
            NSString *msg = [NSString stringWithFormat:@"FuxiAutoLock: suppress redundant reset #%u sig=%@ bt=%@",
                             idx, sig, frames];
            os_log_error(sIdleLog, "%{public}@", msg);
            fuxiSendBacklightDiag(msg);
        }
        return NO;
    }
    static uint32_t sPassed = 0;
    uint32_t pIdx = __atomic_fetch_add(&sPassed, 1u, __ATOMIC_RELAXED);
    if (pIdx < 8u) {
        NSString *msg = [NSString stringWithFormat:@"FuxiAutoLock: apply #%u reset=%d sig=%@",
                         pIdx, shouldReset ? 1 : 0, sig];
        os_log_error(sIdleLog, "%{public}@", msg);
        fuxiSendBacklightDiag(msg);
    }
    return shouldReset;
}
static void fuxiHookIdleTimerDiag(void) {
    static BOOL hooked = NO;
    if (hooked) return;
    Class cls = objc_getClass("AWAttentionAwarenessClient");
    if (!cls) return;
    SEL selErr = sel_registerName("setConfiguration:shouldReset:error:");
    Method mErr = class_getInstanceMethod(cls, selErr);
    if (!mErr || method_getNumberOfArguments(mErr) != 5) return;
    hooked = YES;
    static __thread int sInSetCfg = 0;
    __block BOOL (*origErr)(id, SEL, id, BOOL, NSError **) = (BOOL (*)(id, SEL, id, BOOL, NSError **))method_getImplementation(mErr);
    method_setImplementation(mErr, imp_implementationWithBlock(^BOOL(id self, id cfg, BOOL shouldReset, NSError **err) {
        BOOL effectiveReset = shouldReset;
        if (!sInSetCfg) {
            sInSetCfg = 1;
            effectiveReset = fuxiFilterIdleTimerConfig(self, cfg, shouldReset);
            BOOL ok = origErr(self, selErr, cfg, effectiveReset, err);
            sInSetCfg = 0;
            return ok;
        }
        return origErr(self, selErr, cfg, effectiveReset, err);
    }));
    SEL sel2 = sel_registerName("setConfiguration:shouldReset:");
    Method m2 = class_getInstanceMethod(cls, sel2);
    if (m2 && method_getNumberOfArguments(m2) == 4) {
        __block void (*orig2)(id, SEL, id, BOOL) = (void (*)(id, SEL, id, BOOL))method_getImplementation(m2);
        method_setImplementation(m2, imp_implementationWithBlock(^void(id self, id cfg, BOOL shouldReset) {
            BOOL effectiveReset = shouldReset;
            if (!sInSetCfg) {
                sInSetCfg = 1;
                effectiveReset = fuxiFilterIdleTimerConfig(self, cfg, shouldReset);
                orig2(self, sel2, cfg, effectiveReset);
                sInSetCfg = 0;
                return;
            }
            orig2(self, sel2, cfg, effectiveReset);
        }));
    }
    const char *clearSels[] = {"suspendWithError:", "resumeWithError:", "invalidateWithError:"};
    for (unsigned i = 0; i < 3; ++i) {
        SEL cs = sel_registerName(clearSels[i]);
        Method cm = class_getInstanceMethod(cls, cs);
        if (cm && method_getNumberOfArguments(cm) == 3) {
            __block BOOL (*origC)(id, SEL, NSError **) = (BOOL (*)(id, SEL, NSError **))method_getImplementation(cm);
            method_setImplementation(cm, imp_implementationWithBlock(^BOOL(id self, NSError **err) {
                objc_setAssociatedObject(self, &fuxiIdleSigKey, nil, OBJC_ASSOCIATION_ASSIGN);
                return origC(self, cs, err);
            }));
        }
    }
}
__attribute__((constructor)) static void fuxiStatusBarLayout(void) {
    fuxiHookMetalLayer();
    fuxiHookImageIOHdr();
    fuxiHookDisplayCornerRadius();
    if (!strcmp(getprogname(), "SpringBoard")) {
        fuxiMigrateAutoLockPrefs();
        fuxiHookIdleTimerDiag();
        for (int i = 1; i <= 10; ++i)
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)i * 500 * NSEC_PER_MSEC), dispatch_get_main_queue(), ^{ fuxiHookIdleTimerDiag(); });
    }
    if (!strcmp(getprogname(), "backboardd")) {
        fuxiHookAod();
        for (int i = 1; i <= 20; ++i)
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)i * 250 * NSEC_PER_MSEC), dispatch_get_main_queue(), ^{ fuxiHookAod(); });
        pthread_t thread;
        if (!pthread_create(&thread, NULL, fuxiAodReport, NULL)) pthread_detach(thread);
    }
    if (!strcmp(getprogname(), "SpringBoard") || !strcmp(getprogname(), "Preferences")) {
        pthread_t thread;
        if (!pthread_create(&thread, NULL, fuxiStatusBarReport, NULL)) pthread_detach(thread);
    }
    fuxiHookStatusBars();
    // StatusKitUI / ImageIO / UIKit may load after this plugin: retry a few times on the main queue (no work inside dyld callbacks).
    for (int i = 1; i <= 5; ++i)
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)i * 500 * NSEC_PER_MSEC), dispatch_get_main_queue(), ^{ fuxiHookStatusBars(); fuxiHookImageIOHdr(); fuxiHookDisplayCornerRadius(); });
}
'''
    return source


APPSYNC_OS_ASSETS = (
    ('usr/libexec/installd', False),
    ('System/Library/PrivateFrameworks/MobileInstallation.framework/XPCServices/'
     'com.apple.MobileInstallationHelperService.xpc', True),
    ('System/Library/CoreServices/SpringBoard.app', True),
)
APPSYNC_REQUIRED_FILES = (
    'usr/libexec/installd',
    'System/Library/PrivateFrameworks/MobileInstallation.framework/XPCServices/'
    'com.apple.MobileInstallationHelperService.xpc/com.apple.MobileInstallationHelperService',
    'System/Library/CoreServices/SpringBoard.app/SpringBoard',
)


def ensure_os_assets(unixnu, device, os_profile, launchd_dest, bluetoothd_dest, bt_audio_dest, appsync_dest, camera_v57_dest, keep_dmg, mod, work):
    need_launchd = launchd_dest is not None and not launchd_dest.is_file()
    need_bt = bluetoothd_dest is not None and not bluetoothd_dest.is_file()
    need_bt_audio = bt_audio_dest is not None and not (bt_audio_dest / 'Info.plist').is_file()
    need_appsync = appsync_dest is not None and any(not (appsync_dest / rel).is_file() for rel in APPSYNC_REQUIRED_FILES)
    need_camera_v57 = camera_v57_dest is not None and not ((camera_v57_dest / 'CameraSetup.plist').is_file() and (camera_v57_dest / 'AVCaptureSession.plist').is_file())
    if not (need_launchd or need_bt or need_bt_audio or need_appsync or need_camera_v57):
        return
    sys.path.insert(0, str(unixnu / 'scripts'))
    from unixnu.cli import parser as cli_parser
    from unixnu.config import Context
    from unixnu.ipsw import Ipsw

    cli = cli_parser().parse_args(['build', 'kernel', '--os', os_profile, '-D', str(device)])
    ctx = Context(cli)
    os_dmg = Ipsw(ctx).disk_image('OS')
    aea = os_dmg.with_suffix(os_dmg.suffix + '.aea')
    if aea.is_file() and aea.with_suffix(aea.suffix + '.json').is_file():
        aea.unlink()
    try:
        mount_work = work / 'os-assets-mount'
        mount_work.mkdir(parents=True, exist_ok=True)
        with mod.os_mount(os_dmg, mount_work) as mount:
            if need_launchd:
                src = mount / 'System/Library/xpc/launchd.plist'
                if not src.is_file():
                    raise SystemExit(f'Missing System/Library/xpc/launchd.plist in mounted OS image {mount}')
                launchd_dest.parent.mkdir(parents=True, exist_ok=True)
                launchd_dest.write_bytes(src.read_bytes())
            if need_bt:
                src = mount / 'usr/sbin/bluetoothd'
                if not src.is_file():
                    raise SystemExit(f'Missing usr/sbin/bluetoothd in mounted OS image {mount}')
                bluetoothd_dest.parent.mkdir(parents=True, exist_ok=True)
                bluetoothd_dest.write_bytes(src.read_bytes())
            if need_bt_audio:
                src = mount / 'System/Library/Audio/Plug-Ins/HAL/BTAudioHALPlugin.driver'
                if not src.is_dir():
                    raise SystemExit(f'Missing System/Library/Audio/Plug-Ins/HAL/BTAudioHALPlugin.driver in {mount}')
                if bt_audio_dest.exists():
                    shutil.rmtree(bt_audio_dest)
                bt_audio_dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copytree(src, bt_audio_dest, symlinks=True)
            if need_appsync:
                for rel, is_dir in APPSYNC_OS_ASSETS:
                    src = mount / rel
                    dst = appsync_dest / rel
                    if is_dir:
                        if not src.is_dir():
                            raise SystemExit(f'Missing {rel} in mounted OS image {mount}')
                        if dst.exists():
                            shutil.rmtree(dst)
                        dst.parent.mkdir(parents=True, exist_ok=True)
                        shutil.copytree(src, dst)
                    else:
                        if not src.is_file():
                            raise SystemExit(f'Missing {rel} in mounted OS image {mount}')
                        dst.parent.mkdir(parents=True, exist_ok=True)
                        shutil.copy2(src, dst)
            if need_camera_v57:
                src = mount / 'System/Library/PrivateFrameworks/CMCapture.framework/V57'
                if not src.is_dir():
                    raise SystemExit(f'Missing System/Library/PrivateFrameworks/CMCapture.framework/V57 in {mount}')
                if camera_v57_dest.exists():
                    shutil.rmtree(camera_v57_dest)
                camera_v57_dest.mkdir(parents=True, exist_ok=True)
                for p in sorted(src.iterdir()):
                    if p.is_file() and p.suffix == '.plist':
                        shutil.copy2(p, camera_v57_dest / p.name)
    finally:
        if not keep_dmg and os_dmg.is_file():
            os_dmg.unlink()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--unixnu', type=Path, required=True, help='Path to the UniXNU checkout')
    parser.add_argument('--apple-trust', type=Path, required=True, help='Original Apple trust cache bundle')
    parser.add_argument('--output-addon', type=Path, required=True, help='Output NGPUADD2 gpuaddon.bin path')
    parser.add_argument('--output-trust', type=Path, required=True, help='Output owner trust bundle path')
    parser.add_argument('--target', choices=('ios27', 'ios', 'macos27'), default='ios27')
    parser.add_argument('--wifi', action='store_true', help='Bundle signed unixnu-wpa_supplicant, WCN7850 firmware, and merged launchd cache')
    parser.add_argument('--audio', action='store_true', help='Bundle signed ShengAudio.driver (+ system BTAudioHALPlugin.driver) under audio/')
    parser.add_argument('--camera', action='store_true', help='Bundle signed ISP.mediacapture under camera/MediaCapture/')
    parser.add_argument('--bluetooth', action='store_true', help='Bundle signed BlueTool, patched bluetoothd, QcaBTType0.dylib, and WCN7850 BT firmware')
    parser.add_argument('--appsync', action='store_true', help='Bundle UniXNU AppSync (UniXNUAppSync.dylib, libunixnu-ldid.dylib, patched installd/helper/SpringBoard)')
    parser.add_argument('--appleid', action='store_true', help='Bundle signed libFuxiAppleID.dylib (+ Redwood fuxi-anisetted / optional Absinthe relay config)')
    parser.add_argument('--absinthe-relay', default='', help='Optional Mac/PC Absinthe relay host[:port] for libFuxiAppleID.dylib')
    parser.add_argument('--anisetted-bin', type=Path, default=None, help='Prebuilt arm64e fuxi-anisetted binary (Redwood pure C++20 apple-auth)')
    parser.add_argument('--baseband', action='store_true', help='Bundle Mav25 Info/Options plist under baseband-fw/standalone (from --baseband-dir, fetched by scripts/fetch-mav25-plist.py, or the legacy FUXI_MAV25_PLIST_B64 tar.gz secret); fails when absent')
    parser.add_argument('--baseband-dir', type=Path, default=None, help='Local standalone tree containing Baseband/Mav25/{Info,Options}.plist')
    parser.add_argument('--sapd-bin', type=Path, default=None, help='Optional prebuilt arm64 fuxi-sapd binary (on-device FairPlay SAP Mescal signer)')
    parser.add_argument('--fp-engines-dir', type=Path, default=None, help='Optional directory containing libCoreFP.so / libstoreapi.so')
    parser.add_argument('--sensors-pack', type=Path, default=None, help='Optional SSCPACK1 sensor config pack (staged at /private/var/ngpu/sensors/pack.bin)')
    parser.add_argument('--os', default='ios-27.0.1-24A446-v57ap', help='OS profile name for OS asset extraction')
    parser.add_argument('--os-launchd-plist', type=Path, default=None, help='Cached original System/Library/xpc/launchd.plist path')
    parser.add_argument('--os-bluetoothd', type=Path, default=None, help='Cached original usr/sbin/bluetoothd path')
    parser.add_argument('--os-bt-audio-plugin', type=Path, default=None, help='Cached original BTAudioHALPlugin.driver directory path')
    parser.add_argument('--os-appsync-root', type=Path, default=None, help='Cached original OS assets root for AppSync (installd, helper, SpringBoard)')
    parser.add_argument('--os-camera-v57', type=Path, default=None, help='Cached original CMCapture.framework/V57 plists directory')
    parser.add_argument('--keep-dmg', action='store_true', help='Keep downloaded OS DMG after extracting OS assets')
    args = parser.parse_args()

    device = Path(__file__).resolve().parents[1]
    unixnu = args.unixnu.expanduser().resolve()
    apple_trust = args.apple_trust.expanduser().resolve()
    out_addon = args.output_addon.expanduser().resolve()
    out_trust = args.output_trust.expanduser().resolve()
    if not apple_trust.is_file():
        raise SystemExit(f'Apple trust bundle missing: {apple_trust}')

    # Load UniXNU's build-boot-runtime.py so build_plugin() and addon_hashes() stay identical.
    runtime_script = unixnu / 'scripts/build-boot-runtime.py'
    spec = importlib.util.spec_from_file_location('unixnu_build_boot_runtime', runtime_script)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    out_addon.parent.mkdir(parents=True, exist_ok=True)
    out_trust.parent.mkdir(parents=True, exist_ok=True)

    # Upstream AdrenoMetal@85832c3 has two iPadOS/macOS assumptions that need adaptation for fuxi V57AP:
    # 1. NativeBridgeMetalFrontend.mm:2606 uses MTLBarrierScopeRenderTargets (1<<2, API_UNAVAILABLE(ios));
    #    substitute the equivalent typed bitmask when compiling for iOS.
    # 2. NativeAdrenoMetalPlugin.mm:520-561 hardcodes J820AP (iPadOS 27) QuartzCore addresses relative to
    #    CARenderServerStart (0x1846dce88) and writes directly into __DATA_DIRTY; on V57AP (iPhone 17)
    #    those offsets miss and can corrupt/crash backboardd, while the preceding setenv() calls already
    #    configure CA_DISPLAY_EDR_HEADROOM / CA_FP16_MIN_HEADROOM / CA_ALLOW_EDR_MIRRORING safely.
    frontend = unixnu / 'drivers/AdrenoMetal/NativeBridgeMetalFrontend.mm'
    plugin_mm = unixnu / 'drivers/AdrenoMetal/NativeAdrenoMetalPlugin.mm'
    bridge_script = unixnu / 'scripts/build-adreno-metal-bridge.py'
    m2v_align_patch = device / 'patches/metal2vulkan-4b-buffer-alignment.patch'
    restores = []
    m2v_patched = False
    try:
        if args.target in ('ios', 'ios27'):
            if not m2v_align_patch.is_file():
                raise SystemExit(f'fuxi gpu addon: missing patch {m2v_align_patch}')
            if bridge_script.is_file():
                btext = bridge_script.read_text()
                b_old = "    '0096-consumer-worker-start.patch',\n]]"
                b_new = (
                    "    '0096-consumer-worker-start.patch',\n"
                    f"]] + [Path({str(m2v_align_patch)!r})]"
                )
                if b_old not in btext:
                    raise SystemExit('fuxi gpu addon: build-adreno-metal-bridge.py PATCHES anchor not found')
                restores.append((bridge_script, btext))
                bridge_script.write_text(btext.replace(b_old, b_new, 1))
                m2v_patched = True
            if frontend.is_file():
                text = frontend.read_text()
                updated = text
                old = 'if(scope&~(MTLBarrierScopeBuffers|MTLBarrierScopeTextures|MTLBarrierScopeRenderTargets))'
                new = 'if(scope&~(MTLBarrierScopeBuffers|MTLBarrierScopeTextures|(MTLBarrierScope)(1UL<<2)))'
                if old in updated:
                    updated = updated.replace(old, new, 1)
                # Apple <Metal/MTLLibrary.h> declares MTLFunctionConstant.required without getter=isRequired;
                # Weather (com.apple.weather) and Metal shader introspection invoke -[MTLFunctionConstant required].
                old_fc = (
                    '@property(nonatomic,getter=isRequired) BOOL required;\n'
                    '@end\n'
                    '@implementation NBFunctionConstant\n'
                    '@end'
                )
                new_fc = (
                    '@property(nonatomic) BOOL required;\n'
                    '@end\n'
                    '@implementation NBFunctionConstant\n'
                    '-(BOOL)isRequired {return _required;}\n'
                    '@end'
                )
                if old_fc in updated:
                    updated = updated.replace(old_fc, new_fc, 1)
                # CoreImage +[CIKernel kernelWithString:fromMetalLibraryData:] (used by PortraitFilters in
                # cameracaptured PrewarmThreadSafeSBPs) calls [[fn returnType] dataType] on stub NBFunction
                # objects that lack AIR reflection metadata. NBObject's fallback returns nil -> dataType 0
                # (MTLDataTypeNone), which CoreImage treats as a valid 0-arg reflection and then traps with
                # brk #1 in CIKernelReflection::consolidate against the 2-arg CIKL reflection. Returning an
                # invalid MTLDataType (0xffff) causes CIKernelReflection::parse to return false cleanly so
                # CoreImage falls back to the CIKL string reflection without crashing.
                old_fn_end = (
                    '- (MTLPatchType)patchType {return _handle?(MTLPatchType)nmb_function_patch_type(_handle):MTLPatchTypeNone;}\n'
                    '- (NSInteger)patchControlPointCount {return _handle?(NSInteger)nmb_function_patch_control_point_count(_handle):0;}\n'
                    '@end'
                )
                new_fn_end = (
                    '- (MTLPatchType)patchType {return _handle?(MTLPatchType)nmb_function_patch_type(_handle):MTLPatchTypeNone;}\n'
                    '- (NSInteger)patchControlPointCount {return _handle?(NSInteger)nmb_function_patch_control_point_count(_handle):0;}\n'
                    '- (id)returnType {\n'
                    ' static id unknown;\n'
                    ' static dispatch_once_t once;\n'
                    ' dispatch_once(&once,^{unknown=[NSClassFromString(@"NBFunctionUnknownReturnType") new];});\n'
                    ' return unknown;\n'
                    '}\n'
                    '@end\n'
                    '@interface NBFunctionUnknownReturnType : MTLType\n'
                    '@end\n'
                    '@implementation NBFunctionUnknownReturnType\n'
                    '- (MTLDataType)dataType {return (MTLDataType)0xffff;}\n'
                    '@end'
                )
                if old_fn_end in updated:
                    updated = updated.replace(old_fn_end, new_fn_end, 1)
                # Map Apple-proprietary XR10 extended-range pixel formats (BGRA10_XR=552..BGR10_XR_sRGB=555)
                # to MTLPixelFormatRGBA16Float (115) ONLY for Weather processes on standalone textures and
                # render pipelines to match the downgraded CAMetalLayer drawable format.
                # Scoping strictly to Weather avoids unintended XR10 format rewrites in SpringBoard,
                # Lock Screen Poster extensions (Liquid Glass), Maps, and backboardd IOSurfaces.
                old_rs_helper = 'static bool isRenderServer() {return nativeIsRenderServer();}'
                new_rs_helper = (
                    'static bool isRenderServer() {return nativeIsRenderServer();}\n'
                    'static bool fuxiNeedsXr10Remap() {\n'
                    ' static const bool needed = []() {\n'
                    '  const char *p = getprogname();\n'
                    '  return p && (strstr(p, "Weather") != nullptr || strstr(p, "weather") != nullptr);\n'
                    ' }();\n'
                    ' return needed;\n'
                    '}'
                )
                if old_rs_helper in updated:
                    updated = updated.replace(old_rs_helper, new_rs_helper, 1)
                else:
                    raise SystemExit('fuxi gpu addon: NativeBridgeMetalFrontend isRenderServer anchor not found')
                old_tex_new = (
                    '- (id<MTLTexture>)newTextureWithDescriptor:(MTLTextureDescriptor *)d {\n'
                    ' NmbTextureDescriptor descriptor;if(!textureDescriptor(d,&descriptor))return nil;'
                )
                new_tex_new = (
                    '- (id<MTLTexture>)newTextureWithDescriptor:(MTLTextureDescriptor *)d {\n'
                    ' NmbTextureDescriptor descriptor;if(!textureDescriptor(d,&descriptor))return nil;\n'
                    ' if(fuxiNeedsXr10Remap() && descriptor.format>=552 && descriptor.format<=555)descriptor.format=MTLPixelFormatRGBA16Float;\n'
                    ' if((descriptor.type==MTLTextureType2D || descriptor.type==MTLTextureType2DArray) &&\n'
                    '    (descriptor.format==MTLPixelFormatRGBA8Unorm || descriptor.format==MTLPixelFormatRGBA8Unorm_sRGB ||\n'
                    '     descriptor.format==MTLPixelFormatBGRA8Unorm || descriptor.format==MTLPixelFormatBGRA8Unorm_sRGB ||\n'
                    '     descriptor.format==MTLPixelFormatRGBA16Float) &&\n'
                    '    descriptor.usage!=0 && !(descriptor.usage & MTLTextureUsageRenderTarget) &&\n'
                    '    !(descriptor.usage & ~(MTLTextureUsageShaderRead | MTLTextureUsagePixelFormatView))) {\n'
                    '  descriptor.usage |= MTLTextureUsageRenderTarget;\n'
                    ' }'
                )
                if old_tex_new in updated:
                    updated = updated.replace(old_tex_new, new_tex_new, 1)
                old_tex_buf = (
                    'static NBTexture *textureOnBuffer(NBBuffer *buffer,MTLTextureDescriptor *d,NSUInteger offset,NSUInteger row,bool surface) {\n'
                    ' NmbTextureDescriptor descriptor;if(!buffer || !textureDescriptor(d,&descriptor))return nil;'
                )
                new_tex_buf = (
                    'static NBTexture *textureOnBuffer(NBBuffer *buffer,MTLTextureDescriptor *d,NSUInteger offset,NSUInteger row,bool surface) {\n'
                    ' NmbTextureDescriptor descriptor;if(!buffer || !textureDescriptor(d,&descriptor))return nil;\n'
                    ' if(surface && (descriptor.type==MTLTextureType2D || descriptor.type==MTLTextureType2DArray) &&\n'
                    '    (descriptor.format==MTLPixelFormatRGBA8Unorm || descriptor.format==MTLPixelFormatRGBA8Unorm_sRGB ||\n'
                    '     descriptor.format==MTLPixelFormatBGRA8Unorm || descriptor.format==MTLPixelFormatBGRA8Unorm_sRGB ||\n'
                    '     descriptor.format==MTLPixelFormatRGBA16Float) &&\n'
                    '    descriptor.usage!=0 && !(descriptor.usage & MTLTextureUsageRenderTarget) &&\n'
                    '    !(descriptor.usage & ~(MTLTextureUsageShaderRead | MTLTextureUsagePixelFormatView))) {\n'
                    '  descriptor.usage |= MTLTextureUsageRenderTarget;\n'
                    ' }'
                )
                if old_tex_buf in updated:
                    updated = updated.replace(old_tex_buf, new_tex_buf, 1)
                else:
                    raise SystemExit('fuxi gpu addon: NativeBridgeMetalFrontend textureOnBuffer anchor not found')
                old_rp_col = '  p->colors[i]={(uint64_t)a.pixelFormat,(uint64_t)a.writeMask,'
                new_rp_col = (
                    '  uint64_t fuxiPf=(uint64_t)a.pixelFormat;\n'
                    '  if(fuxiNeedsXr10Remap() && fuxiPf>=552 && fuxiPf<=555)fuxiPf=MTLPixelFormatRGBA16Float;\n'
                    '  p->colors[i]={fuxiPf,(uint64_t)a.writeMask,'
                )
                if old_rp_col in updated:
                    updated = updated.replace(old_rp_col, new_rp_col, 1)
                # Fix permanent MTLCommandQueue FIFO deadlock in backboardd when a command buffer is
                # enqueued (QuartzCore calls [cb enqueue] on every CB) and then refused locally
                # (self.encodeFailure != nil). metal2vulkan-runtime::WorkState::enqueue() pushes a strong
                # Arc<CbInner> with pending=None into fifo.entries, and CommandBuffer has no Drop impl to
                # unqueue it; when -[NBCommandBuffer submit] skips nmb_command_buffer_commit() and calls
                # nmb_command_buffer_release(), the uncommitted entry stays at the FIFO head forever and
                # permanently wedges every subsequent waitUntilScheduled() on that queue.
                # Keeping enqueue state in ObjC (while still running encodeDrain()) lets WorkState::commit()
                # push only valid committed CBs atomically, and ensures refused/abandoned CBs drop cleanly.
                old_cb_props = '@property(atomic) BOOL committed,failedLocally;'
                new_cb_props = '@property(atomic) BOOL committed,failedLocally,fuxiEnqueued;'
                if old_cb_props in updated:
                    updated = updated.replace(old_cb_props, new_cb_props, 1)
                old_cb_refuse = (
                    '- (void)refuse:(NSString *)what {\n'
                    ' if(!self.encodeFailure){self.encodeFailure=what;NBLOG(@"native-metal: command buffer refused: %@",what);}'
                )
                new_cb_refuse = (
                    '- (void)refuse:(NSString *)what {\n'
                    ' if(!self.encodeFailure){\n'
                    '  self.encodeFailure=what;\n'
                    '  NBLOG(@"native-metal: command buffer refused: %@",what);\n'
                    '  static std::atomic<uint32_t> fuxiRefuseCount{0};\n'
                    '  const uint32_t n=fuxiRefuseCount.fetch_add(1,std::memory_order_relaxed)+1;\n'
                    '  if(n<=16 || (n%64)==0)os_log_error(OS_LOG_DEFAULT,"[fuxi-metal-refuse] %s #%u: %{public}s",getprogname(),n,what.UTF8String?:"?");\n'
                    ' }'
                )
                if old_cb_refuse in updated:
                    updated = updated.replace(old_cb_refuse, new_cb_refuse, 1)
                old_cb_status = (
                    '- (MTLCommandBufferStatus)status {\n'
                    ' if(self.failedLocally)return MTLCommandBufferStatusError;'
                )
                new_cb_status = (
                    '- (MTLCommandBufferStatus)status {\n'
                    ' if(self.failedLocally)return MTLCommandBufferStatusError;\n'
                    ' if(!self.committed && self.fuxiEnqueued)return MTLCommandBufferStatusEnqueued;'
                )
                if old_cb_status in updated:
                    updated = updated.replace(old_cb_status, new_cb_status, 1)
                old_cb_enqueue = (
                    '- (void)enqueue {\n'
                    ' if(self.committed){[self refuse:@"enqueue after commit"];return;}\n'
                    ' encodeDrain();\n'
                    ' if(!nmb_command_buffer_enqueue(_handle))[self refuse:[@"enqueue: " stringByAppendingString:lastError()]];\n'
                    '}'
                )
                new_cb_enqueue = (
                    '- (void)enqueue {\n'
                    ' if(self.committed){[self refuse:@"enqueue after commit"];return;}\n'
                    ' encodeDrain();\n'
                    ' self.fuxiEnqueued=YES;\n'
                    '}'
                )
                if old_cb_enqueue in updated:
                    updated = updated.replace(old_cb_enqueue, new_cb_enqueue, 1)
                # ImageIO's -[HDRMetalContext init] triggers dlopen(NativeAdrenoMetalPlugin) via
                # MTLCreateSystemDefaultDevice() while the first init call is already on the stack,
                # so swizzling -[HDRMetalContext init] inside our plugin constructor is too late for
                # that first call. Immediately afterward, -[HDRMetalContext init] loads ImageIO's
                # archive.metallib via newBinaryArchiveWithDescriptor:error: (and/or newLibraryWithFile:).
                # AdrenoMetal lacks MTLArgumentEncoder (causing constantDataAtIndex:3 -> NULL ->
                # SIGSEGV far=0x20 at ImageIO+0x107650 in Files/Photos). Rejecting ImageIO.framework's
                # binary archive / metallib here makes even the very first -[HDRMetalContext init]
                # return nil cleanly and fall back to ImageIO's built-in SIMD CPU converter.
                old_lib_file = (
                    '- (id<MTLLibrary>)newLibraryWithFile:(NSString *)path error:(NSError **)error {\n'
                    ' NSData *bytes=path?[NSData dataWithContentsOfFile:path options:NSDataReadingMappedIfSafe error:error]:nil;'
                )
                new_lib_file = (
                    '- (id<MTLLibrary>)newLibraryWithFile:(NSString *)path error:(NSError **)error {\n'
                    ' if(path && [path containsString:@"/ImageIO.framework/"]){if(error)*error=nbError(@"ImageIO HDR Metal disabled on AdrenoMetal");return nil;}\n'
                    ' NSData *bytes=path?[NSData dataWithContentsOfFile:path options:NSDataReadingMappedIfSafe error:error]:nil;'
                )
                if old_lib_file in updated:
                    updated = updated.replace(old_lib_file, new_lib_file, 1)
                old_bin_arch = (
                    '- (id<MTLBinaryArchive>)newBinaryArchiveWithDescriptor:(MTLBinaryArchiveDescriptor *)d error:(NSError **)error {\n'
                    ' if(d.url && !d.url.isFileURL){if(error)*error=nbError(@"a file URL is required");return nil;}'
                )
                new_bin_arch = (
                    '- (id<MTLBinaryArchive>)newBinaryArchiveWithDescriptor:(MTLBinaryArchiveDescriptor *)d error:(NSError **)error {\n'
                    ' if(d.url && !d.url.isFileURL){if(error)*error=nbError(@"a file URL is required");return nil;}\n'
                    ' if(d.url && d.url.path && [d.url.path containsString:@"/ImageIO.framework/"]){if(error)*error=nbError(@"ImageIO HDR Metal disabled on AdrenoMetal");return nil;}'
                )
                if old_bin_arch in updated:
                    updated = updated.replace(old_bin_arch, new_bin_arch, 1)
                # Camera: CMImaging -[FigMetalContext initRangeVertex] (24A446 0x1d42eab74) calls
                # [device newBufferWithBytes:<stack verts> length:0x20 options:0]. The bridge copied the caller's bytes with
                # mach_vm_read_overwrite(mach_task_self) (NativeMetalHostMapping.rs copy_readable), a task-port kobject RPC that
                # cameracaptured's sandbox kobject filter refuses, so every FigMetalContext came back without _fullRangeVertexBuf
                # (FigMetalContext.m:408 -> BWSmartStyleLearningNode.m:450 -12786 -> graph build failure). Metal itself memcpy's the
                # caller's bytes: do the same for CPU-visible (Shared) buffers and keep the runtime's checked copy for the rest.
                old_nbwb = (
                    '- (id<MTLBuffer>)newBufferWithBytes:(const void *)bytes length:(NSUInteger)length options:(MTLResourceOptions)options {\n'
                    ' if(!bytes)return nil;\n'
                    ' NmbBuffer *handle=nmb_buffer_new(gDevice,length,options,bytes);\n'
                )
                new_nbwb = (
                    '- (id<MTLBuffer>)newBufferWithBytes:(const void *)bytes length:(NSUInteger)length options:(MTLResourceOptions)options {\n'
                    ' if(!bytes)return nil;\n'
                    ' if(length && (options&MTLResourceStorageModeMask)==MTLResourceStorageModeShared) {\n'
                    '  NmbBuffer *fuxiHandle=nmb_buffer_new(gDevice,length,options,nullptr);\n'
                    '  void *fuxiDst=fuxiHandle?nmb_buffer_contents(fuxiHandle):nullptr;\n'
                    '  if(fuxiDst && nmb_buffer_length(fuxiHandle)>=length) {\n'
                    '   memcpy(fuxiDst,bytes,length);\n'
                    '   NBBuffer *buffer=[NBBuffer new];buffer.handle=fuxiHandle;buffer.options=options;return (id<MTLBuffer>)buffer;\n'
                    '  }\n'
                    '  if(fuxiHandle)nmb_buffer_release(fuxiHandle);\n'
                    ' }\n'
                    ' NmbBuffer *handle=nmb_buffer_new(gDevice,length,options,bytes);\n'
                )
                if old_nbwb in updated:
                    updated = updated.replace(old_nbwb, new_nbwb, 1)
                else:
                    raise SystemExit('fuxi gpu addon: NativeBridgeMetalFrontend newBufferWithBytes anchor not found')
                if updated != text:
                    restores.append((frontend, text))
                    frontend.write_text(updated)
            if plugin_mm.is_file():
                text = plugin_mm.read_text()
                old_qc = (
                    '#if !TARGET_OS_OSX\n'
                    '        // The stored option values and the framebuffer branch are addresses of iPadOS 27\'s QuartzCore (24A446).'
                )
                new_qc = (
                    '#if !TARGET_OS_OSX\n'
                    '        if (!strcmp(getprogname(), "backboardd") && bootArgSet("fb-bgra=1")) {\n'
                    '            if (void *caStart = dlsym(RTLD_DEFAULT, "CARenderServerStart"))\n'
                    '                gpu->mark(patchFuxiFramebufferBranch(*gpu, caStart));\n'
                    '        }\n'
                    '#endif\n'
                    '#if 0 // Disabled J820AP hardcoded QuartzCore addresses on fuxi V57AP\n'
                    '        // The stored option values and the framebuffer branch are addresses of iPadOS 27\'s QuartzCore (24A446).'
                )
                adapted = adapt_fuxi_plugin(text.replace(old_qc, new_qc, 1))
                restores.append((plugin_mm, text))
                plugin_mm.write_text(adapted)

        plugin = mod.build_plugin(args.target)
    finally:
        for path, original in restores:
            path.write_text(original)
        if m2v_patched:
            m2v_cache = unixnu / '.cache/gpu-reference/metal2vulkan'
            if (m2v_cache / '.git').exists():
                subprocess.run(
                    ['git', '-C', str(m2v_cache), 'checkout', '--', 'crates/metal2vulkan/src/memory/plan.rs'],
                    check=False,
                )
    wifi_report = None
    wifi_cache_report = None
    audio_report = None
    bluetooth_report = None
    appsync_report = None
    appleid_report = None
    camera_report = None
    baseband_report = None
    system_bundles = ()
    system_executables = {}
    with tempfile.TemporaryDirectory(prefix='fuxi-gpu-addon-', dir=out_addon.parent) as td:
        work = Path(td)
        need_launchd = args.target != 'macos27' and (args.wifi or args.bluetooth or args.camera)
        need_bt_audio = args.target != 'macos27' and args.audio
        need_appsync = args.target != 'macos27' and args.appsync
        need_camera_v57 = args.target != 'macos27' and args.camera
        plist_path = ((args.os_launchd_plist.expanduser().resolve() if args.os_launchd_plist else (work / 'os-launchd.plist'))
                      if need_launchd else None)
        bluetoothd_path = ((args.os_bluetoothd.expanduser().resolve() if args.os_bluetoothd else (work / 'os-bluetoothd'))
                           if args.bluetooth else None)
        bt_audio_path = ((args.os_bt_audio_plugin.expanduser().resolve() if args.os_bt_audio_plugin else (work / 'BTAudioHALPlugin.driver'))
                         if need_bt_audio else None)
        appsync_os_root = ((args.os_appsync_root.expanduser().resolve() if args.os_appsync_root else (work / 'os-appsync'))
                           if need_appsync else None)
        camera_v57_path = ((args.os_camera_v57.expanduser().resolve() if args.os_camera_v57 else (work / 'os-camera-v57'))
                           if need_camera_v57 else None)
        if need_launchd or args.bluetooth or need_bt_audio or need_appsync or need_camera_v57:
            ensure_os_assets(unixnu, device, args.os, plist_path, bluetoothd_path, bt_audio_path, appsync_os_root, camera_v57_path, args.keep_dmg, mod, work)

        candidate_addon = work / 'gpuaddon.bin'
        subprocess.run(
            [sys.executable, str(unixnu / 'scripts/make-gpu-addon.py'), '--publish', '--no-daemon', str(candidate_addon)],
            cwd=unixnu,
            env=dict(os.environ, ADRENO_PLUGIN_DIR=str(plugin)),
            check=True,
        )
        if args.audio:
            audio_dir = work / 'audio'
            subprocess.run(
                [sys.executable, str(device / 'scripts/build-audio-hal.py'), str(audio_dir), args.target],
                cwd=device,
                check=True,
            )
            audio_report = json.loads((audio_dir / 'report.json').read_text())
            audio_prefix = 'Library/Audio/Plug-Ins/HAL/ShengAudio.driver' if args.target == 'macos27' else 'audio/ShengAudio.driver'
            audio_bundles = [audio_prefix, str(audio_dir / 'ShengAudio.driver')]
            if bt_audio_path is not None:
                audio_bundles += ['audio/BTAudioHALPlugin.driver', str(bt_audio_path)]
                system_bundles = ('BTAudioHALPlugin.driver',)
            audio_addon = work / 'gpuaddon-audio.bin'
            subprocess.run(
                [sys.executable, str(unixnu / 'scripts/addon-add-dir.py'),
                 str(candidate_addon), str(audio_addon), *audio_bundles],
                cwd=unixnu,
                check=True,
            )
            candidate_addon = audio_addon
        if args.camera and args.target != 'macos27':
            camera_dir = work / 'camera'
            subprocess.run(
                [sys.executable, str(device / 'scripts/build-camera-hal.py'), str(camera_dir), args.target],
                cwd=device,
                check=True,
            )
            camera_report = json.loads((camera_dir / 'report.json').read_text())
            camera_dirs = []
            for prefix, relative in camera_report.get('directories', {}).items():
                camera_dirs += [prefix, str(camera_dir / relative)]
            if camera_v57_path is not None:
                v57_sanitized = camera_dir / 'v57'
                subprocess.run(
                    [sys.executable, str(device / 'scripts/sanitize-camera-v57.py'),
                     '--source', str(camera_v57_path), '--output', str(v57_sanitized)],
                    cwd=device,
                    check=True,
                )
                camera_dirs += ['camera-v57', str(v57_sanitized)]
            if camera_dirs:
                camera_addon = work / 'gpuaddon-camera.bin'
                subprocess.run(
                    [sys.executable, str(unixnu / 'scripts/addon-add-dir.py'),
                     str(candidate_addon), str(camera_addon), *camera_dirs],
                    cwd=unixnu,
                    check=True,
                )
                candidate_addon = camera_addon
        if args.baseband:
            # Mav25 plist-only staging (yigezhong011-ops): Fake Boot never downloads Sahara firmware,
            # ABM only needs Baseband/Mav25/{Info,Options}.plist (~4 KiB) bind-mounted by
            # fuxi-baseband-fw-mount.patch from /private/var/ngpu/baseband-fw/standalone.
            # Apple plists are never committed: --baseband-dir (scripts/fetch-mav25-plist.py
            # extracts them from the official IPSW at build time) or the legacy
            # FUXI_MAV25_PLIST_B64 secret (tar.gz of the standalone tree). Absent is a hard
            # failure: a modem build without the plists silently never registers.
            import base64, io, tarfile
            bb_dir = work / 'baseband-fw' / 'standalone'
            # Resolve to absolute: addon-add-dir.py runs with cwd=unixnu, so a
            # relative --baseband-dir (e.g. .cache/mav25-standalone) would
            # resolve under UniXNU instead of this repo and not be found.
            src_dir = args.baseband_dir.resolve() if args.baseband_dir is not None else None
            blob = os.environ.get('FUXI_MAV25_PLIST_B64', '').strip()
            if src_dir is None and blob:
                bb_dir.mkdir(parents=True, exist_ok=True)
                with tarfile.open(fileobj=io.BytesIO(base64.b64decode(blob)), mode='r:gz') as tf:
                    tf.extractall(bb_dir, filter='data')
                src_dir = bb_dir
            plist = (src_dir / 'Baseband' / 'Mav25' / 'Info.plist') if src_dir else None
            if plist is not None and plist.is_file():
                bb_addon = work / 'gpuaddon-baseband.bin'
                subprocess.run(
                    [sys.executable, str(unixnu / 'scripts/addon-add-dir.py'),
                     str(candidate_addon), str(bb_addon),
                     'baseband-fw/standalone', str(src_dir)],
                    cwd=unixnu, check=True)
                candidate_addon = bb_addon
                baseband_report = {'plist': 'baseband-fw/standalone/Baseband/Mav25/Info.plist',
                                   'bytes': plist.stat().st_size,
                                   'sha256': hashlib.sha256(plist.read_bytes()).hexdigest()}
            else:
                raise SystemExit('--baseband set but no Mav25 Info.plist: run '
                                 'scripts/fetch-mav25-plist.py <dir> and pass --baseband-dir <dir> '
                                 '(or set the legacy FUXI_MAV25_PLIST_B64 secret)')
        if args.bluetooth:
            bt_dir = work / 'bluetooth'
            subprocess.run(
                [sys.executable, str(device / 'scripts/build-bluetooth-userspace.py'),
                 str(bt_dir), args.target, '--unixnu', str(unixnu), '--bluetoothd', str(bluetoothd_path)],
                cwd=device,
                check=True,
            )
            bluetooth_report = json.loads((bt_dir / 'report.json').read_text())
            bt_dirs = []
            for prefix, relative in bluetooth_report['directories'].items():
                bt_dirs += [prefix, str(bt_dir / relative)]
            bt_addon = work / 'gpuaddon-bluetooth.bin'
            subprocess.run(
                [sys.executable, str(unixnu / 'scripts/addon-add-dir.py'),
                 str(candidate_addon), str(bt_addon), *bt_dirs],
                cwd=unixnu,
                check=True,
            )
            candidate_addon = bt_addon
        bt_job_overrides = bluetooth_report.get('launchd_job_overrides') if bluetooth_report else None
        appleid_daemons_dir = None
        if args.appleid and args.target != 'macos27':
            appleid_dir = work / 'appleid'
            appleid_cmd = [
                sys.executable, str(device / 'scripts/build-appleid-userspace.py'),
                str(appleid_dir), args.target,
            ]
            if args.absinthe_relay:
                appleid_cmd += ['--absinthe-relay', args.absinthe_relay]
            if args.anisetted_bin is not None:
                appleid_cmd += ['--anisetted-bin', str(args.anisetted_bin)]
            if args.sapd_bin is not None:
                appleid_cmd += ['--sapd-bin', str(args.sapd_bin)]
            if args.fp_engines_dir is not None:
                appleid_cmd += ['--fp-engines-dir', str(args.fp_engines_dir)]
            subprocess.run(appleid_cmd, cwd=device, check=True)
            appleid_report = json.loads((appleid_dir / 'report.json').read_text())
            appleid_dirs = []
            for prefix, relative in appleid_report.get('directories', {}).items():
                appleid_dirs += [prefix, str(appleid_dir / relative)]
            if appleid_dirs:
                appleid_addon = work / 'gpuaddon-appleid.bin'
                subprocess.run(
                    [sys.executable, str(unixnu / 'scripts/addon-add-dir.py'),
                     str(candidate_addon), str(appleid_addon), *appleid_dirs],
                    cwd=unixnu,
                    check=True,
                )
                candidate_addon = appleid_addon
            if (appleid_dir / 'daemons').is_dir():
                appleid_daemons_dir = appleid_dir / 'daemons'
        if args.wifi:
            wifi_dir = work / 'wifi'
            subprocess.run(
                [sys.executable, str(device / 'scripts/build-wifi-userspace.py'),
                 str(wifi_dir), args.target, '--unixnu', str(unixnu)],
                cwd=device,
                check=True,
            )
            wifi_report = json.loads((wifi_dir / 'report.json').read_text())
            if appleid_daemons_dir is not None:
                for plist_file in sorted(appleid_daemons_dir.glob('*.plist')):
                    shutil.copy2(plist_file, wifi_dir / 'daemons' / plist_file.name)
            extra = []
            if wifi_report.get('firmware_prefix'):
                extra += [wifi_report['firmware_prefix'], str(wifi_dir / 'firmware')]
            if args.target != 'macos27':
                # CoreImage inside cameracaptured (PrewarmThreadSafeSBPs -> PortraitFilters / CCPortrait)
                # compiles CIKL fallback kernels on CI::MetalContext (CoreImage+0x1a82c SIGSEGV) and
                # prewarms CCPortrait SDOF (UniLibrary.m assert self.coreImageLibrary when CI Metal is
                # disabled). Setting both CI_ENABLE_METAL_GPU=0 and CI_SKIP_PREWARMING_SDOF_RENDERING=1
                # on com.apple.cameracaptured skips both while keeping Metal enabled for Camera.app/backboardd.
                launchd_job_env = (
                    {'com.apple.cameracaptured': {
                        'CI_ENABLE_METAL_GPU': '0',
                        'CI_SKIP_PREWARMING_SDOF_RENDERING': '1',
                    }}
                    if args.camera else None
                )
                wifi_cache_report = mod.merge_launchd_cache(
                    plist_path, wifi_dir / 'daemons', wifi_dir / 'xpc/launchd.plist',
                    launchd_job_env, bt_job_overrides,
                )
                wifi_cache_report.update(mod.sign_launchd_cache(wifi_dir / 'xpc/launchd.plist'))
                extra += ['xpc', str(wifi_dir / 'xpc')]
            combined_addon = work / 'gpuaddon-wifi.bin'
            bin_prefix = 'bin' if args.target == 'macos27' else 'wifi-bin'
            wifi_lib = ['lib', str(wifi_dir / 'lib')] if (wifi_dir / 'lib').is_dir() else []
            subprocess.run(
                [sys.executable, str(unixnu / 'scripts/addon-add-dir.py'),
                 str(candidate_addon), str(combined_addon),
                 bin_prefix, str(wifi_dir / 'bin'),
                 'etc/wifi', str(wifi_dir / 'etc/wifi'),
                 wifi_report.get('daemons_prefix', 'daemons'), str(wifi_dir / 'daemons'),
                 *extra, *wifi_lib],
                cwd=unixnu,
                check=True,
            )
            candidate_addon = combined_addon
        elif args.target != 'macos27' and (bt_job_overrides or args.camera):
            empty_daemons = work / 'empty-daemons'
            empty_daemons.mkdir(exist_ok=True)
            bt_xpc = work / 'bt-xpc/launchd.plist'
            launchd_job_env = (
                {'com.apple.cameracaptured': {
                    'CI_ENABLE_METAL_GPU': '0',
                    'CI_SKIP_PREWARMING_SDOF_RENDERING': '1',
                }}
                if args.camera else None
            )
            wifi_cache_report = mod.merge_launchd_cache(plist_path, empty_daemons, bt_xpc, launchd_job_env, bt_job_overrides)
            wifi_cache_report.update(mod.sign_launchd_cache(bt_xpc))
            bt_cache_addon = work / 'gpuaddon-bt-cache.bin'
            subprocess.run(
                [sys.executable, str(unixnu / 'scripts/addon-add-dir.py'),
                 str(candidate_addon), str(bt_cache_addon), 'xpc', str(bt_xpc.parent)],
                cwd=unixnu,
                check=True,
            )
            candidate_addon = bt_cache_addon
        if need_appsync:
            appsync_dir = work / 'appsync'
            subprocess.run(
                [sys.executable, str(device / 'scripts/build-appsync.py'),
                 '--unixnu', str(unixnu), '--os-root', str(appsync_os_root), '--output', str(appsync_dir)],
                cwd=device,
                check=True,
            )
            appsync_report = json.loads((appsync_dir / 'report.json').read_text())
            appsync_dirs = []
            for prefix, relative in appsync_report['directories'].items():
                appsync_dirs += [prefix, str(appsync_dir / relative)]
            appsync_addon = work / 'gpuaddon-appsync.bin'
            subprocess.run(
                [sys.executable, str(unixnu / 'scripts/addon-add-dir.py'),
                 str(candidate_addon), str(appsync_addon), *appsync_dirs],
                cwd=unixnu,
                check=True,
            )
            system_executables.update(appsync_report.get('system_executables', {}))
            candidate_addon = appsync_addon
        if args.sensors_pack is not None:
            if not args.sensors_pack.is_file():
                raise SystemExit(f'Missing sensors pack: {args.sensors_pack}')
            sensors_dir = work / 'sensors'
            sensors_dir.mkdir(exist_ok=True)
            shutil.copy2(args.sensors_pack, sensors_dir / 'pack.bin')
            sensors_addon = work / 'gpuaddon-sensors.bin'
            subprocess.run(
                [sys.executable, str(unixnu / 'scripts/addon-add-dir.py'),
                 str(candidate_addon), str(sensors_addon), 'sensors', str(sensors_dir)],
                cwd=unixnu,
                check=True,
            )
            candidate_addon = sensors_addon
        hashes = mod.addon_hashes(
            candidate_addon, work / 'addon',
            system_bundles=system_bundles,
            system_executables=system_executables or None,
        )
        if not hashes:
            raise SystemExit('No verified executable CDHashes extracted from GPU addon')
        candidate_trust = work / 'owner-trust.bundle'
        subprocess.run(
            [sys.executable, str(unixnu / 'scripts/trust-append-module.py'), str(apple_trust), str(candidate_trust), *hashes],
            cwd=unixnu,
            check=True,
        )
        candidate_addon.replace(out_addon)
        candidate_trust.replace(out_trust)

    report = {
        'target': args.target,
        'plugin_dir': str(plugin),
        'gpu_addon': str(out_addon),
        'gpu_addon_bytes': out_addon.stat().st_size,
        'owner_trust': str(out_trust),
        'cdhashes': hashes,
    }
    if wifi_report is not None:
        report['wifi'] = wifi_report
    if wifi_cache_report is not None:
        report['wifi_launchd_cache'] = wifi_cache_report
    if audio_report is not None:
        report['audio_hal'] = audio_report
    if bluetooth_report is not None:
        report['bluetooth'] = bluetooth_report
    if appsync_report is not None:
        report['appsync'] = appsync_report
    if appleid_report is not None:
        report['appleid'] = appleid_report
    if camera_report is not None:
        report['camera_hal'] = camera_report
    if baseband_report is not None:
        report['baseband_firmware'] = baseband_report
    out_addon.with_suffix('.json').write_text(json.dumps(report, indent=2) + '\n')
    print(f'PASS: fuxi GPU+WiFi+Audio+BT+AppSync addon ({out_addon.stat().st_size} bytes) + owner trust ({len(hashes)} CDHashes)')


if __name__ == '__main__':
    main()

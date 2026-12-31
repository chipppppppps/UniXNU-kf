// SPDX-License-Identifier: MIT
// FuxiUicache.m: iOS 27 LaunchServices app registrar for /var/jb/Applications/*.app (modeled after ios-hyper installerd.m).
#import <Foundation/Foundation.h>
#include <dlfcn.h>
#include <fts.h>
#include <mach-o/loader.h>
#include <mach-o/fat.h>
#include <objc/message.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

@interface NSObject (FuxiUicacheSPI)
+ (id)defaultWorkspace;
+ (id)containerWithIdentifier:(NSString *)identifier createIfNecessary:(BOOL)create existed:(BOOL *)existed error:(NSError **)error;
- (NSURL *)url;
@end

static uint32_t rd32be(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static NSDictionary *fxExtractEntitlements(NSString *machoPath) {
    NSData *data = [NSData dataWithContentsOfFile:machoPath options:NSDataReadingMappedIfSafe error:nil];
    if (!data || data.length < 32) return @{};
    const uint8_t *base = (const uint8_t *)data.bytes;
    size_t len = data.length;
    size_t sliceOff = 0, sliceLen = len;
    uint32_t magic = *(const uint32_t *)base;
    if (magic == FAT_CIGAM || magic == FAT_MAGIC) {
        uint32_t nfat = (magic == FAT_CIGAM) ? OSSwapBigToHostInt32(((const struct fat_header *)base)->nfat_arch)
                                             : ((const struct fat_header *)base)->nfat_arch;
        for (uint32_t i = 0; i < nfat && 8 + (i + 1) * sizeof(struct fat_arch) <= len; ++i) {
            const struct fat_arch *a = (const struct fat_arch *)(base + 8 + i * sizeof(struct fat_arch));
            uint32_t off = (magic == FAT_CIGAM) ? OSSwapBigToHostInt32(a->offset) : a->offset;
            uint32_t sz = (magic == FAT_CIGAM) ? OSSwapBigToHostInt32(a->size) : a->size;
            if ((size_t)off + sz <= len) { sliceOff = off; sliceLen = sz; break; }
        }
    }
    const uint8_t *m = base + sliceOff;
    if (sliceLen < sizeof(struct mach_header_64) || *(const uint32_t *)m != MH_MAGIC_64) return @{};
    const struct mach_header_64 *mh = (const struct mach_header_64 *)m;
    const uint8_t *lc = m + sizeof(struct mach_header_64);
    for (uint32_t i = 0; i < mh->ncmds && (size_t)(lc - m) + sizeof(struct load_command) <= sliceLen; ++i) {
        const struct load_command *cmd = (const struct load_command *)lc;
        if (cmd->cmdsize < sizeof(struct load_command) || (size_t)(lc - m) + cmd->cmdsize > sliceLen) break;
        if (cmd->cmd == LC_CODE_SIGNATURE && cmd->cmdsize >= sizeof(struct linkedit_data_command)) {
            const struct linkedit_data_command *cs = (const struct linkedit_data_command *)lc;
            if ((size_t)cs->dataoff + cs->datasize <= sliceLen && cs->datasize >= 12) {
                const uint8_t *sb = m + cs->dataoff;
                if (rd32be(sb) == 0xfade0cc0u) {
                    uint32_t count = rd32be(sb + 8);
                    for (uint32_t j = 0; j < count && 12 + (j + 1) * 8 <= cs->datasize; ++j) {
                        uint32_t boff = rd32be(sb + 12 + j * 8 + 4);
                        if (boff + 8 <= cs->datasize && rd32be(sb + boff) == 0xfade7171u) {
                            uint32_t blen = rd32be(sb + boff + 4);
                            if (blen > 8 && boff + blen <= cs->datasize) {
                                NSData *xml = [NSData dataWithBytes:sb + boff + 8 length:blen - 8];
                                id plist = [NSPropertyListSerialization propertyListWithData:xml options:0 format:NULL error:nil];
                                if ([plist isKindOfClass:[NSDictionary class]]) return (NSDictionary *)plist;
                            }
                        }
                    }
                }
            }
        }
        lc += cmd->cmdsize;
    }
    return @{};
}

static NSString *fxContainerPath(NSString *clsName, NSString *bid) {
    Class c = NSClassFromString(clsName);
    if (!c || !bid.length) return nil;
    NSError *err = nil;
    BOOL existed = NO;
    id ctr = [c containerWithIdentifier:bid createIfNecessary:YES existed:&existed error:&err];
    return ctr ? [ctr url].path : nil;
}

static void fxChownTreePreservingSuid(NSString *rootPath, uid_t uid, gid_t gid) {
    char *paths[] = {(char *)rootPath.fileSystemRepresentation, NULL};
    FTS *fts = fts_open(paths, FTS_PHYSICAL | FTS_NOCHDIR, NULL);
    if (!fts) return;
    FTSENT *ent;
    while ((ent = fts_read(fts)) != NULL) {
        if (ent->fts_info == FTS_DP) continue;
        struct stat st;
        if (lstat(ent->fts_path, &st) == 0 && S_ISREG(st.st_mode) && (st.st_mode & (S_ISUID | S_ISGID))) {
            // Preserve root-owned setuid helpers (e.g. Sileo.app/giveMeRoot)
            chown(ent->fts_path, 0, 0);
            chmod(ent->fts_path, st.st_mode & 07777);
            continue;
        }
        lchown(ent->fts_path, uid, gid);
    }
    fts_close(fts);
}

static NSString *fxFindOrStageBundleContainer(NSString *srcApp, NSString *bid) {
    NSString *appsRoot = @"/private/var/containers/Bundle/Application";
    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *container = nil;
    for (NSString *entry in [fm contentsOfDirectoryAtPath:appsRoot error:nil]) {
        NSString *cand = [appsRoot stringByAppendingPathComponent:entry];
        NSDictionary *meta = [NSDictionary dictionaryWithContentsOfFile:
            [cand stringByAppendingPathComponent:@".com.apple.mobile_container_manager.metadata.plist"]];
        if ([meta[@"MCMMetadataIdentifier"] isEqualToString:bid]) {
            container = cand;
            break;
        }
    }
    NSString *appName = srcApp.lastPathComponent;
    if (!container) {
        container = [appsRoot stringByAppendingPathComponent:[NSUUID UUID].UUIDString];
    }
    NSString *destApp = [container stringByAppendingPathComponent:appName];
    if (![fm fileExistsAtPath:destApp]) {
        [fm createDirectoryAtPath:container withIntermediateDirectories:YES attributes:nil error:nil];
        NSError *err = nil;
        if (![fm copyItemAtPath:srcApp toPath:destApp error:&err]) {
            fprintf(stderr, "fuxi-uicache: copy %s -> %s failed: %s\n",
                    srcApp.UTF8String, destApp.UTF8String, err.localizedDescription.UTF8String);
            return srcApp;
        }
    }
    NSDictionary *meta = @{
        @"MCMMetadataIdentifier": bid,
        @"MCMMetadataContentClass": @1,
        @"MCMMetadataUUID": container.lastPathComponent,
        @"MCMMetadataSchemaVersion": @1,
        @"MCMMetadataVersion": @5,
    };
    [meta writeToFile:[container stringByAppendingPathComponent:@".com.apple.mobile_container_manager.metadata.plist"]
           atomically:YES];
    fxChownTreePreservingSuid(container, 33, 33);
    chmod(container.fileSystemRepresentation, 0755);
    // Ensure Sileo's giveMeRoot is root:wheel 4755
    NSString *gmr = [destApp stringByAppendingPathComponent:@"giveMeRoot"];
    if ([fm fileExistsAtPath:gmr]) {
        chown(gmr.fileSystemRepresentation, 0, 0);
        chmod(gmr.fileSystemRepresentation, 04755);
    }
    return destApp;
}

static int fxRegisterApp(NSString *srcApp) {
    NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:[srcApp stringByAppendingPathComponent:@"Info.plist"]];
    NSString *bid = info[@"CFBundleIdentifier"];
    NSString *exe = info[@"CFBundleExecutable"];
    if (![bid isKindOfClass:[NSString class]] || !bid.length) {
        fprintf(stderr, "fuxi-uicache: %s has no CFBundleIdentifier\n", srcApp.UTF8String);
        return 1;
    }

    NSString *appPath = srcApp;
    if ([srcApp hasPrefix:@"/private/var/jb/Applications/"] || [srcApp hasPrefix:@"/var/jb/Applications/"]) {
        appPath = fxFindOrStageBundleContainer(srcApp, bid);
    }

    NSDictionary *ent = [exe isKindOfClass:[NSString class]] ? fxExtractEntitlements([appPath stringByAppendingPathComponent:exe]) : @{};
    BOOL noCtr = [ent[@"com.apple.private.security.no-container"] boolValue] ||
                 [ent[@"com.apple.private.security.no-sandbox"] boolValue] ||
                 ([ent[@"com.apple.private.security.container-required"] isKindOfClass:[NSNumber class]] &&
                  ![ent[@"com.apple.private.security.container-required"] boolValue]);
    BOOL contained = !noCtr;

    NSMutableDictionary *d = [NSMutableDictionary dictionary];
    d[@"ApplicationType"] = @"User";
    d[@"BundleContainer"] = appPath.stringByDeletingLastPathComponent;
    d[@"CFBundleIdentifier"] = bid;
    d[@"CodeInfoIdentifier"] = bid;
    d[@"CompatibilityState"] = @0;
    d[@"Entitlements"] = ent;
    d[@"IsContainerized"] = @(contained);
    d[@"IsDeletable"] = @YES;
    d[@"Path"] = appPath;
    d[@"SignerOrganization"] = @"Apple Inc.";
    d[@"SignatureVersion"] = @132352;
    d[@"SignerIdentity"] = @"Apple iPhone OS Application Signing";
    d[@"IsAdHocSigned"] = @YES;
    d[@"LSInstallType"] = @1;
    d[@"HasMIDBasedSINF"] = @0;
    d[@"MissingSINF"] = @0;
    d[@"FamilyID"] = @0;
    d[@"IsOnDemandInstallCapable"] = @0;
    NSString *ctr = fxContainerPath(@"MCMAppDataContainer", bid);
    if (ctr) {
        d[@"Container"] = ctr;
        if (contained) {
            d[@"EnvironmentVariables"] = @{
                @"CFFIXED_USER_HOME": ctr,
                @"HOME": ctr,
                @"TMPDIR": [ctr stringByAppendingPathComponent:@"tmp"]
            };
        }
    }

    Class wsCls = NSClassFromString(@"LSApplicationWorkspace");
    id ws = wsCls ? [wsCls defaultWorkspace] : nil;
    if (!ws) {
        fprintf(stderr, "fuxi-uicache: no LSApplicationWorkspace\n");
        return 1;
    }
    NSArray *records = @[d];
    SEL containedSel = NSSelectorFromString(@"registerContainerizedApplicationWithInfoDictionaries:operationUUID:requestContext:saveObserver:registrationError:");
    NSError *err = nil;
    if ([ws respondsToSelector:containedSel]) {
        uintptr_t (*fn)(id, SEL, id, id, id, id, NSError **) = (uintptr_t (*)(id, SEL, id, id, id, id, NSError **))objc_msgSend;
        if (fn(ws, containedSel, records, [NSUUID UUID], nil, nil, &err) != 0 && err == nil) {
            printf("fuxi-uicache: registered %s (%s) via containerized\n", bid.UTF8String, appPath.UTF8String);
            return 0;
        }
        fprintf(stderr, "fuxi-uicache: containerized failed for %s: %s\n", bid.UTF8String, err ? err.description.UTF8String : "no error");
    }
    return 1;
}

int main(int argc, char **argv) {
    @autoreleasepool {
        dlopen("/System/Library/PrivateFrameworks/MobileContainerManager.framework/MobileContainerManager", RTLD_NOW);
        dlopen("/System/Library/Frameworks/CoreServices.framework/CoreServices", RTLD_NOW);
        int rc = 0;
        if (argc > 1) {
            for (int i = 1; i < argc; ++i) {
                rc |= fxRegisterApp([NSString stringWithUTF8String:argv[i]]);
            }
        } else {
            NSString *dir = @"/private/var/jb/Applications";
            NSArray *items = [[NSFileManager defaultManager] contentsOfDirectoryAtPath:dir error:nil];
            for (NSString *name in items) {
                if ([name hasSuffix:@".app"]) {
                    rc |= fxRegisterApp([dir stringByAppendingPathComponent:name]);
                }
            }
        }
        return rc;
    }
}

// SPDX-License-Identifier: MIT
// FuxiJbBoot.m: Rootless /private/var/jb bootstrapper, prep.sh runner, jbsetup launcher, and optional sshd starter.
#import <Foundation/Foundation.h>
#include <dispatch/dispatch.h>
#include <errno.h>
#include <fcntl.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <zlib.h>

extern char **environ;

static void fxJbMkdirs(const char *path, mode_t mode) {
    char tmp[1024];
    strlcpy(tmp, path, sizeof(tmp));
    for (char *p = tmp + 1; *p; ++p) {
        if (*p == '/') {
            *p = '\0';
            mkdir(tmp, mode);
            *p = '/';
        }
    }
    mkdir(tmp, mode);
}

static unsigned long long fxOctal(const char *s, size_t n) {
    unsigned long long v = 0;
    for (size_t i = 0; i < n && s[i]; ++i) {
        if (s[i] >= '0' && s[i] <= '7') v = (v << 3) | (unsigned long long)(s[i] - '0');
    }
    return v;
}

static BOOL fxUnpackTarGz(const char *tgzPath, const char *destDir) {
    gzFile gz = gzopen(tgzPath, "rb");
    if (!gz) {
        printf("[fuxi-jb] gzopen(%s) failed: %s\n", tgzPath, strerror(errno));
        return NO;
    }
    unsigned char hdr[512];
    char buf[32768];
    unsigned files = 0, links = 0, dirs = 0;
    BOOL ok = YES;
    for (;;) {
        int n = gzread(gz, hdr, 512);
        if (n == 0) break;
        if (n != 512) { ok = NO; break; }
        BOOL allZero = YES;
        for (int i = 0; i < 512; ++i) { if (hdr[i]) { allZero = NO; break; } }
        if (allZero) break;

        char name[256] = {0}, prefix[156] = {0}, linkname[101] = {0};
        memcpy(name, hdr, 100);
        memcpy(linkname, hdr + 157, 100);
        memcpy(prefix, hdr + 345, 155);
        char rel[512];
        if (prefix[0]) snprintf(rel, sizeof(rel), "%s/%s", prefix, name);
        else strlcpy(rel, name, sizeof(rel));
        // Strip leading ./ or /
        const char *rp = rel;
        while (*rp == '/' || (rp[0] == '.' && rp[1] == '/')) rp += (*rp == '/') ? 1 : 2;
        if (!*rp || strstr(rp, "..")) {
            unsigned long long skip = ((fxOctal((const char *)hdr + 124, 12) + 511ULL) & ~511ULL);
            while (skip > 0) {
                int r = gzread(gz, buf, (unsigned)(skip > sizeof(buf) ? sizeof(buf) : skip));
                if (r <= 0) { ok = NO; break; }
                skip -= (unsigned long long)r;
            }
            continue;
        }

        char full[1024];
        snprintf(full, sizeof(full), "%s/%s", destDir, rp);
        // Remove trailing slash for dirs
        size_t flen = strlen(full);
        while (flen > 1 && full[flen - 1] == '/') full[--flen] = '\0';

        mode_t mode = (mode_t)fxOctal((const char *)hdr + 100, 8);
        unsigned long long size = fxOctal((const char *)hdr + 124, 12);
        char type = (char)hdr[156];

        // Ensure parent directory exists
        char *slash = strrchr(full, '/');
        if (slash && slash > full) {
            *slash = '\0';
            fxJbMkdirs(full, 0755);
            *slash = '/';
        }

        if (type == '5') {
            mkdir(full, mode ? (mode & 07777) : 0755);
            chmod(full, mode ? (mode & 07777) : 0755);
            chown(full, 0, 0);
            ++dirs;
        } else if (type == '2') {
            unlink(full);
            if (symlink(linkname, full) == 0) ++links;
        } else if (type == '1') {
            char target[1024];
            const char *lp = linkname;
            while (*lp == '/' || (lp[0] == '.' && lp[1] == '/')) lp += (*lp == '/') ? 1 : 2;
            snprintf(target, sizeof(target), "%s/%s", destDir, lp);
            unlink(full);
            if (link(target, full) == 0) ++links;
        } else if (type == '0' || type == '\0') {
            unlink(full);
            int fd = open(full, O_WRONLY | O_CREAT | O_TRUNC, 0644);
            unsigned long long rem = size;
            while (rem > 0) {
                unsigned chunk = (unsigned)(rem > sizeof(buf) ? sizeof(buf) : rem);
                int r = gzread(gz, buf, chunk);
                if (r <= 0) { ok = NO; break; }
                if (fd >= 0) (void)write(fd, buf, (size_t)r);
                rem -= (unsigned long long)r;
            }
            if (fd >= 0) {
                fchown(fd, 0, 0);
                fchmod(fd, mode ? (mode & 07777) : 0644);
                close(fd);
            }
            unsigned pad = (unsigned)((512ULL - (size & 511ULL)) & 511ULL);
            if (pad > 0) (void)gzread(gz, buf, pad);
            ++files;
        } else {
            // Skip PAX / extended headers
            unsigned long long skip = ((size + 511ULL) & ~511ULL);
            while (skip > 0) {
                int r = gzread(gz, buf, (unsigned)(skip > sizeof(buf) ? sizeof(buf) : skip));
                if (r <= 0) { ok = NO; break; }
                skip -= (unsigned long long)r;
            }
        }
    }
    gzclose(gz);
    printf("[fuxi-jb] unpacked %s -> %s: ok=%d files=%u dirs=%u links=%u\n",
           tgzPath, destDir, (int)ok, files, dirs, links);
    return ok && files > 100;
}

static void fxSpawnBg(const char *path, char *const argv[]) {
    pid_t pid = 0;
    int rc = posix_spawn(&pid, path, NULL, NULL, argv, environ);
    printf("[fuxi-jb] spawn %s -> rc=%d pid=%d\n", path, rc, (int)pid);
}

static void fxSpawnWait(const char *path, char *const argv[]) {
    pid_t pid = 0;
    int rc = posix_spawn(&pid, path, NULL, NULL, argv, environ);
    if (rc == 0 && pid > 0) {
        int st = 0;
        waitpid(pid, &st, 0);
        printf("[fuxi-jb] ran %s -> status=0x%x\n", path, st);
    } else {
        printf("[fuxi-jb] spawn %s failed rc=%d\n", path, rc);
    }
}

void fxJbBootStart(void) {
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        @autoreleasepool {
            // Ensure /private/var and /private/var/jb are owned by root:wheel (required by OpenPAM for su/sudo)
            chown("/private/var", 0, 0);
            mkdir("/private/var/jb", 0755);
            chown("/private/var/jb", 0, 0);
            chmod("/private/var/jb", 0755);

            // First-time bootstrap unpack if /private/var/jb/Library/dpkg/status is missing
            if (access("/private/var/jb/Library/dpkg/status", F_OK) != 0) {
                const char *localTgz = "/private/var/jb-bootstrap.tar.gz";
                if (access(localTgz, R_OK) != 0) {
                    NSString *urlStr = [NSString stringWithContentsOfFile:@"/private/var/ngpu/etc/jb-bootstrap-url.txt"
                                                                 encoding:NSUTF8StringEncoding error:nil];
                    urlStr = [urlStr stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
                    if (urlStr.length == 0) {
                        urlStr = @"https://github.com/chipppppppps/UniXNU-kf/releases/download/fuxi-ios27-baseband-usb/jb-bootstrap.tar.gz";
                    }
                    if (urlStr.length > 0) {
                        NSURL *url = [NSURL URLWithString:urlStr];
                        for (int attempt = 1; attempt <= 600; ++attempt) {
                            sleep(attempt == 1 ? 5 : 4);
                            printf("[fuxi-jb] downloading bootstrap attempt %d from %s\n", attempt, urlStr.UTF8String);
                            dispatch_semaphore_t sem = dispatch_semaphore_create(0);
                            __block BOOL dlOk = NO;
                            NSURLSessionDataTask *task = [[NSURLSession sharedSession]
                                dataTaskWithURL:url
                              completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
                                  NSHTTPURLResponse *hr = [resp isKindOfClass:[NSHTTPURLResponse class]] ? (NSHTTPURLResponse *)resp : nil;
                                  if (!err && hr.statusCode == 200 && data.length > 1024 * 1024) {
                                      dlOk = [data writeToFile:[NSString stringWithUTF8String:localTgz] atomically:YES];
                                      printf("[fuxi-jb] downloaded %lu bytes ok=%d\n", (unsigned long)data.length, (int)dlOk);
                                  } else {
                                      printf("[fuxi-jb] download attempt %d failed: status=%ld err=%s\n",
                                             attempt, (long)hr.statusCode, err ? err.localizedDescription.UTF8String : "short");
                                  }
                                  dispatch_semaphore_signal(sem);
                              }];
                            [task resume];
                            dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 30 * NSEC_PER_SEC));
                            if (dlOk) break;
                        }
                    }
                }
                if (access(localTgz, R_OK) == 0) {
                    if (fxUnpackTarGz(localTgz, "/private/var")) {
                        unlink(localTgz);
                        // Ensure critical setuid bits on root:wheel binaries
                        static const char *const suids[] = {
                            "/private/var/jb/Applications/Sileo.app/giveMeRoot",
                            "/private/var/jb/usr/bin/su",
                            "/private/var/jb/usr/bin/sudo",
                            "/private/var/jb/usr/bin/login",
                            "/private/var/jb/usr/bin/passwd",
                            "/private/var/jb/usr/bin/chpass",
                        };
                        for (size_t i = 0; i < sizeof(suids) / sizeof(suids[0]); ++i) {
                            if (access(suids[i], F_OK) == 0) {
                                chown(suids[i], 0, 0);
                                chmod(suids[i], 04755);
                            }
                        }
                        // Enable root SSH by default on first install
                        mkdir("/private/var/jb/etc/fuxi", 0755);
                        int fd = open("/private/var/jb/etc/fuxi/enable-ssh", O_WRONLY | O_CREAT | O_TRUNC, 0644);
                        if (fd >= 0) close(fd);
                    }
                }
            }

            if (access("/private/var/jb/Library/dpkg/status", F_OK) != 0) {
                printf("[fuxi-jb] /private/var/jb not bootstrapped yet\n");
                return;
            }

            // Ensure /private/var/jb/var/mobile and /private/var/jb/tmp have proper ownership/mode for mobile apps (Sileo DB, tweaks)
            fxJbMkdirs("/private/var/jb/var/mobile/Library/Caches", 0755);
            fxJbMkdirs("/private/var/jb/var/mobile/Library/Preferences", 0755);
            fxJbMkdirs("/private/var/jb/var/mobile/Documents", 0755);
            chown("/private/var/jb/var/mobile", 501, 501);
            chown("/private/var/jb/var/mobile/Library", 501, 501);
            chown("/private/var/jb/var/mobile/Library/Caches", 501, 501);
            chown("/private/var/jb/var/mobile/Library/Preferences", 501, 501);
            chown("/private/var/jb/var/mobile/Documents", 501, 501);
            mkdir("/private/var/jb/tmp", 01777);
            chmod("/private/var/jb/tmp", 01777);

            setenv("PATH", "/var/jb/usr/sbin:/var/jb/usr/bin:/var/jb/sbin:/var/jb/bin:/usr/sbin:/usr/bin:/sbin:/bin", 1);

            // Register /private/var/jb/Applications/*.app with iOS 27 LaunchServices (retries until lsd is ready)
            if (access("/private/var/ngpu/wifi-bin/fuxi-uicache", X_OK) == 0) {
                dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
                    for (int attempt = 1; attempt <= 12; ++attempt) {
                        sleep(attempt == 1 ? 6 : 5);
                        pid_t pid = 0;
                        char *uargv[] = {"/private/var/ngpu/wifi-bin/fuxi-uicache", NULL};
                        int rc = posix_spawn(&pid, uargv[0], NULL, NULL, uargv, environ);
                        if (rc == 0 && pid > 0) {
                            int st = 0;
                            waitpid(pid, &st, 0);
                            printf("[fuxi-jb] fuxi-uicache attempt %d -> status=0x%x\n", attempt, st);
                            if (WIFEXITED(st) && WEXITSTATUS(st) == 0) break;
                        }
                    }
                });
            }

            // Ensure /var/jb/prep.sh runs (pwd_mkdb, firmware, postinst)
            if (access("/private/var/jb/prep.sh", X_OK) == 0) {
                char *argv[] = {"/private/var/jb/bin/sh", "/private/var/jb/prep.sh", NULL};
                fxSpawnBg("/private/var/jb/bin/sh", argv);
            }

            // Start jbsetup boot (updates kern.fuxi_tweak_procs + submits /var/jb/Library/LaunchDaemons)
            if (access("/private/var/ngpu/wifi-bin/jbsetup", X_OK) == 0) {
                char *argv[] = {"/private/var/ngpu/wifi-bin/jbsetup", "boot", NULL};
                fxSpawnBg("/private/var/ngpu/wifi-bin/jbsetup", argv);
            }

            // Start OpenSSH server if enabled
            if (access("/private/var/jb/etc/fuxi/enable-ssh", F_OK) == 0 &&
                access("/private/var/jb/usr/sbin/sshd", X_OK) == 0) {
                mkdir("/private/var/jb/var/empty", 0755);
                mkdir("/private/var/jb/etc/ssh", 0755);
                const char *edKey = "/private/var/jb/etc/ssh/ssh_host_ed25519_key";
                if (access(edKey, F_OK) != 0 &&
                    access("/private/var/jb/usr/bin/ssh-keygen", X_OK) == 0) {
                    char *kg[] = {"/private/var/jb/usr/bin/ssh-keygen", "-t", "ed25519", "-f", (char *)edKey, "-N", "", NULL};
                    fxSpawnWait("/private/var/jb/usr/bin/ssh-keygen", kg);
                }
                // Start sshd with explicit safe options (UsePAM=no avoids missing /etc/pam.d/sshd)
                char *sargv[] = {
                    "/private/var/jb/usr/sbin/sshd",
                    "-p", "22",
                    "-h", (char *)edKey,
                    "-o", "UsePAM=no",
                    "-o", "PermitRootLogin=yes",
                    "-o", "PasswordAuthentication=yes",
                    "-o", "KbdInteractiveAuthentication=no",
                    "-o", "StrictModes=no",
                    "-o", "AuthorizedKeysFile=/private/var/ngpu/etc/authorized_keys /private/var/root/.ssh/authorized_keys",
                    NULL
                };
                fxSpawnBg("/private/var/jb/usr/sbin/sshd", sargv);
            }
        }
    });
}

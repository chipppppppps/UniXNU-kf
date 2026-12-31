// SPDX-License-Identifier: MIT
// giveMeRoot.c: Rootless Sileo setuid-root helper for UniXNU fuxi.
// Verifies the caller is Sileo.app/Sileo (staged in Bundle/Application or /var/jb/Applications),
// elevates to uid/gid 0, and execs the requested command.
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

extern int proc_pidpath(int pid, void *buffer, uint32_t buffersize);

static int is_sileo_parent(void) {
    char ppath[4096];
    memset(ppath, 0, sizeof(ppath));
    int len = proc_pidpath(getppid(), ppath, sizeof(ppath));
    if (len <= 0) return 0;
    const char *suffix = "/Sileo.app/Sileo";
    size_t slen = strlen(suffix);
    if ((size_t)len < slen) return 0;
    if (strcmp(ppath + len - slen, suffix) != 0) return 0;
    if (strncmp(ppath, "/private/var/containers/Bundle/Application/", 43) == 0 ||
        strncmp(ppath, "/var/containers/Bundle/Application/", 35) == 0 ||
        strncmp(ppath, "/private/var/jb/Applications/", 29) == 0 ||
        strncmp(ppath, "/var/jb/Applications/", 21) == 0) {
        return 1;
    }
    return 0;
}

int main(int argc, char *argv[]) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <command> [args...]\n", argv[0]);
        return 1;
    }
    if (getuid() != 0 && !is_sileo_parent()) {
        fprintf(stderr, "Error: permission denied, parent process is not Sileo\n");
        return 1;
    }
    if (setgid(0) != 0 || setuid(0) != 0) {
        fprintf(stderr, "Error: failed to obtain root: %s\n", strerror(errno));
        return 1;
    }
    setenv("PATH", "/var/jb/usr/sbin:/var/jb/usr/bin:/var/jb/sbin:/var/jb/bin:/usr/sbin:/usr/bin:/sbin:/bin", 1);
    execvp(argv[1], &argv[1]);
    fprintf(stderr, "Error: failed to execv %s: %s\n", argv[1], strerror(errno));
    return 127;
}

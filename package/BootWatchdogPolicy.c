// SPDX-License-Identifier: MIT
// Explicit temporary bring-up policy for an unavailable watchdog backend and
// heavy first-boot daemons (watchdogd, fairplayd.A2, etc.).
// Runs after writable scratch Data mounts, before the unchanged launchd exec.
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/proc.h>
#include <sys/sysproto.h>
#include <sys/fcntl.h>
#include <sys/stat.h>
#include <pexpert/pexpert.h>

static const char policy_head[] =
 "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
 "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
 "<plist version=\"1.0\"><dict>";
static const char policy_watchdogd[] = "<key>com.apple.watchdogd</key><true/>";
static const char policy_tail[] = "</dict></plist>\n";
static const char lite_jobs[] =
 "com.apple.CommCenter,"
 "com.apple.photoanalysisd,com.apple.mediaanalysisd,com.apple.mediastream.mstreamd,com.apple.icloud.searchpartyd,"
 "com.apple.findmy.findmybeaconingd,com.apple.financed,com.apple.softwareupdateservicesd,"
 "com.apple.ndoagent,com.apple.biomesyncd,com.apple.email.maild,com.apple.eyereliefd,"
 "com.apple.fairplayd.A2,com.apple.passd,com.apple.mobile.obliteration,com.apple.coreduetd,"
 "com.apple.perfpowermetricd,com.apple.siriinferenced,"
 "com.apple.siriknowledged,com.apple.modelcatalogd,"
 "com.apple.coresymbolicationd,com.apple.fairplayd.H2,com.apple.aonsensed,"
 "com.apple.filesystems.fskitd,com.apple.pfd,com.apple.mobile.backupd,"
 "com.apple.lskdd,com.apple.airplayd";

static char policy[4096], jobs[200], enable_jobs[200];
volatile int sheng_watchdog_policy_status = -1;

static int sheng_boot_setup_reset(proc_t p, uint64_t scratch) {
 static const char *const files[] = {
  "/private/var/mobile/Library/Preferences/com.apple.purplebuddy.plist",
  "/private/var/mobile/Library/Preferences/com.apple.purplebuddy.notbackedup.plist"};
 for (unsigned i = 0; i < sizeof(files) / sizeof(files[0]); ++i) {
  int32_t result = 0;
  int error = copyout(files[i], scratch, strlen(files[i]) + 1);
  if (error) return error;
  struct unlink_args rm = {.path = scratch};
  error = unlink(p, &rm, &result);
  if (error && error != ENOENT) return error;
 }
 return 0;
}

static int append_job_state(const char **cursor, int disabled) {
 const char *c = *cursor, *e = c;
 while (*e && *e != ',') ++e;
 if (e > c) {
  if (strlcat(policy, "<key>", sizeof(policy)) >= sizeof(policy)) return EINVAL;
  size_t at = strlen(policy);
  if (at + (size_t)(e - c) + 1 >= sizeof(policy)) return EINVAL;
  memcpy(policy + at, c, (size_t)(e - c));
  policy[at + (size_t)(e - c)] = 0;
  if (strlcat(policy, disabled ? "</key><true/>" : "</key><false/>", sizeof(policy)) >= sizeof(policy)) return EINVAL;
 }
 *cursor = *e ? e + 1 : e;
 return 0;
}

static int append_job(const char **cursor) { return append_job_state(cursor, 1); }

int sheng_boot_watchdog_policy(void *process, uint64_t scratch) {
 proc_t p = process;
 int enabled = 0, error = 0, fd = -1;
 int32_t result = 0;
 PE_parse_boot_argn("disable-watchdogd", &enabled, sizeof(enabled));
 if (!PE_parse_boot_argn("disable-jobs", jobs, sizeof(jobs))) jobs[0] = 0;
 jobs[sizeof(jobs) - 1] = 0;
 if (!PE_parse_boot_argn("enable-jobs", enable_jobs, sizeof(enable_jobs))) enable_jobs[0] = 0;
 enable_jobs[sizeof(enable_jobs) - 1] = 0;
 int lite = 0;
 PE_parse_boot_argn("lite", &lite, sizeof(lite));
 if (lite != 1 && lite != 2) lite = 0;
 if (enabled != 1) enabled = 0;
 for (const char *c = enable_jobs; *c; ++c)
  if (!((*c >= 'a' && *c <= 'z') || (*c >= 'A' && *c <= 'Z') || (*c >= '0' && *c <= '9') || *c == '.' || *c == '-' || *c == ','))
   return EINVAL;
 for (const char *c = jobs; *c; ++c)
  if (!((*c >= 'a' && *c <= 'z') || (*c >= 'A' && *c <= 'Z') || (*c >= '0' && *c <= '9') || *c == '.' || *c == '-' || *c == ','))
   return EINVAL;
 int setup = 0, reset = 0;
 PE_parse_boot_argn("setup", &setup, sizeof(setup));
 PE_parse_boot_argn("data-reset", &reset, sizeof(reset));
 if (reset == 2) setup = 1;
 if (setup == 1 && (error = sheng_boot_setup_reset(p, scratch))) {
  sheng_watchdog_policy_status = error;
  printf("fuxi setup flags reset failed: %d\n", error);
  return error;
 }
 if (!enabled && !jobs[0] && !enable_jobs[0] && !lite) {
  sheng_watchdog_policy_status = 0;
  return 0;
 }
 policy[0] = 0;
 strlcat(policy, policy_head, sizeof(policy));
 if (enabled) strlcat(policy, policy_watchdogd, sizeof(policy));
 /* Baseband (yigezhong011-ops/ios-fuxi): lite disables CommCenter; keep it when the modem is
  * brought up (fuxi-modem>=15 implies fuxi-cc unless fuxi-cc=0 explicitly). */
 unsigned modem = 0, cc = 1;
 PE_parse_boot_argn("fuxi-modem", &modem, sizeof(modem));
 if (PE_parse_boot_argn("fuxi-cc", &cc, sizeof(cc)) && !cc) modem = 0;
 if (modem < 15) modem = 0;
 if (lite) for (const char *c = lite_jobs; *c;) {
  static const char commcenter[] = "com.apple.CommCenter";
  if (modem && !strncmp(c, commcenter, sizeof(commcenter) - 1) && (c[sizeof(commcenter) - 1] == ',' || !c[sizeof(commcenter) - 1])) {
   c += sizeof(commcenter) - 1;
   if (*c == ',') ++c;
   continue;
  }
  if ((error = append_job(&c))) return error;
 }
 if (lite == 2) {
  const char *icon_agent = "com.apple.iconservices.iconservicesagent";
  if ((error = append_job(&icon_agent))) return error;
 }
 for (const char *c = jobs; *c;) { if ((error = append_job(&c))) return error; }
 for (const char *c = enable_jobs; *c;) { if ((error = append_job_state(&c, 0))) return error; }
 strlcat(policy, policy_tail, sizeof(policy));
 const char *directory = "/private/var/db/com.apple.xpc.launchd";
 const char *path = "/private/var/db/com.apple.xpc.launchd/disabled.plist";
 if ((error = copyout(directory, scratch, strlen(directory) + 1))) goto done;
 struct mkdir_args md = {.path = scratch, .mode = 0755};
 error = mkdir(p, &md, &result);
 if (error && error != EEXIST) goto done;
 if ((error = copyout(path, scratch, strlen(path) + 1))) goto done;
 struct open_args op = {.path = scratch, .flags = O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, .mode = 0644};
 if ((error = open(p, &op, &result))) goto done;
 fd = result;
 for (size_t sent = 0, total = strlen(policy); sent < total;) {
  size_t piece = total - sent < 0x1f0 ? total - sent : 0x1f0;
  if ((error = copyout(policy + sent, scratch + 0x200, piece))) goto done;
  struct write_args wr = {.fd = fd, .cbuf = scratch + 0x200, .nbyte = piece};
  user_ssize_t written = 0;
  if ((error = write(p, &wr, &written))) goto done;
  if (written != (user_ssize_t)piece) { error = EIO; goto done; }
  sent += piece;
 }
 struct fchown_args owner = {.fd = fd, .uid = 0, .gid = 0};
 if ((error = fchown(p, &owner, &result))) goto done;
 struct fchmod_args mode = {.fd = fd, .mode = 0644};
 if ((error = fchmod(p, &mode, &result))) goto done;
 struct fsync_args sync = {.fd = fd};
 if ((error = fsync(p, &sync, &result))) goto done;
 struct fstat64_args sa = {.fd = fd, .ub = scratch + 0x800};
 struct stat64 st = {0};
 if ((error = sys_fstat64(p, &sa, &result)) || (error = copyin(sa.ub, &st, sizeof(st)))) goto done;
 if (st.st_uid != 0 || st.st_gid != 0 || !S_ISREG(st.st_mode) || (st.st_mode & 0777) != 0644 || st.st_size != (off_t)(strlen(policy)))
  error = EINVAL;
done:
 if (fd >= 0) {
  struct close_args cl = {.fd = fd};
  int e = sys_close(p, &cl, &result);
  if (!error) error = e;
 }
 if (!error) {
  const char *marker = "/private/var/db/com.apple.xpc.launchd/disabled.migrated";
  error = copyout(marker, scratch, strlen(marker) + 1);
  if (!error) {
   struct open_args mark = {.path = scratch, .flags = O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, .mode = 0644};
   error = open(p, &mark, &result);
   if (!error) {
    struct close_args cl = {.fd = result};
    error = sys_close(p, &cl, &result);
   } else if (error == EEXIST) {
    error = 0;
   }
  }
 }
 sheng_watchdog_policy_status = error;
 printf("fuxi launch policy: %d (disable-watchdogd=%d lite=%d)\n", error, enabled, lite);
 return error;
}

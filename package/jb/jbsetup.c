/*
 * jbsetup: what a jailbreak does for the package manager's prefix (/var/jb) that this port's boot does not
 * do by itself. Run as root from the job list (darwin/userland/root26-darwin.sh: "/hakios/bin/jbsetup boot &").
 *
 *   jbsetup programs   the programs the tweaks name, for init: every name a TweakInject Filter gives under
 *                      Executables, and the daemons its Bundles name (a launchd job of that Label, or a
 *                      program named as the identifier's last part: com.apple.backboardd is backboardd),
 *                      one a line, into /var/jb/var/lib/ioshyper/tweak-programs. init adds them to the tweak
 *                      loader's line of etc/inject.conf at the next boot (init/init.c, add_tweak_programs):
 *                      the kernel then starts those programs with libhakios-tweaks in them, and the loader
 *                      opens each tweak where its Filter says, as everywhere else. The applications need
 *                      none of this: the loader's line names them by their place (the kernel's path words).
 *                      /var/jb/etc/ioshyper/no-tweaks (a program's file name a line, by hand) keeps the
 *                      loader out of those programs: "!NAME" in the list.
 *   jbsetup daemons    the launch daemons of the packages, /var/jb/Library/LaunchDaemons/*.plist: launchd here
 *                      reads its jobs from the system image only, and bootstraps no plist from another place
 *                      ("Path not allowed in target domain"), so each job is submitted to it as a whole
 *                      (launch_msg SubmitJob, what SMJobSubmit does): its Mach services, user, KeepAlive and
 *                      all. A job launchd refuses that needs no Mach service or socket is started once by
 *                      this program instead. Never Apple's labels or ours, nor those of the list below or of
 *                      /var/jb/etc/ioshyper/daemons.deny (a label a line).
 *   jbsetup job PLIST  (AirDrop) one job of the boot image's own, /hakios/LaunchDaemons/NAME.plist, submitted whatever
 *                      its label: iOS's airplayd (2026-12-20) and, only with the boot-arg awdl=1, wifip2pd, which the
 *                      system image's jobs leave out (userland/userland/mkjobs.py: its DENY word "wifi"), so that
 *                      nothing could ever start it and AirDrop never asked for its interface.
 *   jbsetup boot       both, then stays: every 20 s it looks whether TweakInject or LaunchDaemons changed
 *                      (a package installed or removed by Sileo) and does again what changed -- the list for
 *                      the next boot, and the daemons now (one whose plist went is removed from launchd).
 *
 * With the boot-arg notweaks=1 (safe mode) it does nothing at all, and init takes no list either.
 * Lines on the console: "jbsetup: ...".
 */
#include <CoreFoundation/CoreFoundation.h>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <pwd.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/wait.h>
#include <unistd.h>

#define PREFIX          "/var/jb"
#define LIST            PREFIX "/var/lib/ioshyper/tweak-programs"
#define NO_TWEAKS       PREFIX "/etc/ioshyper/no-tweaks"
#define DAEMONS_DENY    PREFIX "/etc/ioshyper/daemons.deny"
#define DAEMONS_DIR     PREFIX "/Library/LaunchDaemons"
#define SYSTEM_JOBS     "/System/Library/xpc/launchd.plist"
#define MAX_NAMES       128             /* init takes 2048 bytes of them */
#define MAX_NAME        63
#define MAX_JOBS        64

static const char *const tweak_dirs[] = {
	PREFIX "/usr/lib/TweakInject",
	PREFIX "/Library/MobileSubstrate/DynamicLibraries",
};

/*
 * Never given the loader (init/init.c refuses the same): what every process waits on, our process 1 and its stage,
 * and SpringBoard, whose own library opens the loader at the moment it is meant to.
 */
static const char *const never_programs[] = {
	"launchd", "init", "stage0", "xpcproxy", "kernelmanagerd", "logd", "notifyd", "SpringBoard",
};

/*
 * Package jobs never started: a jailbreak's SHSH saver (it has nothing to save here), and the SSH server of the
 * bootstrap's openssh-server, which is preinstalled -- listening on the network with the bootstrap's default root
 * password is not something to do unasked (rc.jobs.ssh has our own server, with keys).
 */
static const char *const never_labels[] = {
	"us.diatr.shshd", "com.openssh.sshd",
};

static void
say(const char *format, ...)
{
	char line[1024];
	va_list args;
	int n, fd;

	va_start(args, format);
	n = vsnprintf(line, sizeof(line) - 1, format, args);
	va_end(args);
	if (n <= 0) {
		return;
	}
	if (n > (int)sizeof(line) - 2) {
		n = (int)sizeof(line) - 2;
	}
	line[n++] = '\n';
	fd = open("/dev/console", O_WRONLY | O_NOCTTY);
	if (fd >= 0) {
		(void)write(fd, "jbsetup: ", 9);
		(void)write(fd, line, (size_t)n);
		close(fd);
	}
	if (isatty(1)) {
		(void)write(1, line, (size_t)n);
	}
}

/* the boot-arg WORD ("name=value") is on the command line, as a whole word */
static bool
boot_arg(const char *word)
{
	char args[1024];
	size_t size = sizeof(args) - 1, n = strlen(word);

	if (sysctlbyname("kern.bootargs", args, &size, NULL, 0) != 0) {
		return false;
	}
	args[size < sizeof(args) ? size : sizeof(args) - 1] = 0;
	for (const char *at = strstr(args, word); at != NULL; at = strstr(at + 1, word)) {
		if ((at == args || at[-1] == ' ') && (at[n] == 0 || at[n] == ' ')) {
			return true;
		}
	}
	return false;
}

static bool
safe_mode(void)
{
	return boot_arg("notweaks=1");
}

/* A property list file (any of its three forms), or NULL. At most `max` bytes. */
static CFPropertyListRef
read_plist(const char *path, size_t max)
{
	struct stat st;
	CFPropertyListRef plist = NULL;
	CFDataRef data;
	uint8_t *bytes;
	ssize_t got = 0, n;
	int fd = open(path, O_RDONLY);

	if (fd < 0) {
		return NULL;
	}
	if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 || (size_t)st.st_size > max ||
	    (bytes = malloc((size_t)st.st_size)) == NULL) {
		close(fd);
		return NULL;
	}
	while (got < st.st_size && (n = read(fd, bytes + got, (size_t)(st.st_size - got))) > 0) {
		got += n;
	}
	close(fd);
	data = got == st.st_size ? CFDataCreate(NULL, bytes, got) : NULL;
	free(bytes);
	if (data != NULL) {
		plist = CFPropertyListCreateWithData(NULL, data, kCFPropertyListImmutable, NULL, NULL);
		CFRelease(data);
	}
	return plist;
}

static bool
is(CFTypeRef value, CFTypeID type)
{
	return value != NULL && CFGetTypeID(value) == type;
}

static bool
c_string(CFTypeRef value, char *out, size_t size)
{
	return is(value, CFStringGetTypeID()) && CFStringGetCString(value, out, (CFIndex)size, kCFStringEncodingUTF8);
}

static CFTypeRef
lookup(CFDictionaryRef dict, const char *key)
{
	CFStringRef name = CFStringCreateWithCString(NULL, key, kCFStringEncodingUTF8);
	CFTypeRef value = NULL;

	if (name != NULL) {
		value = CFDictionaryGetValue(dict, name);
		CFRelease(name);
	}
	return value;
}

/* a job's program: Program, else ProgramArguments' first */
static bool
job_program(CFDictionaryRef job, char *out, size_t size)
{
	CFTypeRef arguments = lookup(job, "ProgramArguments");

	if (c_string(lookup(job, "Program"), out, size)) {
		return true;
	}
	return is(arguments, CFArrayGetTypeID()) && CFArrayGetCount(arguments) > 0 &&
	       c_string(CFArrayGetValueAtIndex(arguments, 0), out, size);
}

static const char *
base_name(const char *path)
{
	const char *slash = strrchr(path, '/');

	return slash != NULL ? slash + 1 : path;
}

/* the lines of a small text file by hand (comments with #), each given to `take` */
static void
each_line(const char *path, void (*take)(const char *line, void *context), void *context)
{
	char line[256];
	FILE *f = fopen(path, "r");

	if (f == NULL) {
		return;
	}
	while (fgets(line, sizeof(line), f) != NULL) {
		size_t n = strcspn(line, "\r\n#");

		while (n > 0 && (line[n - 1] == ' ' || line[n - 1] == '\t')) {
			n--;
		}
		line[n] = 0;
		if (n > 0) {
			take(line, context);
		}
	}
	fclose(f);
}

static bool
in_list(const char *const *list, size_t count, const char *name)
{
	for (size_t i = 0; i < count; i++) {
		if (strcmp(list[i], name) == 0) {
			return true;
		}
	}
	return false;
}

/* ---- the programs the tweaks name ------------------------------------------------------------------ */

struct names {
	char name[MAX_NAMES][MAX_NAME + 2];     /* (+2: a leading "!" and the end) */
	int count;
};

/* a file name init will take: letters, digits, . _ - +, as kern.exec_inject separates words by blanks */
static bool
plain_name(const char *name)
{
	size_t n = strlen(name);

	if (n == 0 || n > MAX_NAME) {
		return false;
	}
	for (size_t i = 0; i < n; i++) {
		char c = name[i];

		if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' ||
		    c == '-' || c == '+')) {
			return false;
		}
	}
	return true;
}

static void
add_name(struct names *names, const char *name, bool not, const char *why)
{
	char word[MAX_NAME + 2];

	if (!plain_name(name)) {
		say("\"%s\" (%s) is no program name init takes: left out", name, why);
		return;
	}
	if (!not && in_list(never_programs, sizeof(never_programs) / sizeof(never_programs[0]), name)) {
		return;                 /* (said once per run would be noise: SpringBoard is named by many tweaks) */
	}
	snprintf(word, sizeof(word), "%s%s", not ? "!" : "", name);
	for (int i = 0; i < names->count; i++) {
		if (strcmp(names->name[i], word) == 0) {
			return;
		}
	}
	if (names->count == MAX_NAMES) {
		say("more than %d programs named by tweaks: %s left out", MAX_NAMES, word);
		return;
	}
	strcpy(names->name[names->count++], word);
}

/* launchd's jobs: their labels and program names, for a Bundles identifier that is a daemon's */
struct jobs {
	CFMutableDictionaryRef by_label;        /* lower-case label -> program file name */
	CFMutableSetRef programs;               /* program file names */
};

static void
note_job(struct jobs *jobs, CFDictionaryRef job)
{
	char program[1024];
	CFStringRef label = lookup(job, "Label"), name;
	CFMutableStringRef lower;

	if (!is(label, CFStringGetTypeID()) || !job_program(job, program, sizeof(program))) {
		return;
	}
	name = CFStringCreateWithCString(NULL, base_name(program), kCFStringEncodingUTF8);
	lower = CFStringCreateMutableCopy(NULL, 0, label);
	if (name != NULL && lower != NULL) {
		CFStringLowercase(lower, NULL);
		CFDictionarySetValue(jobs->by_label, lower, name);
		CFSetAddValue(jobs->programs, name);
	}
	if (name != NULL) {
		CFRelease(name);
	}
	if (lower != NULL) {
		CFRelease(lower);
	}
}

static void
note_system_job(const void *key, const void *value, void *context)
{
	(void)key;
	if (is(value, CFDictionaryGetTypeID())) {
		note_job(context, value);
	}
}

static void
load_jobs(struct jobs *jobs)
{
	CFPropertyListRef cache = read_plist(SYSTEM_JOBS, 64u << 20);
	DIR *dir;
	struct dirent *entry;

	jobs->by_label = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	jobs->programs = CFSetCreateMutable(NULL, 0, &kCFTypeSetCallBacks);
	if (is(cache, CFDictionaryGetTypeID())) {
		CFTypeRef daemons = lookup(cache, "LaunchDaemons");

		if (is(daemons, CFDictionaryGetTypeID())) {
			CFDictionaryApplyFunction(daemons, note_system_job, jobs);
		}
	}
	if (cache != NULL) {
		CFRelease(cache);
	}
	if ((dir = opendir(DAEMONS_DIR)) != NULL) {
		while ((entry = readdir(dir)) != NULL) {
			char path[1024];
			CFPropertyListRef job;
			size_t n = strlen(entry->d_name);

			if (n < 7 || strcmp(entry->d_name + n - 6, ".plist") != 0) {
				continue;
			}
			snprintf(path, sizeof(path), "%s/%s", DAEMONS_DIR, entry->d_name);
			if ((job = read_plist(path, 1u << 20)) != NULL) {
				if (is(job, CFDictionaryGetTypeID())) {
					note_job(jobs, job);
				}
				CFRelease(job);
			}
		}
		closedir(dir);
	}
}

/* a Bundles identifier that names a daemon: the program of the job of that label, or the one its last part names */
static void
add_bundle(struct names *names, struct jobs *jobs, CFStringRef identifier)
{
	CFMutableStringRef lower = CFStringCreateMutableCopy(NULL, 0, identifier);
	CFStringRef program;
	char text[256], *last;

	if (lower == NULL) {
		return;
	}
	CFStringLowercase(lower, NULL);
	program = CFDictionaryGetValue(jobs->by_label, lower);
	CFRelease(lower);
	if (program != NULL && c_string(program, text, sizeof(text))) {
		add_name(names, text, false, "a daemon's bundle");
		return;
	}
	if (!c_string(identifier, text, sizeof(text)) || (last = strrchr(text, '.')) == NULL || last[1] == 0) {
		return;
	}
	{
		CFStringRef part = CFStringCreateWithCString(NULL, last + 1, kCFStringEncodingUTF8);

		if (part != NULL && CFSetContainsValue(jobs->programs, part)) {
			add_name(names, last + 1, false, "a daemon's bundle");
		}
		if (part != NULL) {
			CFRelease(part);
		}
	}
	/* (anything else -- an application, a framework such as com.apple.UIKit -- is reached where the loader already is) */
}

static void
add_filter(struct names *names, struct jobs *jobs, const char *path)
{
	CFPropertyListRef plist = read_plist(path, 1u << 20);
	CFTypeRef filter, list;

	if (!is(plist, CFDictionaryGetTypeID())) {
		if (plist != NULL) {
			CFRelease(plist);
		}
		return;
	}
	filter = lookup(plist, "Filter");
	if (is(filter, CFDictionaryGetTypeID())) {
		list = lookup(filter, "Executables");
		for (CFIndex i = 0, n = is(list, CFArrayGetTypeID()) ? CFArrayGetCount(list) : 0; i < n; i++) {
			char name[256];

			if (c_string(CFArrayGetValueAtIndex(list, i), name, sizeof(name))) {
				add_name(names, name, false, path);
			}
		}
		list = lookup(filter, "Bundles");
		for (CFIndex i = 0, n = is(list, CFArrayGetTypeID()) ? CFArrayGetCount(list) : 0; i < n; i++) {
			CFTypeRef identifier = CFArrayGetValueAtIndex(list, i);

			if (is(identifier, CFStringGetTypeID())) {
				add_bundle(names, jobs, identifier);
			}
		}
	}
	/* (no Filter: every program, which is more than a list of names; it reaches those that have the loader) */
	CFRelease(plist);
}

static void
take_no_tweaks(const char *line, void *context)
{
	add_name(context, line, true, NO_TWEAKS);
}

static int
compare_words(const void *a, const void *b)
{
	return strcmp(a, b);
}

/* mkdir -p, root's, 755 */
static void
make_dirs(const char *path)
{
	char part[1024];

	for (const char *p = strchr(path + 1, '/'); p != NULL; p = strchr(p + 1, '/')) {
		snprintf(part, sizeof(part), "%.*s", (int)(p - path), path);
		(void)mkdir(part, 0755);
	}
}

static void
write_programs(void)
{
	static struct names names;
	struct jobs jobs;
	char text[MAX_NAMES * (MAX_NAME + 3) + 256], old[sizeof(text)], temp[1024];
	size_t used;
	ssize_t had = -1;
	int fd;

	memset(&names, 0, sizeof(names));
	load_jobs(&jobs);
	for (unsigned d = 0; d < sizeof(tweak_dirs) / sizeof(tweak_dirs[0]); d++) {
		struct stat st;
		struct dirent *entry;
		DIR *dir;

		if (d > 0 && lstat(tweak_dirs[d], &st) == 0 && S_ISLNK(st.st_mode)) {
			continue;               /* (usually a link to the first) */
		}
		if ((dir = opendir(tweak_dirs[d])) == NULL) {
			continue;
		}
		while ((entry = readdir(dir)) != NULL) {
			char path[1024];
			size_t n = strlen(entry->d_name);

			if (n >= 7 && strcmp(entry->d_name + n - 6, ".plist") == 0) {
				snprintf(path, sizeof(path), "%s/%s", tweak_dirs[d], entry->d_name);
				add_filter(&names, &jobs, path);
			}
		}
		closedir(dir);
	}
	CFRelease(jobs.by_label);
	CFRelease(jobs.programs);
	each_line(NO_TWEAKS, take_no_tweaks, &names);
	qsort(names.name, (size_t)names.count, sizeof(names.name[0]), compare_words);
	used = (size_t)snprintf(text, sizeof(text), "# the programs the tweaks of %s name (jbsetup); init adds them to the tweak loader's line\n",
	    tweak_dirs[0]);
	for (int i = 0; i < names.count && used < sizeof(text) - MAX_NAME - 3; i++) {
		used += (size_t)snprintf(text + used, sizeof(text) - used, "%s\n", names.name[i]);
	}
	/* Always push kern.fuxi_tweak_procs on every boot even if LIST is unchanged on disk */
	{
		char sysbuf[1024];
		size_t slen = used < sizeof(sysbuf) - 1 ? used : sizeof(sysbuf) - 1;
		memcpy(sysbuf, text, slen);
		sysbuf[slen] = '\0';
		(void)sysctlbyname("kern.fuxi_tweak_procs", NULL, NULL, sysbuf, slen + 1);
	}
	/* the same as before: nothing written (the file is read by init only) */
	if ((fd = open(LIST, O_RDONLY)) >= 0) {
		had = read(fd, old, sizeof(old));
		close(fd);
	}
	if (had == (ssize_t)used && memcmp(old, text, used) == 0) {
		return;
	}
	make_dirs(LIST);
	snprintf(temp, sizeof(temp), "%s.%d", LIST, getpid());
	fd = open(temp, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (fd < 0 || write(fd, text, used) != (ssize_t)used || fsync(fd) != 0) {
		say("%s: %s", temp, strerror(errno));
		if (fd >= 0) {
			close(fd);
		}
		unlink(temp);
		return;
	}
	close(fd);
	if (rename(temp, LIST) != 0) {
		say("%s: %s", LIST, strerror(errno));
		unlink(temp);
		return;
	}
	{
		char shown[1024] = "";
		size_t at = 0;

		for (int i = 0; i < names.count && at < sizeof(shown) - MAX_NAME - 3; i++) {
			at += (size_t)snprintf(shown + at, sizeof(shown) - at, " %s", names.name[i]);
		}
		say("the tweak loader goes into %d program(s) tweaks name from the next boot on:%s", names.count,
		    names.count ? shown : " none");
	}
}

/* ---- the packages' launch daemons -------------------------------------------------------------------- */

/* launchd's own message interface (liblaunch, in libxpc), looked up: no header for it in the iOS SDK */
typedef struct _launch_data *launch_data_t;
enum { LD_DICTIONARY = 1, LD_ARRAY, LD_FD, LD_INTEGER, LD_REAL, LD_BOOL, LD_STRING, LD_OPAQUE, LD_ERRNO };
static struct {
	launch_data_t (*alloc)(int type);
	void (*free)(launch_data_t);
	bool (*dict_insert)(launch_data_t dict, launch_data_t value, const char *key);
	bool (*array_set)(launch_data_t array, launch_data_t value, size_t index);
	launch_data_t (*new_string)(const char *);
	launch_data_t (*new_integer)(long long);
	launch_data_t (*new_real)(double);
	launch_data_t (*new_bool)(bool);
	launch_data_t (*new_opaque)(const void *, size_t);
	int (*get_type)(launch_data_t);
	int (*get_errno)(launch_data_t);
	launch_data_t (*msg)(launch_data_t);
} ld;

static bool
launch_api(void)
{
	static int known;

	if (known == 0) {
		void **slot = (void **)&ld;
		static const char *const names[] = {
			"launch_data_alloc", "launch_data_free", "launch_data_dict_insert", "launch_data_array_set_index",
			"launch_data_new_string", "launch_data_new_integer", "launch_data_new_real", "launch_data_new_bool",
			"launch_data_new_opaque", "launch_data_get_type", "launch_data_get_errno", "launch_msg",
		};

		known = 1;
		for (unsigned i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
			if ((slot[i] = dlsym(RTLD_DEFAULT, names[i])) == NULL) {
				say("no %s in this system: the packages' launch daemons are not submitted to launchd", names[i]);
				known = -1;
				break;
			}
		}
	}
	return known == 1;
}

/* a property list value as launchd's data (NULL for what it has no form of: a date) */
static launch_data_t to_launch(CFTypeRef value);

static void
insert_pair(const void *key, const void *value, void *context)
{
	char name[256];
	launch_data_t item;

	if (c_string(key, name, sizeof(name)) && (item = to_launch(value)) != NULL && !ld.dict_insert(context, item, name)) {
		ld.free(item);
	}
}

static launch_data_t
to_launch(CFTypeRef value)
{
	launch_data_t out = NULL;
	CFTypeID type = CFGetTypeID(value);

	if (type == CFStringGetTypeID()) {
		CFIndex size = CFStringGetMaximumSizeForEncoding(CFStringGetLength(value), kCFStringEncodingUTF8) + 1;
		char *text = malloc((size_t)size);

		if (text != NULL && CFStringGetCString(value, text, size, kCFStringEncodingUTF8)) {
			out = ld.new_string(text);
		}
		free(text);
	} else if (type == CFBooleanGetTypeID()) {
		out = ld.new_bool(CFBooleanGetValue(value));
	} else if (type == CFNumberGetTypeID()) {
		if (CFNumberIsFloatType(value)) {
			double d = 0;

			CFNumberGetValue(value, kCFNumberDoubleType, &d);
			out = ld.new_real(d);
		} else {
			long long n = 0;

			CFNumberGetValue(value, kCFNumberLongLongType, &n);
			out = ld.new_integer(n);
		}
	} else if (type == CFDataGetTypeID()) {
		out = ld.new_opaque(CFDataGetBytePtr(value), (size_t)CFDataGetLength(value));
	} else if (type == CFArrayGetTypeID()) {
		out = ld.alloc(LD_ARRAY);
		for (CFIndex i = 0, n = CFArrayGetCount(value), at = 0; out != NULL && i < n; i++) {
			launch_data_t item = to_launch(CFArrayGetValueAtIndex(value, i));

			if (item != NULL && ld.array_set(out, item, (size_t)at)) {
				at++;
			} else if (item != NULL) {
				ld.free(item);
			}
		}
	} else if (type == CFDictionaryGetTypeID()) {
		out = ld.alloc(LD_DICTIONARY);
		if (out != NULL) {
			CFDictionaryApplyFunction(value, insert_pair, out);
		}
	}
	return out;
}

/* launch_msg({key: value}): the answer's errno (0: done), or for GetJob 0 when launchd has the job */
static int
ask_launchd(const char *key, launch_data_t value)
{
	launch_data_t request = ld.alloc(LD_DICTIONARY), answer;
	int error;

	if (request == NULL || !ld.dict_insert(request, value, key)) {
		if (request != NULL) {
			ld.free(request);
		}
		ld.free(value);
		return ENOMEM;
	}
	answer = ld.msg(request);
	ld.free(request);
	if (answer == NULL) {
		return errno != 0 ? errno : EIO;
	}
	switch (ld.get_type(answer)) {
	case LD_ERRNO:
		error = ld.get_errno(answer);
		break;
	case LD_DICTIONARY:
		error = 0;              /* (GetJob: the job) */
		break;
	default:
		error = EINVAL;
		break;
	}
	ld.free(answer);
	return error;
}

static bool
launchd_has(const char *label)
{
	return ask_launchd("GetJob", ld.new_string(label)) == 0;
}

/* the jobs this program submitted (or started itself: pid) in this boot, by label, with the plist each came from */
static struct {
	char label[256];
	char path[1024];
	pid_t pid;
} submitted[MAX_JOBS];
static int submitted_count;

static int
submitted_index(const char *label)
{
	for (int i = 0; i < submitted_count; i++) {
		if (strcmp(submitted[i].label, label) == 0) {
			return i;
		}
	}
	return -1;
}

static void
note_submitted(const char *label, const char *path, pid_t pid)
{
	if (submitted_count < MAX_JOBS) {
		snprintf(submitted[submitted_count].label, sizeof(submitted[0].label), "%s", label);
		snprintf(submitted[submitted_count].path, sizeof(submitted[0].path), "%s", path);
		submitted[submitted_count].pid = pid;
		submitted_count++;
	}
}

struct deny {
	char label[32][256];
	int count;
};

static void
take_deny(const char *line, void *context)
{
	struct deny *deny = context;

	if (deny->count < 32) {
		snprintf(deny->label[deny->count++], sizeof(deny->label[0]), "%s", line);
	}
}

static bool
denied(const struct deny *deny, const char *label)
{
	if (strncmp(label, "com.apple.", 10) == 0 || strncmp(label, "com.ioshyper.", 13) == 0 ||
	    strncmp(label, "com.hakios.", 11) == 0 || in_list(never_labels, sizeof(never_labels) / sizeof(never_labels[0]), label)) {
		return true;
	}
	for (int i = 0; i < deny->count; i++) {
		if (strcmp(deny->label[i], label) == 0) {
			return true;
		}
	}
	return false;
}

/* launchd refused it: a job with no Mach service and no socket is started once, directly (not kept alive); its pid, or 0 */
static pid_t
start_directly(CFDictionaryRef job, const char *label, const char *program)
{
	CFTypeRef arguments = lookup(job, "ProgramArguments");
	char *argv[32], user[256], out_path[1024], err_path[1024], dir[1024];
	char *envp[] = { "PATH=/var/jb/usr/bin:/var/jb/bin:/var/jb/usr/sbin:/var/jb/sbin:/usr/bin:/bin:/usr/sbin:/sbin", NULL };
	uid_t uid = 0;
	gid_t gid = 0;
	int argc = 0;
	pid_t pid;

	CFTypeRef at_load = lookup(job, "RunAtLoad"), keep = lookup(job, "KeepAlive");

	if (lookup(job, "MachServices") != NULL || lookup(job, "Sockets") != NULL) {
		say("%s: not started (it has Mach services or sockets, which only launchd can give it)", label);
		return 0;
	}
	if (!(is(at_load, CFBooleanGetTypeID()) && CFBooleanGetValue(at_load)) && !is(keep, CFDictionaryGetTypeID()) &&
	    !(is(keep, CFBooleanGetTypeID()) && CFBooleanGetValue(keep))) {
		say("%s: not started (neither RunAtLoad nor KeepAlive: it runs when launchd is asked to)", label);
		return 0;
	}
	if (is(arguments, CFArrayGetTypeID())) {
		for (CFIndex i = 0, n = CFArrayGetCount(arguments); i < n && argc < 31; i++) {
			char text[1024];

			if (c_string(CFArrayGetValueAtIndex(arguments, i), text, sizeof(text))) {
				argv[argc++] = strdup(text);
			}
		}
	}
	if (argc == 0) {
		argv[argc++] = strdup(program);
	}
	argv[argc] = NULL;
	if (c_string(lookup(job, "UserName"), user, sizeof(user))) {
		struct passwd *pw = getpwnam(user);

		if (pw == NULL) {
			say("%s: not started: no user %s", label, user);
			for (int i = 0; i < argc; i++) {
				free(argv[i]);
			}
			return 0;
		}
		uid = pw->pw_uid;
		gid = pw->pw_gid;
	}
	if (!c_string(lookup(job, "StandardOutPath"), out_path, sizeof(out_path))) {
		strcpy(out_path, "/dev/null");
	}
	if (!c_string(lookup(job, "StandardErrorPath"), err_path, sizeof(err_path))) {
		strcpy(err_path, "/dev/null");
	}
	if (!c_string(lookup(job, "WorkingDirectory"), dir, sizeof(dir))) {
		strcpy(dir, "/");
	}
	signal(SIGCHLD, SIG_IGN);       /* (no zombie when it ends: nobody here waits for it) */
	pid = fork();
	if (pid == 0) {
		/* (only system calls from here: the child of a process that may have threads) */
		int in = open("/dev/null", O_RDONLY), out = open(out_path, O_WRONLY | O_CREAT | O_APPEND, 0644),
		    err = open(err_path, O_WRONLY | O_CREAT | O_APPEND, 0644);

		setsid();
		signal(SIGCHLD, SIG_DFL);       /* (an ignored signal stays ignored across exec) */
		if (in >= 0) {
			dup2(in, 0);
		}
		if (out >= 0) {
			dup2(out, 1);
		}
		if (err >= 0) {
			dup2(err, 2);
		}
		if (chdir(dir) != 0) {
			(void)chdir("/");
		}
		if (gid != 0 && (setgroups(1, &gid) != 0 || setgid(gid) != 0)) {
			_exit(126);
		}
		if (uid != 0 && setuid(uid) != 0) {
			_exit(126);
		}
		execve(program, argv, envp);
		_exit(127);
	}
	for (int i = 0; i < argc; i++) {
		free(argv[i]);
	}
	if (pid > 0) {
		say("%s: launchd refused it; started directly as process %d (once, not kept alive)", label, pid);
		return pid;
	}
	say("%s: fork: %s", label, strerror(errno));
	return 0;
}

static void
start_daemons(void)
{
	struct deny deny;
	struct dirent *entry;
	DIR *dir;

	if (!launch_api()) {
		return;
	}
	memset(&deny, 0, sizeof(deny));
	each_line(DAEMONS_DENY, take_deny, &deny);
	/* the jobs submitted earlier whose plist has gone (the package was removed): out of launchd again */
	for (int i = 0; i < submitted_count; i++) {
		struct stat st;

		if (stat(submitted[i].path, &st) == 0) {
			continue;
		}
		if (submitted[i].pid > 0) {
			say("%s: its plist is gone: process %d ended (%s)", submitted[i].label, submitted[i].pid,
			    kill(submitted[i].pid, SIGTERM) == 0 ? "SIGTERM" : strerror(errno));
		} else if (launchd_has(submitted[i].label)) {
			int error = ask_launchd("RemoveJob", ld.new_string(submitted[i].label));

			say("%s: its plist is gone: %s", submitted[i].label, error == 0 ? "removed from launchd" : strerror(error));
		}
		submitted[i--] = submitted[--submitted_count];
	}
	if ((dir = opendir(DAEMONS_DIR)) == NULL) {
		return;
	}
	while ((entry = readdir(dir)) != NULL) {
		char path[1024], label[256], program[1024];
		CFPropertyListRef job;
		CFTypeRef disabled;
		struct stat st;
		launch_data_t data;
		size_t n = strlen(entry->d_name);
		int error;

		if (n < 7 || strcmp(entry->d_name + n - 6, ".plist") != 0) {
			continue;
		}
		snprintf(path, sizeof(path), "%s/%s", DAEMONS_DIR, entry->d_name);
		job = read_plist(path, 1u << 20);
		if (!is(job, CFDictionaryGetTypeID())) {
			say("%s: not a job's property list", path);
			if (job != NULL) {
				CFRelease(job);
			}
			continue;
		}
		disabled = lookup(job, "Disabled");
		if (!c_string(lookup(job, "Label"), label, sizeof(label)) || !job_program(job, program, sizeof(program))) {
			say("%s: no Label or no program: left out", path);
		} else if (denied(&deny, label)) {
			/* (Apple's, ours, or refused above: said only for the ones a person listed) */
		} else if (is(disabled, CFBooleanGetTypeID()) && CFBooleanGetValue(disabled)) {
			say("%s: Disabled in its plist", label);
		} else if (stat(program, &st) != 0) {
			say("%s: its program %s is not there", label, program);
		} else if (submitted_index(label) >= 0 || launchd_has(label)) {
			/* (running already: from an earlier look in this boot, or launchd knows the label from elsewhere) */
		} else if ((data = to_launch(job)) == NULL) {
			say("%s: could not be put in launchd's form", label);
		} else if ((error = ask_launchd("SubmitJob", data)) == 0) {
			say("%s: submitted to launchd (%s)", label, program);
			note_submitted(label, path, 0);
		} else {
			pid_t pid;

			say("%s: launchd refused it: %s", label, strerror(error));
			if ((pid = start_directly(job, label, program)) > 0) {
				note_submitted(label, path, pid);
			}
		}
		CFRelease(job);
	}
	closedir(dir);
}

/* jbsetup job PLIST: see the top. 0 when launchd has the job afterwards */
static int
submit_one(const char *path)
{
	CFPropertyListRef job;
	char label[256], program[1024];
	launch_data_t data;
	int error, result = 1;

	if (strncmp(path, "/hakios/LaunchDaemons/", 22) != 0 || strstr(path, "..") != NULL) {
		say("%s: only a job of /hakios/LaunchDaemons is taken", path);
		return 2;
	}
	if (strstr(path, "wifip2pd") != NULL && !boot_arg("awdl=1")) {
		return 0;               /* (not this boot: said nothing) */
	}
	if (!launch_api()) {
		return 1;
	}
	job = read_plist(path, 1u << 20);
	if (!is(job, CFDictionaryGetTypeID())) {
		say("%s: not a job's property list", path);
	} else if (!c_string(lookup(job, "Label"), label, sizeof(label)) || !job_program(job, program, sizeof(program))) {
		say("%s: no Label or no program", path);
	} else if (launchd_has(label)) {
		say("%s: launchd has it already", label);
		result = 0;
	} else {
		/* (launchd may not be taking jobs yet this early in the boot: again every 2 s, a minute at most) */
		for (int tries = 0; tries < 30; tries++) {
			if ((data = to_launch(job)) == NULL) {
				say("%s: could not be put in launchd's form", label);
				break;
			}
			if ((error = ask_launchd("SubmitJob", data)) == 0 || error == EEXIST) {
				say("%s: submitted to launchd (%s)%s, after %d s", label, program, error ? ": it had it" : "", tries * 2);
				result = 0;
				break;
			}
			if (tries == 0 || tries == 29) {
				say("%s: launchd refused it: %s%s", label, strerror(error), tries ? " (given up)" : " (again every 2 s)");
			}
			sleep(2);
		}
	}
	if (job != NULL) {
		CFRelease(job);
	}
	return result;
}

/* ---- boot: both, then a look every 20 s ----------------------------------------------------------- */

/* the modification times of a list of directories, summed with their identities: changes when any changes */
static long long
stamp(const char *const *dirs, unsigned count)
{
	long long sum = 0;

	for (unsigned i = 0; i < count; i++) {
		struct stat st;

		if (stat(dirs[i], &st) == 0) {
			sum += (long long)st.st_mtimespec.tv_sec * 1000003 + st.st_mtimespec.tv_nsec + (long long)st.st_ino * 7;
		} else {
			sum += 1 + (long long)i;
		}
	}
	return sum;
}

int
main(int argc, char **argv)
{
	const char *what = argc > 1 ? argv[1] : "";
	static const char *const daemon_dirs[] = { DAEMONS_DIR };

	if (strcmp(what, "job") == 0 && argc == 3) {
		return submit_one(argv[2]);
	}
	if (strcmp(what, "programs") != 0 && strcmp(what, "daemons") != 0 && strcmp(what, "boot") != 0) {
		fprintf(stderr, "usage: jbsetup programs|daemons|boot|job PLIST\n");
		return 2;
	}
	if (safe_mode()) {
		say("notweaks=1: the tweaks' programs and the packages' daemons are left alone");
		return 0;
	}
	if (strcmp(what, "boot") == 0) {
		struct stat st;
		long long tweaks, daemons;

		/* the prefix is put in place by init before the job list; wait a little in case (30 s at most) */
		for (int i = 0; i < 30 && stat(PREFIX "/usr", &st) != 0; i++) {
			sleep(1);
		}
		if (stat(PREFIX "/usr", &st) != 0) {
			return 0;               /* (an image without the package manager) */
		}
		tweaks = stamp(tweak_dirs, sizeof(tweak_dirs) / sizeof(tweak_dirs[0]));
		daemons = stamp(daemon_dirs, 1);
		write_programs();
		start_daemons();
		for (;;) {
			long long now;

			sleep(20);
			if ((now = stamp(tweak_dirs, sizeof(tweak_dirs) / sizeof(tweak_dirs[0]))) != tweaks) {
				sleep(2);       /* (a package manager writes several files) */
				tweaks = stamp(tweak_dirs, sizeof(tweak_dirs) / sizeof(tweak_dirs[0]));
				write_programs();
			}
			if ((now = stamp(daemon_dirs, 1)) != daemons) {
				sleep(2);
				daemons = stamp(daemon_dirs, 1);
				start_daemons();
			}
		}
	}
	if (strcmp(what, "programs") == 0) {
		write_programs();
	} else {
		start_daemons();
	}
	return 0;
}

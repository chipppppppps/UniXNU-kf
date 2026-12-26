/*
 * Choicy's rules in the tweak loader (inject_tweaks.c), kept apart so that they can be tried on the build machine
 * (workbench/choicy_test.c).
 *
 * CHOICY (opa334's Choicy, MIT; its Tweak.c load_process_info / should_load_dylib, read and followed here, the
 * preferences never written): Choicy refuses tweaks from inside the process by hooking dyld's dlopen. Its rules are
 * also applied here, before anything is opened, so they hold even where its hooks cannot be made:
 *   - the process is an application when its executable's directory ends in .app, an extension in .appex, else a
 *     daemon; an application or extension is looked up by its bundle identifier (CFBundleIdentifier of the
 *     Info.plist beside the executable) in appSettings, a daemon by its
 *     executable's file name in daemonSettings, of com.opa334.choicyprefs.plist (in the prefix's
 *     /var/mobile/Library/Preferences, where Choicy's settings pane writes it);
 *   - globalDeniedTweaks: never opened, unless the process's overwriteGlobalTweakConfiguration (or the environment's
 *     CHOICY_OVERWRITE_GLOBAL_TWEAK_CONFIGURATION_OVERRIDE=1) says otherwise;
 *   - tweakInjectionDisabled: none (unless _ChoicyInjectionEnabledFromSpringBoard, "Launch with Tweaks");
 *   - customTweakConfigurationEnabled with allowDenyMode 1 (the default): only allowedTweaks; 2: all but
 *     deniedTweaks. CHOICY_ALLOWED_TWEAKS_OVERRIDE / CHOICY_DENIED_TWEAKS_OVERRIDE (names separated by ":") take
 *     the place of the process's lists;
 *   - names are the dylib's file name without .dylib; only a "tweak" is judged (a list whose Filter has a non-empty
 *     array); "   Choicy" itself is always opened, and PreferenceLoader and preferred in Settings, ChoicySB in
 *     SpringBoard.
 * ElleKit itself opens nothing in a process started with _SafeMode=1 or _MSSafeMode=1 (how ChoicySB disables an
 * application it launches): neither does the loader.
 */
#ifndef CHOICY_H
#define CHOICY_H

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHOICY_DYLIB_NAME       "   Choicy"

/* ---- Choicy ------------------------------------------------------------------------------------------ */

struct choicy_list {
	bool set;                       /* (Choicy tells "no list" from an empty one: an empty allow list allows none) */
	int n;
	char **v;
};

enum { CHOICY_BINARY, CHOICY_APP, CHOICY_PLUGIN };

struct choicy {
	int type;
	char bundle[256];               /* applications and extensions */
	char exe[256];                  /* the executable's file name */
	bool disabled;
	struct choicy_list allowed, denied, global_denied;
};

static bool
choicy_list_has(const struct choicy_list *list, const char *name)
{
	for (int i = 0; list->set && i < list->n; i++) {
		if (strcmp(list->v[i], name) == 0) {
			return true;
		}
	}
	return false;
}

static void
choicy_list_add(struct choicy_list *list, const char *name)
{
	char **more = realloc(list->v, sizeof(char *) * (size_t)(list->n + 1));
	char *copy = strdup(name);

	list->set = true;
	if (more == NULL || copy == NULL) {
		free(copy);
		if (more != NULL) {
			list->v = more;
		}
		return;
	}
	list->v = more;
	list->v[list->n++] = copy;
}

static void
choicy_list_free(struct choicy_list *list)
{
	for (int i = 0; i < list->n; i++) {
		free(list->v[i]);
	}
	free(list->v);
	memset(list, 0, sizeof(*list));
}

/* "a:b:c" (Choicy's environment overrides): a list, even an empty one, when the variable is there */
static void
choicy_list_from_env(struct choicy_list *list, const char *value)
{
	char *copy, *word, *rest;

	if (value == NULL || (copy = strdup(value)) == NULL) {
		return;
	}
	list->set = true;
	for (word = strtok_r(copy, ":", &rest); word != NULL; word = strtok_r(NULL, ":", &rest)) {
		choicy_list_add(list, word);
	}
	free(copy);
}

/* an array of strings: a list (its strings only) */
static void
choicy_list_from_cf(struct choicy_list *list, CFTypeRef array)
{
	if (array == NULL || CFGetTypeID(array) != CFArrayGetTypeID()) {
		return;
	}
	list->set = true;
	for (CFIndex i = 0, n = CFArrayGetCount(array); i < n; i++) {
		CFTypeRef item = CFArrayGetValueAtIndex(array, i);
		char text[256];

		if (item != NULL && CFGetTypeID(item) == CFStringGetTypeID() &&
		    CFStringGetCString(item, text, sizeof(text), kCFStringEncodingUTF8)) {
			choicy_list_add(list, text);
		}
	}
}

static CFTypeRef
choicy_get(CFTypeRef dict, const char *key)
{
	CFStringRef name;
	CFTypeRef value = NULL;

	if (dict == NULL || CFGetTypeID(dict) != CFDictionaryGetTypeID() ||
	    (name = CFStringCreateWithCString(NULL, key, kCFStringEncodingUTF8)) == NULL) {
		return NULL;
	}
	value = CFDictionaryGetValue(dict, name);
	CFRelease(name);
	return value;
}

static CFTypeRef
choicy_get_dict(CFTypeRef dict, const char *key)
{
	CFTypeRef value = choicy_get(dict, key);

	return value != NULL && CFGetTypeID(value) == CFDictionaryGetTypeID() ? value : NULL;
}

/* a boolean as Choicy's plist_dict_get_bool takes one: true/false, or a number (not 0) */
static bool
choicy_bool(CFTypeRef dict, const char *key)
{
	CFTypeRef value = choicy_get(dict, key);
	long long number = 0;

	if (value == NULL) {
		return false;
	}
	if (CFGetTypeID(value) == CFBooleanGetTypeID()) {
		return CFBooleanGetValue(value);
	}
	return CFGetTypeID(value) == CFNumberGetTypeID() && CFNumberGetValue(value, kCFNumberLongLongType, &number) && number != 0;
}

static int
choicy_process_type(const char *exe_path)
{
	const char *slash = strrchr(exe_path, '/');
	size_t dir = slash != NULL ? (size_t)(slash - exe_path) : 0;

	if (dir >= 6 && strncmp(slash - 6, ".appex", 6) == 0) {
		return CHOICY_PLUGIN;
	}
	if (dir >= 4 && strncmp(slash - 4, ".app", 4) == 0) {
		return CHOICY_APP;
	}
	return CHOICY_BINARY;
}

/*
 * The rules for this process: exe_path its executable, bundle its main bundle's identifier (or NULL), prefs Choicy's
 * preferences (a dictionary, or NULL when there are none: then only the environment counts).
 */
static void
choicy_load(struct choicy *c, const char *exe_path, const char *bundle, CFTypeRef prefs)
{
	const char *slash = strrchr(exe_path, '/');
	CFTypeRef process = NULL;
	const char *overwrite;

	memset(c, 0, sizeof(*c));
	c->type = choicy_process_type(exe_path);
	snprintf(c->exe, sizeof(c->exe), "%s", slash != NULL ? slash + 1 : exe_path);
	if ((c->type == CHOICY_APP || c->type == CHOICY_PLUGIN) && bundle != NULL) {
		snprintf(c->bundle, sizeof(c->bundle), "%s", bundle);
	}
	choicy_list_from_env(&c->denied, getenv("CHOICY_DENIED_TWEAKS_OVERRIDE"));
	choicy_list_from_env(&c->allowed, getenv("CHOICY_ALLOWED_TWEAKS_OVERRIDE"));
	if (prefs == NULL || CFGetTypeID(prefs) != CFDictionaryGetTypeID()) {
		return;
	}
	if (c->bundle[0] != 0) {
		process = choicy_get_dict(choicy_get_dict(prefs, "appSettings"), c->bundle);
	} else {
		process = choicy_get_dict(choicy_get_dict(prefs, "daemonSettings"), c->exe);
	}
	overwrite = getenv("CHOICY_OVERWRITE_GLOBAL_TWEAK_CONFIGURATION_OVERRIDE");
	if (!(overwrite != NULL ? strcmp(overwrite, "1") == 0 : process != NULL && choicy_bool(process, "overwriteGlobalTweakConfiguration"))) {
		choicy_list_from_cf(&c->global_denied, choicy_get(prefs, "globalDeniedTweaks"));
	}
	if (c->denied.set || c->allowed.set || process == NULL) {
		return;
	}
	c->disabled = getenv("_ChoicyInjectionEnabledFromSpringBoard") == NULL && choicy_bool(process, "tweakInjectionDisabled");
	if (choicy_bool(process, "customTweakConfigurationEnabled")) {
		CFTypeRef mode_value = choicy_get(process, "allowDenyMode");
		long long mode = 1;

		if (mode_value != NULL && CFGetTypeID(mode_value) == CFNumberGetTypeID()) {
			CFNumberGetValue(mode_value, kCFNumberLongLongType, &mode);
		}
		if (mode == 2) {
			choicy_list_from_cf(&c->denied, choicy_get(process, "deniedTweaks"));
		} else if (mode == 1) {
			choicy_list_from_cf(&c->allowed, choicy_get(process, "allowedTweaks"));
		}
	}
}

/* Does Choicy say nothing against it here? Otherwise *why says what does. name: the dylib's name without .dylib */
static bool
choicy_allows(const struct choicy *c, const char *name, bool is_tweak, const char **why)
{
	*why = NULL;
	if (strcmp(name, CHOICY_DYLIB_NAME) == 0 || !is_tweak) {
		return true;
	}
	if (c->type == CHOICY_APP && c->bundle[0] != 0) {
		if (strcmp(c->bundle, "com.apple.Preferences") == 0 && (strcmp(name, "PreferenceLoader") == 0 || strcmp(name, "preferred") == 0)) {
			return true;
		}
		if (strcmp(c->bundle, "com.apple.springboard") == 0 && strcmp(name, "ChoicySB") == 0) {
			return true;
		}
	}
	if (c->disabled) {
		*why = "tweak injection disabled";
	} else if (choicy_list_has(&c->global_denied, name)) {
		*why = "denied globally";
	} else if (c->allowed.set && !choicy_list_has(&c->allowed, name)) {
		*why = "not on the allow list";
	} else if (c->denied.set && choicy_list_has(&c->denied, name)) {
		*why = "on the deny list";
	}
	return *why == NULL;
}

static void
choicy_free(struct choicy *c)
{
	choicy_list_free(&c->allowed);
	choicy_list_free(&c->denied);
	choicy_list_free(&c->global_denied);
}

/* _SafeMode=1 or _MSSafeMode=1 in the environment (ElleKit: atoi() == 1) */
static bool
substrate_safe_mode(void)
{
	const char *ms = getenv("_MSSafeMode"), *safe = getenv("_SafeMode");

	return (ms != NULL && atoi(ms) == 1) || (safe != NULL && atoi(safe) == 1);
}

#endif

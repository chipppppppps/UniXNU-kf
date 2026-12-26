/*
 * The order in which the tweak loader (inject_tweaks.c) opens tweaks, kept apart so that it can be tried on the
 * build machine (workbench/tweak_order_test.c).
 *
 * ORDER. As ElleKit's injector (injector/injector.c, tweaks_iterate, MIT): scandir() of TweakInject keeping the
 * *.dylib entries, sorted by alphasort2 (-strcoll) and walked from the end -- so in ascending strcoll() order of the
 * whole file name, ".dylib" included. A process that never calls setlocale() is in the "C" locale, where strcoll is
 * strcmp: bytewise. A name with leading blanks (Choicy's "   Choicy.dylib") comes before every letter. ElleKit reads
 * the one directory; ours reads both of tweak_dirs and takes a name found in both once (the first directory's),
 * then sorts them all together. A dylib without a .plist beside it is passed over, as there.
 *
 * TWEAK MANAGERS. A list with IsTweakManager true (Choicy's) is not opened where its Filter matches: ElleKit keeps it
 * and opens it just before the first other tweak it opens in that process -- so it is in place, with its hooks, when
 * that tweak loads -- and never in a process where no other tweak is opened.
 *
 * (Only the order and the managers are ElleKit's here: which tweak a Filter takes is still judged as Substrate does,
 * inject_tweaks.c wanted_here, and tweaks are opened RTLD_NOW | RTLD_GLOBAL as before, where ElleKit uses RTLD_LAZY.)
 */
#ifndef TWEAK_ORDER_H
#define TWEAK_ORDER_H

#include <dirent.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

/* ---- the order ------------------------------------------------------------------------------------- */

struct tweak_candidate {
	char file[256];                 /* NAME.dylib */
	unsigned dir;                   /* index into the directories it was found in */
};

static int
tweak_candidate_order(const void *a, const void *b)
{
	return strcmp(((const struct tweak_candidate *)a)->file, ((const struct tweak_candidate *)b)->file);
}

/*
 * Every NAME.dylib of the directories (a later directory that is a link is skipped: usually it leads to the first;
 * a name already found is not taken again), in ElleKit's order. *count is set; the array is malloc'd (NULL: none).
 */
static struct tweak_candidate *
tweak_candidates(const char *const *dirs, unsigned ndirs, int *count)
{
	struct tweak_candidate *list = NULL;
	int n = 0, cap = 0;

	for (unsigned d = 0; d < ndirs; d++) {
		struct stat st;
		struct dirent *entry;
		DIR *dir;

		if (d > 0 && lstat(dirs[d], &st) == 0 && S_ISLNK(st.st_mode)) {
			continue;
		}
		if ((dir = opendir(dirs[d])) == NULL) {
			continue;
		}
		while ((entry = readdir(dir)) != NULL) {
			size_t len = strlen(entry->d_name);
			bool seen = false;

			if (len < 6 || len >= sizeof(list[0].file) || strcmp(entry->d_name + len - 6, ".dylib") != 0) {
				continue;
			}
			for (int i = 0; i < n && !seen; i++) {
				seen = strcmp(list[i].file, entry->d_name) == 0;
			}
			if (seen) {
				continue;
			}
			if (n == cap) {
				struct tweak_candidate *more = realloc(list, sizeof(*list) * (size_t)(cap = cap ? cap * 2 : 32));

				if (more == NULL) {
					break;
				}
				list = more;
			}
			memcpy(list[n].file, entry->d_name, len + 1);
			list[n].dir = d;
			n++;
		}
		closedir(dir);
	}
	if (n > 1) {
		qsort(list, (size_t)n, sizeof(*list), tweak_candidate_order);
	}
	*count = n;
	return list;
}

#define MAX_TWEAK_MANAGERS 20           /* (ElleKit's MAX_TWEAKMANAGERS) */

/*
 * ElleKit's opening sequence over the candidates in order: wanted[i] (its Filter takes this process), manager[i]
 * (IsTweakManager). A manager is held back and opened just before the next tweak that is not one; a tweak that is not
 * a manager is opened where it is. out[] gets the indexes in the order they are to be opened; the count is returned.
 */
static int
tweak_open_sequence(const bool *wanted, const bool *manager, int n, int *out)
{
	int held[MAX_TWEAK_MANAGERS], nheld = 0, nout = 0;

	for (int i = 0; i < n; i++) {
		if (!wanted[i]) {
			continue;
		}
		if (manager[i]) {
			if (nheld < MAX_TWEAK_MANAGERS) {
				held[nheld++] = i;
			}
			continue;
		}
		for (int k = 0; k < nheld; k++) {
			out[nout++] = held[k];
		}
		nheld = 0;
		out[nout++] = i;
	}
	return nout;
}

#endif

#include "detector.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define MAX_READ ((size_t)1024 * 1024)   /* first 1 MiB only */

/* H = -sum(p * log2(p)) over bytes with p > 0 */
static double entropy_from_counts(const size_t counts[256], size_t total)
{
    if (total == 0)
        return 0.0;

    double h = 0.0;
    for (int i = 0; i < 256; i++) {
        if (counts[i] == 0)
            continue;
        double p = (double)counts[i] / (double)total;
        h -= p * log2(p);
    }
    return h;
}

double shannon_entropy(const uint8_t *buf, size_t len)
{
    if (buf == NULL || len == 0)
        return 0.0;

    size_t counts[256] = {0};
    for (size_t i = 0; i < len; i++)
        counts[buf[i]]++;

    return entropy_from_counts(counts, len);
}

int looks_encrypted(const char *path, double threshold)
{
    if (path == NULL)
        return -1;

    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0)
        return -1;

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }

    size_t counts[256] = {0};
    size_t total = 0;
    uint8_t buf[4096];

    while (total < MAX_READ) {
        size_t want = MAX_READ - total;
        if (want > sizeof buf)
            want = sizeof buf;

        ssize_t n = read(fd, buf, want);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            close(fd);
            return -1;
        }
        if (n == 0)
            break;

        for (ssize_t i = 0; i < n; i++)
            counts[buf[i]]++;
        total += (size_t)n;
    }
    close(fd);

    if (total == 0)
        return 0;

    return entropy_from_counts(counts, total) >= threshold ? 1 : 0;
}

size_t scan_dir(const char *dir, double threshold,
                char **flagged, size_t max)
{
    if (dir == NULL || flagged == NULL || max == 0)
        return 0;

    DIR *d = opendir(dir);
    if (d == NULL)
        return 0;

    size_t count = 0;
    size_t dir_len = strlen(dir);
    struct dirent *ent;

    while (count < max && (ent = readdir(d)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0)
            continue;

        size_t name_len = strlen(ent->d_name);
        char *path = malloc(dir_len + 1 + name_len + 1);
        if (path == NULL)
            break;

        memcpy(path, dir, dir_len);
        path[dir_len] = '/';
        memcpy(path + dir_len + 1, ent->d_name, name_len + 1);

        struct stat st;
        if (lstat(path, &st) != 0 || !S_ISREG(st.st_mode)) {
            free(path);
            continue;
        }

        if (looks_encrypted(path, threshold) == 1)
            flagged[count++] = path;
        else
            free(path);
    }

    closedir(d);
    return count;
} 

/* === Bonus: low -> high entropy jump detection == */

#include <time.h>

typedef struct {
    char  *path;      /* malloc'd, free with snapshot_free */
    double entropy;
    time_t mtime;
} snap_entry;

/* Entropy (first 1 MiB) and mtime of a regular file. 0 ok, -1 error. */
static int file_entropy(const char *path, double *out, time_t *mtime)
{
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0)
        return -1;

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }

    size_t counts[256] = {0};
    size_t total = 0;
    uint8_t buf[4096];

    while (total < MAX_READ) {
        size_t want = MAX_READ - total;
        if (want > sizeof buf)
            want = sizeof buf;

        ssize_t n = read(fd, buf, want);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            close(fd);
            return -1;
        }
        if (n == 0)
            break;

        for (ssize_t i = 0; i < n; i++)
            counts[buf[i]]++;
        total += (size_t)n;
    }
    close(fd);

    *out = entropy_from_counts(counts, total);
    *mtime = st.st_mtime;
    return 0;
}

/* Record path/entropy/mtime of the regular files directly inside dir.
 * Never writes more than max entries. Returns the number stored. */
size_t snapshot_dir(const char *dir, snap_entry *out, size_t max)
{
    if (dir == NULL || out == NULL || max == 0)
        return 0;

    DIR *d = opendir(dir);
    if (d == NULL)
        return 0;

    size_t count = 0;
    size_t dir_len = strlen(dir);
    struct dirent *ent;

    while (count < max && (ent = readdir(d)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0)
            continue;

        size_t name_len = strlen(ent->d_name);
        char *path = malloc(dir_len + 1 + name_len + 1);
        if (path == NULL)
            break;

        memcpy(path, dir, dir_len);
        path[dir_len] = '/';
        memcpy(path + dir_len + 1, ent->d_name, name_len + 1);

        struct stat st;
        double h;
        time_t mt;
        if (lstat(path, &st) != 0 || !S_ISREG(st.st_mode) ||
            file_entropy(path, &h, &mt) != 0) {
            free(path);
            continue;
        }

        out[count].path = path;
        out[count].entropy = h;
        out[count].mtime = mt;
        count++;
    }

    closedir(d);
    return count;
}

void snapshot_free(snap_entry *s, size_t n)
{
    for (size_t i = 0; i < n; i++)
        free(s[i].path);
}

/* Returns 1 if at least min_files files went from entropy <= low (before)
 * to entropy >= high (after), and all of those files were modified within
 * `window` seconds of each other. Otherwise 0. */
int dir_suspicious(const snap_entry *before, size_t nb,
                   const snap_entry *after, size_t na,
                   double low, double high,
                   time_t window, size_t min_files)
{
    if (min_files == 0)
        min_files = 1;

    size_t jumped = 0;
    time_t oldest = 0, newest = 0;

    for (size_t i = 0; i < na; i++) {
        if (after[i].entropy < high)
            continue;

        for (size_t j = 0; j < nb; j++) {
            if (strcmp(before[j].path, after[i].path) != 0)
                continue;

            if (before[j].entropy <= low) {
                if (jumped == 0 || after[i].mtime < oldest)
                    oldest = after[i].mtime;
                if (jumped == 0 || after[i].mtime > newest)
                    newest = after[i].mtime;
                jumped++;
            }
            break;
        }
    }

    return jumped >= min_files && (newest - oldest) <= window;
}

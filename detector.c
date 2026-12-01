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

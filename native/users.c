/* User and group lookups through the C library, as Go's os/user does
 * when it is built with cgo: getpwnam_r, getpwuid_r, getgrnam_r,
 * getgrgid_r and getgrouplist, so NSS is honoured; getspnam_r reads the
 * shadow entry.
 *
 * A lookup returns its fields with a NUL byte after each and sets the
 * code to 0, to -1 when there is no such entry, or to the errno the C
 * library reported. Bytes that are not UTF-8 become U+FFFD. */

#define _GNU_SOURCE

#include <errno.h>
#include <grp.h>
#include <pwd.h>
#include <shadow.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "foundation/library.h"

enum {
    USERS_NAME = 4096,
    USERS_LIMIT = 1 << 20,
    USERS_GROUPS = 2048
};

typedef struct {
    char *data;
    size_t length;
    size_t size;
} users_text;

static int users_put(users_text *out, const char *data, size_t length) {
    if (out->length + length + 1 > out->size) {
        size_t size = out->size == 0 ? 256 : out->size;
        char *grown;
        while (out->length + length + 1 > size) {
            size *= 2;
        }
        grown = realloc(out->data, size);
        if (grown == NULL) {
            return ENOMEM;
        }
        out->data = grown;
        out->size = size;
    }
    memcpy(out->data + out->length, data, length);
    out->length += length;
    out->data[out->length] = '\0';
    return 0;
}

static size_t users_sequence(const unsigned char *at, size_t left) {
    size_t need;
    size_t index;
    uint32_t value;
    if (at[0] < 0x80) {
        return 1;
    }
    if (at[0] >= 0xc2 && at[0] <= 0xdf) {
        need = 2;
        value = at[0] & 0x1f;
    } else if (at[0] >= 0xe0 && at[0] <= 0xef) {
        need = 3;
        value = at[0] & 0x0f;
    } else if (at[0] >= 0xf0 && at[0] <= 0xf4) {
        need = 4;
        value = at[0] & 0x07;
    } else {
        return 0;
    }
    if (need > left) {
        return 0;
    }
    for (index = 1; index < need; ++index) {
        if ((at[index] & 0xc0) != 0x80) {
            return 0;
        }
        value = (value << 6) | (at[index] & 0x3f);
    }
    if ((need == 3 && value < 0x800) || (need == 4 && value < 0x10000) ||
        value > 0x10ffff || (value >= 0xd800 && value <= 0xdfff)) {
        return 0;
    }
    return need;
}

static int users_field(users_text *out, const char *value) {
    const unsigned char *at = (const unsigned char *)(value == NULL ? "" : value);
    size_t left = strlen((const char *)at);
    int status;
    while (left > 0) {
        size_t step = users_sequence(at, left);
        if (step == 0) {
            status = users_put(out, "\xef\xbf\xbd", 3);
            step = 1;
        } else {
            status = users_put(out, (const char *)at, step);
        }
        if (status != 0) {
            return status;
        }
        at += step;
        left -= step;
    }
    return users_put(out, "", 1);
}

static int users_number(users_text *out, unsigned long value) {
    char digits[32];
    snprintf(digits, sizeof(digits), "%lu", value);
    return users_field(out, digits);
}

static fdn_string users_result(users_text *out, int32_t *code) {
    fdn_string value;
    char *copy;
    if (*code != 0 || out->data == NULL) {
        free(out->data);
        return fdn_string_static("", 0);
    }
    copy = fdn_alloc(out->length + 1);
    memcpy(copy, out->data, out->length + 1);
    value.data = copy;
    value.length = out->length;
    value.owned = 1;
    free(out->data);
    return value;
}

static int users_c_text(const fdn_string *value, char *out, size_t size) {
    if (value == NULL || value->length >= size ||
        memchr(value->data, '\0', value->length) != NULL) {
        return ENAMETOOLONG;
    }
    memcpy(out, value->data, value->length);
    out[value->length] = '\0';
    return 0;
}

static size_t users_buffer_size(int name) {
    long size = sysconf(name);
    if (size == -1) {
        return 1024;
    }
    if (size <= 0 || size > USERS_LIMIT) {
        return USERS_LIMIT;
    }
    return (size_t)size;
}

/* Looks a user up by name, or by id when by_id is set. */
fdn_string users_passwd(const fdn_string *name, int32_t by_id, uint32_t id,
                        int32_t *code) {
    char key[USERS_NAME];
    struct passwd entry;
    struct passwd *found = NULL;
    size_t size = users_buffer_size(_SC_GETPW_R_SIZE_MAX);
    char *buffer = NULL;
    users_text out = {0};
    int status;
    *code = 0;
    if (!by_id && users_c_text(name, key, sizeof(key)) != 0) {
        *code = -1;
        return fdn_string_static("", 0);
    }
    for (;;) {
        char *grown = realloc(buffer, size);
        if (grown == NULL) {
            free(buffer);
            *code = ENOMEM;
            return fdn_string_static("", 0);
        }
        buffer = grown;
        status = by_id ? getpwuid_r((uid_t)id, &entry, buffer, size, &found)
                       : getpwnam_r(key, &entry, buffer, size, &found);
        if (status != ERANGE) {
            break;
        }
        size *= 2;
        if (size > USERS_LIMIT) {
            free(buffer);
            *code = -2;
            return fdn_string_static("", 0);
        }
    }
    if (status == ENOENT || (status == 0 && found == NULL)) {
        free(buffer);
        *code = -1;
        return fdn_string_static("", 0);
    }
    if (status != 0) {
        free(buffer);
        *code = status;
        return fdn_string_static("", 0);
    }
    *code = users_number(&out, (unsigned long)entry.pw_uid);
    if (*code == 0) *code = users_number(&out, (unsigned long)entry.pw_gid);
    if (*code == 0) *code = users_field(&out, entry.pw_name);
    if (*code == 0) *code = users_field(&out, entry.pw_gecos);
    if (*code == 0) *code = users_field(&out, entry.pw_dir);
    free(buffer);
    return users_result(&out, code);
}

/* Returns the password field of a user's shadow entry. Reading it needs
 * the privileges /etc/shadow asks for; without them the code is the
 * errno the C library gave. */
fdn_string users_shadow(const fdn_string *name, int32_t *code) {
    char key[USERS_NAME];
    struct spwd entry;
    struct spwd *found = NULL;
    size_t size = 1024;
    char *buffer = NULL;
    users_text out = {0};
    int status;
    *code = 0;
    if (users_c_text(name, key, sizeof(key)) != 0) {
        *code = -1;
        return fdn_string_static("", 0);
    }
    for (;;) {
        char *grown = realloc(buffer, size);
        if (grown == NULL) {
            free(buffer);
            *code = ENOMEM;
            return fdn_string_static("", 0);
        }
        buffer = grown;
        errno = 0;
        status = getspnam_r(key, &entry, buffer, size, &found);
        if (status != ERANGE) {
            break;
        }
        size *= 2;
        if (size > USERS_LIMIT) {
            free(buffer);
            *code = -2;
            return fdn_string_static("", 0);
        }
    }
    if (status == ENOENT || (status == 0 && found == NULL)) {
        free(buffer);
        *code = -1;
        return fdn_string_static("", 0);
    }
    if (status != 0) {
        free(buffer);
        *code = status;
        return fdn_string_static("", 0);
    }
    *code = users_field(&out, entry.sp_pwdp);
    free(buffer);
    return users_result(&out, code);
}

/* Looks a group up by name, or by id when by_id is set. */
fdn_string users_group(const fdn_string *name, int32_t by_id, uint32_t id,
                       int32_t *code) {
    char key[USERS_NAME];
    struct group entry;
    struct group *found = NULL;
    size_t size = users_buffer_size(_SC_GETGR_R_SIZE_MAX);
    char *buffer = NULL;
    users_text out = {0};
    int status;
    *code = 0;
    if (!by_id && users_c_text(name, key, sizeof(key)) != 0) {
        *code = -1;
        return fdn_string_static("", 0);
    }
    for (;;) {
        char *grown = realloc(buffer, size);
        if (grown == NULL) {
            free(buffer);
            *code = ENOMEM;
            return fdn_string_static("", 0);
        }
        buffer = grown;
        status = by_id ? getgrgid_r((gid_t)id, &entry, buffer, size, &found)
                       : getgrnam_r(key, &entry, buffer, size, &found);
        if (status != ERANGE) {
            break;
        }
        size *= 2;
        if (size > USERS_LIMIT) {
            free(buffer);
            *code = -2;
            return fdn_string_static("", 0);
        }
    }
    if (status == ENOENT || (status == 0 && found == NULL)) {
        free(buffer);
        *code = -1;
        return fdn_string_static("", 0);
    }
    if (status != 0) {
        free(buffer);
        *code = status;
        return fdn_string_static("", 0);
    }
    *code = users_number(&out, (unsigned long)entry.gr_gid);
    if (*code == 0) *code = users_field(&out, entry.gr_name);
    free(buffer);
    return users_result(&out, code);
}

/* Lists the groups of a user, primary group included, as getgrouplist
 * gives them. The code is -3 when there are more than 2048. */
fdn_string users_group_list(const fdn_string *name, uint32_t group,
                            int32_t *code) {
    char key[USERS_NAME];
    int count = 256;
    gid_t *list;
    users_text out = {0};
    int index;
    *code = 0;
    if (users_c_text(name, key, sizeof(key)) != 0) {
        *code = -2;
        return fdn_string_static("", 0);
    }
    list = malloc(sizeof(gid_t) * (size_t)count);
    if (list == NULL) {
        *code = ENOMEM;
        return fdn_string_static("", 0);
    }
    if (getgrouplist(key, (gid_t)group, list, &count) == -1) {
        gid_t *grown;
        if (count > USERS_GROUPS) {
            free(list);
            *code = -3;
            return fdn_string_static("", 0);
        }
        grown = realloc(list, sizeof(gid_t) * (size_t)count);
        if (grown == NULL) {
            free(list);
            *code = ENOMEM;
            return fdn_string_static("", 0);
        }
        list = grown;
        if (getgrouplist(key, (gid_t)group, list, &count) == -1) {
            free(list);
            *code = -2;
            return fdn_string_static("", 0);
        }
    }
    for (index = 0; index < count && *code == 0; ++index) {
        *code = users_number(&out, (unsigned long)list[index]);
    }
    free(list);
    if (count == 0 && *code == 0) {
        return fdn_string_static("", 0);
    }
    return users_result(&out, code);
}

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#define KSU_DIR "/data/adb/ksu"
#define ALLOWLIST_PATH KSU_DIR "/.allowlist"
#define FEATURE_PATH KSU_DIR "/.feature_config"
#define KSU_MAGIC 0x7f4b5355u
#define PROFILE_VERSION 4u
#define FEATURE_VERSION 1u
#define MAX_PACKAGE_NAME 256
#define MAX_GROUPS 32
#define SELINUX_DOMAIN 64

struct root_profile {
    int32_t uid;
    int32_t gid;
    uint32_t groups_count;
    int32_t groups[MAX_GROUPS];
    struct { uint64_t effective, permitted, inheritable; } capabilities;
    char selinux_domain[SELINUX_DOMAIN];
    int32_t namespaces;
    uint64_t flags;
};
struct non_root_profile { bool umount_modules; };
struct app_profile {
    uint32_t version;
    char key[MAX_PACKAGE_NAME];
    int32_t curr_uid;
    bool allow_su;
    union {
        struct {
            bool use_default;
            char template_name[MAX_PACKAGE_NAME];
            struct root_profile profile;
        } rp_config;
        struct {
            bool use_default;
            struct non_root_profile profile;
        } nrp_config;
    };
};
_Static_assert(sizeof(struct app_profile) == 784, "app_profile size");
_Static_assert(offsetof(struct app_profile, curr_uid) == 260, "curr_uid offset");
_Static_assert(offsetof(struct app_profile, allow_su) == 264, "allow_su offset");
_Static_assert(offsetof(struct app_profile, rp_config) == 272, "union offset");

static int read_all(const char *path, uint8_t **out, size_t *len)
{
    FILE *f = fopen(path, "rb");
    if (!f) return errno == ENOENT ? 1 : -1;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return -1; }
    long size = ftell(f);
    if (size < 0 || size > (16L << 20)) { fclose(f); return -1; }
    rewind(f);
    uint8_t *buf = malloc((size_t)size + 1);
    if (!buf) { fclose(f); return -1; }
    if (size > 0 && fread(buf, 1, (size_t)size, f) != (size_t)size) { free(buf); fclose(f); return -1; }
    fclose(f);
    *out = buf; *len = (size_t)size;
    return 0;
}

static int write_all_atomic(const char *path, const uint8_t *buf, size_t len)
{
    char tmp[256];
    snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return -1;
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, buf + off, len - off);
        if (n < 0) { if (errno == EINTR) continue; close(fd); unlink(tmp); return -1; }
        off += (size_t)n;
    }
    if (fsync(fd) != 0) { close(fd); unlink(tmp); return -1; }
    close(fd);
    if (rename(tmp, path) != 0) { unlink(tmp); return -1; }
    chmod(path, 0644);
    return 0;
}

static void ensure_dir(void)
{
    mkdir("/data/adb", 0700);
    mkdir(KSU_DIR, 0700);
}

static int cmd_allowlist_add(const char *key, long uid_long)
{
    if (!key || !key[0] || uid_long < 0 || uid_long > 200000) return 2;
    int32_t uid = (int32_t)uid_long;
    ensure_dir();
    uint8_t *data = NULL; size_t len = 0;
    int rc = read_all(ALLOWLIST_PATH, &data, &len);
    if (rc < 0) { fprintf(stderr, "read allowlist: %s\n", strerror(errno)); return 1; }
    if (rc == 1) {
        len = 0; data = NULL;
    } else {
        if (len < 8 || (len - 8) % sizeof(struct app_profile) != 0) {
            fprintf(stderr, "allowlist invalid size %zu\n", len); free(data); return 1;
        }
        uint32_t magic, ver;
        memcpy(&magic, data, 4); memcpy(&ver, data + 4, 4);
        if (magic != KSU_MAGIC || ver != PROFILE_VERSION) {
            fprintf(stderr, "allowlist unexpected magic/version %08x/%u\n", magic, ver);
            free(data); return 1;
        }
    }
    size_t records = rc == 0 ? (len - 8) / sizeof(struct app_profile) : 0;
    struct app_profile *found = NULL;
    for (size_t i = 0; i < records; i++) {
        struct app_profile *p = (struct app_profile *)(data + 8 + i * sizeof(struct app_profile));
        if (p->curr_uid == uid) { found = p; break; }
    }
    if (!found) {
        uint8_t *grown = realloc(data, len + 8 + sizeof(struct app_profile));
        if (!grown) { free(data); return 1; }
        data = grown;
        if (len == 0) {
            uint32_t magic = KSU_MAGIC, ver = PROFILE_VERSION;
            memcpy(data, &magic, 4); memcpy(data + 4, &ver, 4); len = 8;
        }
        found = (struct app_profile *)(data + len);
        memset(found, 0, sizeof(*found));
        len += sizeof(struct app_profile);
    }
    found->version = PROFILE_VERSION;
    memset(found->key, 0, sizeof(found->key));
    strncpy(found->key, key, sizeof(found->key) - 1);
    found->curr_uid = uid;
    found->allow_su = true;
    found->rp_config.use_default = true;
    rc = write_all_atomic(ALLOWLIST_PATH, data, len);
    if (rc == 0) printf("allowlist+ %s uid=%d (records=%zu)\n", key, uid,
                        (len - 8) / sizeof(struct app_profile));
    else fprintf(stderr, "write allowlist: %s\n", strerror(errno));
    free(data);
    return rc == 0 ? 0 : 1;
}

static int cmd_allowlist_show(void)
{
    uint8_t *data = NULL; size_t len = 0;
    int rc = read_all(ALLOWLIST_PATH, &data, &len);
    if (rc != 0) { printf("allowlist absent\n"); return 0; }
    if (len < 8) { printf("allowlist invalid\n"); free(data); return 1; }
    printf("allowlist records=%zu\n", (len - 8) / sizeof(struct app_profile));
    for (size_t i = 0; i < (len - 8) / sizeof(struct app_profile); i++) {
        struct app_profile *p = (struct app_profile *)(data + 8 + i * sizeof(struct app_profile));
        printf("  key=%s uid=%d allow_su=%d use_default=%d\n", p->key, p->curr_uid,
               p->allow_su ? 1 : 0, p->rp_config.use_default ? 1 : 0);
    }
    free(data); return 0;
}

static int cmd_feature_set(uint32_t id, uint64_t value)
{
    ensure_dir();
    uint8_t *data = NULL; size_t len = 0;
    int rc = read_all(FEATURE_PATH, &data, &len);
    if (rc < 0) { fprintf(stderr, "read feature config: %s\n", strerror(errno)); return 1; }
    uint32_t count = 0;
    if (rc == 0) {
        if (len < 12) { fprintf(stderr, "feature config too small\n"); free(data); return 1; }
        uint32_t magic, ver;
        memcpy(&magic, data, 4); memcpy(&ver, data + 4, 4); memcpy(&count, data + 8, 4);
        if (magic != KSU_MAGIC || ver != FEATURE_VERSION || len != 12 + (size_t)count * 12) {
            fprintf(stderr, "feature config invalid magic/version/len\n"); free(data); return 1;
        }
    } else {
        len = 12; data = calloc(1, len);
        if (!data) return 1;
        uint32_t magic = KSU_MAGIC, ver = FEATURE_VERSION;
        memcpy(data, &magic, 4); memcpy(data + 4, &ver, 4); count = 0;
    }
    int found = -1;
    for (uint32_t i = 0; i < count; i++) {
        uint32_t entry_id;
        memcpy(&entry_id, data + 12 + (size_t)i * 12, 4);
        if (entry_id == id) { found = (int)i; break; }
    }
    if (found < 0) {
        uint8_t *grown = realloc(data, len + 12);
        if (!grown) { free(data); return 1; }
        data = grown;
        memcpy(data + len, &id, 4); memcpy(data + len + 4, &value, 8);
        len += 12; count++;
        memcpy(data + 8, &count, 4);
    } else {
        memcpy(data + 12 + (size_t)found * 12 + 4, &value, 8);
    }
    rc = write_all_atomic(FEATURE_PATH, data, len);
    if (rc == 0) printf("feature id=%u value=%llu\n", id, (unsigned long long)value);
    else fprintf(stderr, "write feature config: %s\n", strerror(errno));
    free(data);
    return rc == 0 ? 0 : 1;
}

static int cmd_prepare(long uid_long, int avc_spoof_supported)
{
    if (uid_long < 0 || uid_long > 200000) return 2;
    int allow_rc = cmd_allowlist_add("com.rebirthroot", uid_long);
    ensure_dir();
    uint8_t *data = NULL; size_t len = 0;
    int rc = read_all(FEATURE_PATH, &data, &len);
    if (rc < 0) { fprintf(stderr, "read feature config: %s\n", strerror(errno)); return 1; }
    uint32_t count = 0;
    if (rc == 0) {
        if (len < 12) { fprintf(stderr, "feature config too small\n"); free(data); return 1; }
        uint32_t magic, ver;
        memcpy(&magic, data, 4); memcpy(&ver, data + 4, 4); memcpy(&count, data + 8, 4);
        if (magic != KSU_MAGIC || ver != FEATURE_VERSION || len != 12 + (size_t)count * 12) {
            fprintf(stderr, "feature config invalid magic/version/len\n"); free(data); return 1;
        }
    } else {
        len = 12; data = calloc(1, len);
        if (!data) return 1;
        uint32_t magic = KSU_MAGIC, ver = FEATURE_VERSION;
        memcpy(data, &magic, 4); memcpy(data + 4, &ver, 4); count = 0;
    }
    uint32_t ids[3] = { 0, 4, 10003 };          /* su_compat, selinux_hide, avc_spoof */
    uint64_t values[3] = { 1, 1, 0 };
    size_t entry_count = avc_spoof_supported ? 3 : 2;
    for (size_t k = 0; k < entry_count; k++) {
        uint32_t id = ids[k]; uint64_t value = values[k];
        int found = -1;
        for (uint32_t i = 0; i < count; i++) {
            uint32_t entry_id;
            memcpy(&entry_id, data + 12 + (size_t)i * 12, 4);
            if (entry_id == id) { found = (int)i; break; }
        }
        if (found < 0) {
            uint8_t *grown = realloc(data, len + 12);
            if (!grown) { free(data); return 1; }
            data = grown;
            memcpy(data + len, &id, 4); memcpy(data + len + 4, &value, 8);
            len += 12; count++;
            memcpy(data + 8, &count, 4);
        } else {
            memcpy(data + 12 + (size_t)found * 12 + 4, &value, 8);
        }
    }
    rc = write_all_atomic(FEATURE_PATH, data, len);
    free(data);
    if (rc != 0) { fprintf(stderr, "write feature config: %s\n", strerror(errno)); return 1; }
    printf("prepared com.rebirthroot uid=%ld\n", uid_long);
    return allow_rc == 0 ? 0 : 1;
}

static int cmd_feature_show(void)
{
    uint8_t *data = NULL; size_t len = 0;
    int rc = read_all(FEATURE_PATH, &data, &len);
    if (rc != 0) { printf("feature config absent\n"); return 0; }
    if (len < 12) { printf("feature config invalid\n"); free(data); return 1; }
    uint32_t count; memcpy(&count, data + 8, 4);
    printf("feature config count=%u\n", count);
    for (uint32_t i = 0; i < count && 12 + (size_t)(i + 1) * 12 <= len; i++) {
        uint32_t id; uint64_t value;
        memcpy(&id, data + 12 + (size_t)i * 12, 4);
        memcpy(&value, data + 12 + (size_t)i * 12 + 4, 8);
        printf("  id=%u value=%llu\n", id, (unsigned long long)value);
    }
    free(data); return 0;
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "usage: rebirth_su allowlist-add <package> <uid> | prepare <uid> <avc_spoof:0|1> | allowlist-show | feature-set <id> <value> | feature-show\n");
        return 2;
    }
    if (!strcmp(argv[1], "allowlist-add") && argc == 4)
        return cmd_allowlist_add(argv[2], strtol(argv[3], NULL, 10));
    if (!strcmp(argv[1], "prepare") && (argc == 3 || argc == 4))
        return cmd_prepare(strtol(argv[2], NULL, 10), argc == 4 ? atoi(argv[3]) : 1);
    if (!strcmp(argv[1], "allowlist-show")) return cmd_allowlist_show();
    if (!strcmp(argv[1], "feature-set") && argc == 4)
        return cmd_feature_set((uint32_t)strtoul(argv[2], NULL, 10), strtoull(argv[3], NULL, 10));
    if (!strcmp(argv[1], "feature-show")) return cmd_feature_show();
    fprintf(stderr, "unknown/invalid arguments\n");
    return 2;
}

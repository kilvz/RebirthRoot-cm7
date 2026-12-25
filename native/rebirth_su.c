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
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>
#include <elf.h>

#ifndef __NR_init_module
#define __NR_init_module 105
#endif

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

#define MAX_UNDEF_SYMS 512
#define SYM_HASH_SIZE 2048

struct pending_sym {
    char name[192];
    uint64_t sym_offset;
    int found;
};

static struct pending_sym g_pending[MAX_UNDEF_SYMS];
static int g_pending_count;
static int g_sym_hash[SYM_HASH_SIZE];

static uint32_t sym_hash_name(const char *s)
{
    uint32_t h = 2166136261u;
    while (*s) {
        h ^= (unsigned char)*s++;
        h *= 16777619u;
    }
    return h;
}

static void sym_hash_reset(void)
{
    for (int i = 0; i < SYM_HASH_SIZE; i++) g_sym_hash[i] = -1;
}

static int sym_hash_find(const char *name)
{
    uint32_t h = sym_hash_name(name) & (SYM_HASH_SIZE - 1);
    while (g_sym_hash[h] != -1) {
        int idx = g_sym_hash[h];
        if (strcmp(g_pending[idx].name, name) == 0) return idx;
        h = (h + 1) & (SYM_HASH_SIZE - 1);
    }
    return -1;
}

static void sym_hash_insert(int idx)
{
    uint32_t h = sym_hash_name(g_pending[idx].name) & (SYM_HASH_SIZE - 1);
    while (g_sym_hash[h] != -1) h = (h + 1) & (SYM_HASH_SIZE - 1);
    g_sym_hash[h] = idx;
}

static int read_kallsyms_sysctl(char *out, size_t out_len)
{
    FILE *f = fopen("/proc/sys/kernel/kptr_restrict", "r");
    if (!f) return -1;
    if (!fgets(out, (int)out_len, f)) { fclose(f); return -1; }
    fclose(f);
    size_t n = strlen(out);
    while (n > 0 && (out[n - 1] == '\n' || out[n - 1] == '\r' ||
                     out[n - 1] == ' ' || out[n - 1] == '\t')) {
        out[--n] = 0;
    }
    return n > 0 ? 0 : -1;
}

static int write_kallsyms_sysctl(const char *value)
{
    int fd = open("/proc/sys/kernel/kptr_restrict", O_WRONLY);
    if (fd < 0) return -1;
    ssize_t n = write(fd, value, strlen(value));
    int saved = errno;
    close(fd);
    errno = saved;
    return n == (ssize_t)strlen(value) ? 0 : -1;
}

static int resolve_pending_symbols(uint8_t *buf, int *missing_out)
{
    int resolved = 0;
    char kptr_old[32] = "2";
    int have_old = read_kallsyms_sysctl(kptr_old, sizeof(kptr_old)) == 0;
    int lowered = 0;

    /* Android may have kptr_restrict=2 (all-zero addresses even for root).
     * Temporarily lower it while reading /proc/kallsyms, then restore it. */
    if (write_kallsyms_sysctl("0") == 0) {
        lowered = 1;
    } else {
        fprintf(stderr, "insmod: cannot lower kptr_restrict: %s\n", strerror(errno));
    }

    FILE *kf = fopen("/proc/kallsyms", "r");
    if (!kf) {
        fprintf(stderr, "insmod: open kallsyms: %s\n", strerror(errno));
        if (lowered && have_old) write_kallsyms_sysctl(kptr_old);
        return -1;
    }

    char line[512];
    char trimmed[192];
    int saw_zero = 0;
    while (fgets(line, sizeof(line), kf)) {
        char *p = line;
        char *endp = NULL;
        unsigned long long addr = strtoull(p, &endp, 16);
        if (!endp || (*endp != ' ' && *endp != '\t')) continue;
        p = endp;
        while (*p == ' ' || *p == '\t') p++;
        if (*p == 0 || *p == '\n') continue;
        p++; /* symbol type */
        while (*p == ' ' || *p == '\t') p++;
        char *name = p;
        while (*p && *p != '\n' && *p != '\r' && *p != ' ' && *p != '\t') p++;
        *p = 0;
        if (!name[0]) continue;
        if (addr == 0) {
            if (!saw_zero) {
                fprintf(stderr, "insmod: kallsyms addresses hidden (kptr_restrict)\n");
                saw_zero = 1;
            }
            continue;
        }

        int idx = sym_hash_find(name);
        if (idx < 0) {
            const char *cut = strchr(name, '$');
            const char *llvm = strstr(name, ".llvm.");
            if (llvm && (!cut || llvm < cut)) cut = llvm;
            if (cut) {
                size_t n = (size_t)(cut - name);
                if (n > 0 && n < sizeof(trimmed)) {
                    memcpy(trimmed, name, n);
                    trimmed[n] = 0;
                    idx = sym_hash_find(trimmed);
                }
            }
        }
        if (idx >= 0 && !g_pending[idx].found) {
            uint64_t val = (uint64_t)addr;
            uint16_t shndx = (uint16_t)SHN_ABS;
            memcpy(buf + g_pending[idx].sym_offset + 6, &shndx, sizeof(shndx));
            memcpy(buf + g_pending[idx].sym_offset + 8, &val, sizeof(val));
            g_pending[idx].found = 1;
            resolved++;
            if (resolved == g_pending_count) break;
        }
    }
    fclose(kf);
    if (lowered && have_old) write_kallsyms_sysctl(kptr_old);

    int missing = 0, shown = 0;
    for (int i = 0; i < g_pending_count; i++) {
        if (!g_pending[i].found) {
            if (shown < 8) {
                fprintf(stderr, "insmod: unresolved symbol %s\n", g_pending[i].name);
            }
            shown++;
            missing++;
        }
    }
    if (missing > 8) {
        fprintf(stderr, "insmod: ... and %d more unresolved symbols\n", missing - 8);
    }
    *missing_out = missing;
    return resolved;
}

static int kmsg_open_at_end(void)
{
    int fd = open("/dev/kmsg", O_RDONLY | O_NONBLOCK);
    if (fd < 0) fd = open("/kmsg", O_RDONLY | O_NONBLOCK);
    if (fd < 0) return -1;
    (void)lseek(fd, 0, SEEK_END);
    return fd;
}

static int extract_required_vermagic(int fd, char *out, size_t out_len)
{
    if (fd < 0) return -1;
    char record[8192];
    char all[262144];
    size_t total = 0;
    for (;;) {
        ssize_t n = read(fd, record, sizeof(record));
        if (n <= 0) break;
        if (total + (size_t)n + 1 < sizeof(all)) {
            memcpy(all + total, record, (size_t)n);
            total += (size_t)n;
            all[total++] = '\n';
        }
    }
    all[total] = 0;
    const char *prefix = "version magic '";
    const char *sep = "' should be '";
    const char *p = all;
    char found[256];
    int found_ok = 0;
    while ((p = strstr(p, prefix)) != NULL) {
        p += strlen(prefix);
        const char *end1 = strstr(p, sep);
        if (!end1) break;
        const char *req = end1 + strlen(sep);
        const char *end2 = strchr(req, '\'');
        if (!end2) break;
        size_t len = (size_t)(end2 - req);
        if (len > 0 && len < sizeof(found)) {
            memcpy(found, req, len);
            found[len] = 0;
            found_ok = 1;
        }
        p = end2 + 1;
    }
    if (found_ok && strlen(found) < out_len) {
        strcpy(out, found);
        return 0;
    }
    return -1;
}

static int replace_vermagic_in_modinfo(uint8_t **buf_ptr, size_t *len_ptr,
                                       Elf64_Shdr *modinfo, const char *vermagic)
{
    uint8_t *buf = *buf_ptr;
    size_t old_len = (size_t)modinfo->sh_size;
    size_t old_off = (size_t)modinfo->sh_offset;
    if (old_off > *len_ptr || old_len > *len_ptr - old_off) return -1;

    size_t new_cap = old_len + strlen(vermagic) + 64;
    uint8_t *new_info = calloc(1, new_cap);
    if (!new_info) return -1;
    size_t pos = 0;
    int replaced = 0;
    size_t i = 0;
    while (i < old_len) {
        const char *entry = (const char *)(buf + old_off + i);
        size_t elen = strnlen(entry, old_len - i);
        if (elen > 0) {
            if (strncmp(entry, "vermagic=", 9) == 0) {
                if (!replaced) {
                    int w = snprintf((char *)new_info + pos, new_cap - pos,
                                     "vermagic=%s", vermagic);
                    if (w < 0) { free(new_info); return -1; }
                    pos += (size_t)w + 1;
                    replaced = 1;
                }
            } else {
                if (pos + elen + 1 > new_cap) {
                    new_cap = pos + elen + 1 + 64;
                    uint8_t *grown = realloc(new_info, new_cap);
                    if (!grown) { free(new_info); return -1; }
                    new_info = grown;
                }
                memcpy(new_info + pos, entry, elen);
                pos += elen;
                new_info[pos++] = 0;
            }
        }
        i += elen + 1;
    }
    if (!replaced) {
        size_t need = strlen(vermagic) + 16;
        if (pos + need > new_cap) {
            new_cap = pos + need;
            uint8_t *grown = realloc(new_info, new_cap);
            if (!grown) { free(new_info); return -1; }
            new_info = grown;
        }
        int w = snprintf((char *)new_info + pos, new_cap - pos,
                         "vermagic=%s", vermagic);
        if (w < 0) { free(new_info); return -1; }
        pos += (size_t)w + 1;
    }

    size_t align = (size_t)modinfo->sh_addralign;
    if (align < 1 || (align & (align - 1)) != 0) align = 1;
    size_t old_total = *len_ptr;
    size_t new_off = (old_total + align - 1) & ~(align - 1);
    size_t modinfo_hdr_off = (size_t)((uint8_t *)modinfo - buf);
    uint8_t *grown = realloc(buf, new_off + pos);
    if (!grown) { free(new_info); return -1; }
    if (new_off > old_total) memset(grown + old_total, 0, new_off - old_total);
    memcpy(grown + new_off, new_info, pos);
    free(new_info);
    *buf_ptr = grown;
    *len_ptr = new_off + pos;
    Elf64_Shdr *new_modinfo = (Elf64_Shdr *)(grown + modinfo_hdr_off);
    new_modinfo->sh_offset = new_off;
    new_modinfo->sh_size = pos;
    return 0;
}

static int cmd_insmod(const char *path, int argc, char **argv)
{
    char **exec_argv = NULL;
    int param_count = argc;
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--exec") == 0) {
            param_count = i;
            if (i + 1 < argc) exec_argv = &argv[i + 1];
            break;
        }
    }

    FILE *f = fopen(path, "rb");
    if (!f) { fprintf(stderr, "insmod: open %s: %s\n", path, strerror(errno)); return 1; }
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return 1; }
    long fsize = ftell(f);
    if (fsize <= (long)sizeof(Elf64_Ehdr) || fsize > (64L << 20)) { fclose(f); return 1; }
    rewind(f);
    uint8_t *buf = malloc((size_t)fsize);
    if (!buf) { fclose(f); return 1; }
    if (fread(buf, 1, (size_t)fsize, f) != (size_t)fsize) { free(buf); fclose(f); return 1; }
    fclose(f);
    size_t len = (size_t)fsize;

    Elf64_Ehdr *eh = (Elf64_Ehdr *)buf;
    if (memcmp(eh->e_ident, ELFMAG, SELFMAG) != 0 || eh->e_ident[EI_CLASS] != ELFCLASS64) {
        fprintf(stderr, "insmod: not ELF64\n"); free(buf); return 1;
    }
    if (eh->e_shoff > len || eh->e_shnum == 0 ||
        eh->e_shoff + (uint64_t)eh->e_shnum * eh->e_shentsize > len) {
        fprintf(stderr, "insmod: bad section headers\n"); free(buf); return 1;
    }
    Elf64_Shdr *sh = (Elf64_Shdr *)(buf + eh->e_shoff);
    Elf64_Shdr *symsh = NULL, *strsh = NULL, *modinfo = NULL;
    Elf64_Shdr *shstr = (eh->e_shstrndx < eh->e_shnum) ? &sh[eh->e_shstrndx] : NULL;
    for (int i = 0; i < eh->e_shnum; i++) {
        if (sh[i].sh_type == SHT_SYMTAB) {
            symsh = &sh[i];
            if (sh[i].sh_link < eh->e_shnum) strsh = &sh[sh[i].sh_link];
        }
        if (shstr && shstr->sh_offset + shstr->sh_size <= len) {
            const char *sname = (const char *)(buf + shstr->sh_offset + sh[i].sh_name);
            if (strcmp(sname, ".modinfo") == 0) modinfo = &sh[i];
        }
    }
    if (!symsh || !strsh) { fprintf(stderr, "insmod: no symtab\n"); free(buf); return 1; }
    if (symsh->sh_offset + symsh->sh_size > len || strsh->sh_offset + strsh->sh_size > len) {
        fprintf(stderr, "insmod: symbol table outside file\n"); free(buf); return 1;
    }

    sym_hash_reset();
    g_pending_count = 0;
    size_t entsize = symsh->sh_entsize ? symsh->sh_entsize : sizeof(Elf64_Sym);
    if (entsize < sizeof(Elf64_Sym)) entsize = sizeof(Elf64_Sym);
    size_t nsyms = (size_t)(symsh->sh_size / entsize);
    for (size_t i = 0; i < nsyms; i++) {
        size_t off = (size_t)symsh->sh_offset + i * entsize;
        if (off + sizeof(Elf64_Sym) > len) break;
        Elf64_Sym *sym = (Elf64_Sym *)(buf + off);
        if (sym->st_shndx != SHN_UNDEF || sym->st_name == 0) continue;
        if (sym->st_name >= strsh->sh_size) continue;
        const char *namestr = (const char *)(buf + strsh->sh_offset + sym->st_name);
        if (!namestr[0]) continue;
        int existing = sym_hash_find(namestr);
        if (existing >= 0) {
            g_pending[existing].sym_offset = off;
            continue;
        }
        if (g_pending_count >= MAX_UNDEF_SYMS) {
            fprintf(stderr, "insmod: too many undefined symbols\n");
            free(buf);
            return 1;
        }
        if (strlen(namestr) >= sizeof(g_pending[0].name)) continue;
        int idx = g_pending_count++;
        strcpy(g_pending[idx].name, namestr);
        g_pending[idx].sym_offset = off;
        g_pending[idx].found = 0;
        sym_hash_insert(idx);
    }

    int missing = 0;
    int resolved = 0;
    if (g_pending_count > 0) {
        int r = resolve_pending_symbols(buf, &missing);
        if (r < 0) { free(buf); return 1; }
        resolved = r;
    }

    char params[1024];
    params[0] = 0;
    for (int i = 0; i < param_count; i++) {
        size_t cur = strlen(params);
        if (cur + strlen(argv[i]) + 2 >= sizeof(params)) break;
        if (cur) strcat(params, " ");
        strcat(params, argv[i]);
    }

    int kmsg_fd = kmsg_open_at_end();
    long ret = syscall(__NR_init_module, buf, len, params);
    if (ret != 0) {
        int first_errno = errno;
        char vermagic[256];
        if (modinfo && extract_required_vermagic(kmsg_fd, vermagic, sizeof(vermagic)) == 0) {
            if (replace_vermagic_in_modinfo(&buf, &len, modinfo, vermagic) == 0) {
                ret = syscall(__NR_init_module, buf, len, params);
                if (ret != 0) {
                    fprintf(stderr, "insmod: init_module retry failed: %s (vermagic=%s)\n",
                            strerror(errno), vermagic);
                }
            } else {
                fprintf(stderr, "insmod: vermagic rewrite failed\n");
            }
        } else {
            fprintf(stderr, "insmod: init_module failed: %s\n", strerror(first_errno));
        }
    }
    if (kmsg_fd >= 0) close(kmsg_fd);
    free(buf);
    if (ret != 0) return 1;
    printf("insmod: loaded %s (syms=%d, missing=%d)\n", path, resolved, missing);
    printf("REBIRTH_SU_LOADED\n");
    fflush(stdout);
    if (exec_argv) {
        if (exec_argv[0][0] == 0) {
            fprintf(stderr, "insmod: empty --exec target\n");
            return 1;
        }
        execv(exec_argv[0], exec_argv);
        fprintf(stderr, "insmod: exec %s failed: %s\n", exec_argv[0], strerror(errno));
        return 1;
    }
    return 0;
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
    if (!strcmp(argv[1], "insmod") && argc >= 3)
        return cmd_insmod(argv[2], argc - 3, argv + 3);
    if (!strcmp(argv[1], "allowlist-show")) return cmd_allowlist_show();
    if (!strcmp(argv[1], "feature-set") && argc == 4)
        return cmd_feature_set((uint32_t)strtoul(argv[2], NULL, 10), strtoull(argv[3], NULL, 10));
    if (!strcmp(argv[1], "feature-show")) return cmd_feature_show();
    fprintf(stderr, "unknown/invalid arguments\n");
    return 2;
}

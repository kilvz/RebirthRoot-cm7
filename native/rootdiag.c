#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <inttypes.h>
#include <limits.h>
#include <sched.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef __NR_faccessat
#define __NR_faccessat 48
#endif
#ifndef __NR_fchownat
#define __NR_fchownat 54
#endif
#ifndef __NR_gettid
#define __NR_gettid 178
#endif

static inline uint64_t cntfrq(void) {
    uint64_t v;
    __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(v));
    return v;
}

/*
 * Exact ARM64 syscall timing sequence used by Duck Detector's
 * ksu_syscall_timing_native_bridge.cpp: ISB around both CNTVCT reads and the
 * same raw syscall ABI. Keeping this identical matters because the difference
 * between faccessat and fchownat is only a few counter ticks.
 */
__attribute__((noinline)) static long timed_syscall(uint64_t number, uint64_t a0,
                                                    uint64_t a1, uint64_t a2,
                                                    uint64_t a3, uint64_t a4,
                                                    uint64_t *ticks) {
    uint64_t begin, end;
    __asm__ volatile("isb\n\tmrs %0, cntvct_el0\n\tisb"
                     : "=r"(begin)
                     :
                     : "memory");
    register uint64_t x0 __asm__("x0") = a0;
    register uint64_t x1 __asm__("x1") = a1;
    register uint64_t x2 __asm__("x2") = a2;
    register uint64_t x3 __asm__("x3") = a3;
    register uint64_t x4 __asm__("x4") = a4;
    register uint64_t x8 __asm__("x8") = number;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x8)
                     : "memory", "cc");
    __asm__ volatile("isb\n\tmrs %0, cntvct_el0\n\tisb"
                     : "=r"(end)
                     :
                     : "memory");
    *ticks = end - begin;
    return (long)x0;
}

static int cmp_u64(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

static uint64_t pct(const uint64_t *s, size_t n, double p) {
    double idx = p * (double)(n - 1);
    size_t lo = (size_t)idx;
    size_t hi = lo + 1 < n ? lo + 1 : lo;
    return s[lo] + (uint64_t)((double)(s[hi] - s[lo]) * (idx - (double)lo));
}

enum call_kind {
    CALL_FACCESSAT_INVALID,
    CALL_FCHOWNAT_INVALID,
    CALL_FACCESSAT_VALID,
    CALL_FCHOWNAT_VALID,
    CALL_GETTID,
    CALL_DUCK_FACCESSAT_NEG1,
    CALL_DUCK_FCHOWNAT_NEG1
};

static long do_call(enum call_kind k, const char *path, uint64_t *ticks) {
    switch (k) {
    case CALL_FACCESSAT_INVALID:
        /* faccessat(dirfd, path, mode=8 invalid, flags=0) */
        return timed_syscall(__NR_faccessat, (uint64_t)AT_FDCWD,
                             (uint64_t)(uintptr_t)path, 8, 0, 0, ticks);
    case CALL_FCHOWNAT_INVALID:
        /* fchownat(dirfd, path, -1, -1, flags=0x40 invalid) */
        return timed_syscall(__NR_fchownat, (uint64_t)AT_FDCWD,
                             (uint64_t)(uintptr_t)path, (uint64_t)-1,
                             (uint64_t)-1, 0x40, ticks);
    case CALL_FACCESSAT_VALID:
        return timed_syscall(__NR_faccessat, (uint64_t)AT_FDCWD,
                             (uint64_t)(uintptr_t)path, 4, 0, 0, ticks);
    case CALL_FCHOWNAT_VALID:
        return timed_syscall(__NR_fchownat, (uint64_t)AT_FDCWD,
                             (uint64_t)(uintptr_t)path, (uint64_t)-1,
                             (uint64_t)-1, 0, ticks);
    case CALL_DUCK_FACCESSAT_NEG1:
        /* Duck Detector: faccessat(-1, NULL, -1, 0) */
        return timed_syscall(__NR_faccessat, (uint64_t)-1, 0, (uint64_t)-1,
                             0, 0, ticks);
    case CALL_DUCK_FCHOWNAT_NEG1:
        /* Duck Detector: fchownat(-1, NULL, 0, 0, -1) */
        return timed_syscall(__NR_fchownat, (uint64_t)-1, 0, 0, 0,
                             (uint64_t)-1, ticks);
    case CALL_GETTID:
    default:
        return timed_syscall(__NR_gettid, 0, 0, 0, 0, 0, ticks);
    }
}

static const char *kind_name(enum call_kind k) {
    switch (k) {
    case CALL_FACCESSAT_INVALID: return "faccessat_mode8";
    case CALL_FCHOWNAT_INVALID: return "fchownat_flags0x40";
    case CALL_FACCESSAT_VALID: return "faccessat_valid_mode4";
    case CALL_FCHOWNAT_VALID: return "fchownat_valid_flags0";
    case CALL_GETTID: return "gettid";
    case CALL_DUCK_FACCESSAT_NEG1: return "duck_faccessat_neg1";
    case CALL_DUCK_FCHOWNAT_NEG1: return "duck_fchownat_neg1";
    }
    return "unknown";
}

static int pin_cpu(int cpu) {
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    return sched_setaffinity(0, sizeof(set), &set);
}

/* Mirrors Duck Detector preferred_cpu(): highest-frequency allowed CPU,
 * falling back to the current/allowed CPU when cpufreq is unavailable. */
static int preferred_cpu(const cpu_set_t *allowed) {
    int best = -1;
    unsigned long best_freq = 0;
    for (int cpu = 0; cpu < CPU_SETSIZE; cpu++) {
        if (!CPU_ISSET(cpu, allowed)) continue;
        char path[128];
        snprintf(path, sizeof(path),
                 "/sys/devices/system/cpu/cpu%d/cpufreq/cpuinfo_max_freq", cpu);
        FILE *f = fopen(path, "r");
        unsigned long freq = 0;
        if (f) {
            if (fscanf(f, "%lu", &freq) != 1) freq = 0;
            fclose(f);
        }
        if (freq > best_freq) {
            best = cpu;
            best_freq = freq;
        }
    }
    if (best >= 0) return best;
    int cur = sched_getcpu();
    if (cur >= 0 && cur < CPU_SETSIZE && CPU_ISSET(cur, allowed)) return cur;
    for (int cpu = 0; cpu < CPU_SETSIZE; cpu++) {
        if (CPU_ISSET(cpu, allowed)) return cpu;
    }
    return -1;
}

static void run_pair(const char *label, enum call_kind a, enum call_kind b,
                     int cpu, size_t n, bool duck_rule) {
    uint64_t *ta = malloc(n * sizeof(uint64_t));
    uint64_t *tb = malloc(n * sizeof(uint64_t));
    if (!ta || !tb) {
        printf("TIMING label=%s error=oom\n", label);
        free(ta);
        free(tb);
        return;
    }
    const char *path = "/data/local/tmp/.rootdiag_probe";
    uint64_t ticks = 0;
    long ra = 0, rb = 0;
    for (int i = 0; i < 256; i++) {
        do_call(a, path, &ticks);
        do_call(b, path, &ticks);
    }
    /* Two consecutive loops, exactly like Duck Detector. */
    for (size_t i = 0; i < n; i++) {
        long r = do_call(a, path, &ticks);
        if (i == 0) ra = r;
        ta[i] = ticks;
    }
    for (size_t i = 0; i < n; i++) {
        long r = do_call(b, path, &ticks);
        if (i == 0) rb = r;
        tb[i] = ticks;
    }
    qsort(ta, n, sizeof(uint64_t), cmp_u64);
    qsort(tb, n, sizeof(uint64_t), cmp_u64);

    size_t anomalies = 0;
    for (size_t i = 0; i < n; i++) {
        /* Match Duck's unsigned comparison: access[i] > chown[i] + 1. */
        if (ta[i] > tb[i] + (uint64_t)1) anomalies++;
    }
    const char *verdict = "INFO";
    if (duck_rule) verdict = anomalies > 7000 ? "SUSPECT" : "PASS";
    printf("TIMING label=%s a=%s b=%s cpu=%d n=%zu anomalies=%zu threshold=7000 "
           "verdict=%s a_p50=%" PRIu64 " a_p99=%" PRIu64 " a_max=%" PRIu64
           " b_p50=%" PRIu64 " b_p99=%" PRIu64 " b_max=%" PRIu64
           " a_ret=%ld b_ret=%ld a_errno=%d b_errno=%d\n",
           label, kind_name(a), kind_name(b), cpu, n, anomalies, verdict,
           pct(ta, n, 0.50), pct(ta, n, 0.99), ta[n - 1],
           pct(tb, n, 0.50), pct(tb, n, 0.99), tb[n - 1],
           ra, rb,
           ra < 0 ? (int)(-ra) : 0, rb < 0 ? (int)(-rb) : 0);
    free(ta);
    free(tb);
}

static int drop_to_uid(uid_t uid) {
    if (setgroups(0, NULL) != 0) {
        fprintf(stderr, "ROOTDIAG_ASUID setgroups error=%d msg=\"%s\"\n",
                errno, strerror(errno));
        return -1;
    }
    if (setresgid(uid, uid, uid) != 0) {
        fprintf(stderr, "ROOTDIAG_ASUID setresgid error=%d msg=\"%s\"\n",
                errno, strerror(errno));
        return -1;
    }
    if (setresuid(uid, uid, uid) != 0) {
        fprintf(stderr, "ROOTDIAG_ASUID setresuid error=%d msg=\"%s\"\n",
                errno, strerror(errno));
        return -1;
    }
    return 0;
}

static int run_ksud_mark(const char *ksud, const char *op, pid_t pid) {
    char pidbuf[32];
    snprintf(pidbuf, sizeof(pidbuf), "%d", (int)pid);
    pid_t child = fork();
    if (child < 0) return -1;
    if (child == 0) {
        execl(ksud, ksud, "debug", "mark", op, pidbuf, (char *)NULL);
        _exit(127);
    }
    int status = 0;
    if (waitpid(child, &status, 0) != child) return -1;
    if (WIFEXITED(status) && WEXITSTATUS(status) == 0) return 0;
    return -1;
}

static int run_timing(int requested_cpu, long as_uid, size_t n,
                      const char *unmark_ksud) {
    cpu_set_t saved, allowed;
    CPU_ZERO(&saved);
    CPU_ZERO(&allowed);
    bool has_allowed = false;
    bool has_saved = sched_getaffinity(0, sizeof(saved), &saved) == 0;
    if (has_saved) {
        allowed = saved;
        has_allowed = true;
    } else {
        for (int c = 0; c < CPU_SETSIZE; c++) CPU_SET(c, &allowed);
        has_allowed = true;
    }
    int cpu = requested_cpu;
    if (cpu < 0 || !CPU_ISSET(cpu, &allowed)) {
        cpu = preferred_cpu(&allowed);
    }
    if (cpu < 0) cpu = sched_getcpu();
    bool bound = false;
    if (cpu >= 0) bound = pin_cpu(cpu) == 0;
    if (!bound) {
        printf("ROOTDIAG_PIN cpu=%d error=%d msg=\"%s\"\n",
               cpu, errno, strerror(errno));
    }
    uint64_t freq = cntfrq();
    uid_t drop_uid = (uid_t)as_uid;
    int unmark_rc = -2;
    if (unmark_ksud && unmark_ksud[0]) {
        if (geteuid() != 0) {
            unmark_rc = -3;
        } else {
            unmark_rc = run_ksud_mark(unmark_ksud, "unmark", getpid());
        }
        printf("ROOTDIAG_UNMARK ksud=%s pid=%d rc=%d\n",
               unmark_ksud, (int)getpid(), unmark_rc);
    }
    if (as_uid >= 0) {
        if (geteuid() != 0) {
            fprintf(stderr, "ROOTDIAG_ASUID requires root (euid=%d)\n", (int)geteuid());
            return 3;
        }
        if (drop_to_uid(drop_uid) != 0) return 3;
    }
    printf("ROOTDIAG_TIMING requested_cpu=%d pinned_cpu=%d bound=%d "
           "cntvct_freq_hz=%" PRIu64 " samples=%zu as_uid=%ld uid=%d euid=%d "
           "unmark_rc=%d\n",
           requested_cpu, cpu, bound ? 1 : 0, freq, n, as_uid,
           (int)getuid(), (int)geteuid(), unmark_rc);
    run_pair("duck_exact", CALL_DUCK_FACCESSAT_NEG1, CALL_DUCK_FCHOWNAT_NEG1,
             cpu, n, true);
    run_pair("valid_control", CALL_FACCESSAT_VALID, CALL_FCHOWNAT_VALID,
             cpu, n, false);
    run_pair("gettid_control", CALL_GETTID, CALL_GETTID, cpu, n, false);
    if (has_saved && bound) sched_setaffinity(0, sizeof(saved), &saved);
    return 0;
}

static const char *mode_type(mode_t m) {
    if (S_ISDIR(m)) return "dir";
    if (S_ISREG(m)) return "file";
    if (S_ISLNK(m)) return "symlink";
    if (S_ISCHR(m)) return "chr";
    if (S_ISBLK(m)) return "blk";
    if (S_ISFIFO(m)) return "fifo";
    if (S_ISSOCK(m)) return "sock";
    return "other";
}

static void print_quoted(const char *s) {
    putchar('"');
    for (; *s; s++) {
        if (*s == '"' || *s == '\\') putchar('\\');
        if (*s == '\n' || *s == '\r') putchar(' ');
        else putchar(*s);
    }
    putchar('"');
}

static void check_path(const char *path) {
    struct stat st;
    if (stat(path, &st) != 0) {
        int e = errno;
        printf("PATH path=");
        print_quoted(path);
        printf(" stat=ERR errno=%d msg=", e);
        print_quoted(strerror(e));
        printf(" open=SKIP\n");
        return;
    }
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    int oe = errno;
    printf("PATH path=");
    print_quoted(path);
    printf(" stat=OK type=%s mode=%04o uid=%u gid=%u open=%s",
           mode_type(st.st_mode), (unsigned)(st.st_mode & 07777),
           (unsigned)st.st_uid, (unsigned)st.st_gid, fd >= 0 ? "OK" : "ERR");
    if (fd < 0) printf(" open_errno=%d open_msg=", oe), print_quoted(strerror(oe));
    else close(fd);
    putchar('\n');
}

static void usage(const char *argv0) {
    fprintf(stderr,
            "usage: %s timing [--samples N] [--cpu N] [--as-uid N] [--unmark-ksud PATH] | "
            "paths [--as-uid N] <path>... | mountinfo [--as-uid N]\n",
            argv0);
}

static void check_mountinfo(void) {
    FILE *f = fopen("/proc/self/mountinfo", "r");
    if (!f) {
        printf("ROOTDIAG_MOUNTS uid=%d error=%d msg=\"%s\"\n",
               (int)getuid(), errno, strerror(errno));
        return;
    }
    char *line = NULL;
    size_t cap = 0;
    ssize_t len;
    int count = 0;
    int total = 0;
    while ((len = getline(&line, &cap, f)) > 0) {
        total++;
        char lower[4096];
        size_t n = (size_t)len < sizeof(lower) - 1 ? (size_t)len : sizeof(lower) - 1;
        for (size_t i = 0; i < n; i++) {
            char c = line[i];
            lower[i] = (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : c;
        }
        lower[n] = '\0';
        if (strstr(lower, "kazezygisk") || strstr(lower, "zygisk_vector") ||
            strstr(lower, "lspd") || strstr(lower, "magisk") ||
            strstr(lower, "kernelsu") || strstr(lower, "susfs") ||
            strstr(lower, "rebirthroot") || strstr(lower, "/adb/modules") ||
            strstr(lower, "big_brother")) {
            if (count < 100) {
                char *nl = strchr(line, '\n');
                if (nl) *nl = '\0';
                printf("MOUNT line=%s\n", line);
                count++;
            }
        }
    }
    free(line);
    fclose(f);
    printf("ROOTDIAG_MOUNTS uid=%d total=%d suspicious=%d\n",
           (int)getuid(), total, count);
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);
    if (argc < 2) {
        usage(argv[0]);
        return 2;
    }
    if (strcmp(argv[1], "timing") == 0) {
        size_t n = 10000;
        int cpu = -1;
        long as_uid = -1;
        const char *unmark_ksud = NULL;
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "--samples") == 0 && i + 1 < argc) {
                n = (size_t)strtoul(argv[++i], NULL, 10);
            } else if (strcmp(argv[i], "--cpu") == 0 && i + 1 < argc) {
                cpu = atoi(argv[++i]);
            } else if (strcmp(argv[i], "--as-uid") == 0 && i + 1 < argc) {
                as_uid = strtol(argv[++i], NULL, 10);
            } else if (strcmp(argv[i], "--unmark-ksud") == 0 && i + 1 < argc) {
                unmark_ksud = argv[++i];
            }
        }
        if (n < 100 || n > 200000) {
            fprintf(stderr, "invalid samples\n");
            return 2;
        }
        if (cpu < 0 || cpu > 64) cpu = -1;
        return run_timing(cpu, as_uid, n, unmark_ksud);
    }
    if (strcmp(argv[1], "paths") == 0) {
        long as_uid = -1;
        int first = 2;
        if (argc > 4 && strcmp(argv[2], "--as-uid") == 0) {
            as_uid = strtol(argv[3], NULL, 10);
            first = 4;
        }
        if (argc <= first) {
            usage(argv[0]);
            return 2;
        }
        if (as_uid >= 0) {
            if (geteuid() != 0) {
                fprintf(stderr, "ROOTDIAG_ASUID requires root (euid=%d)\n",
                        (int)geteuid());
                return 3;
            }
            if (drop_to_uid((uid_t)as_uid) != 0) return 3;
            printf("ROOTDIAG_PATHS as_uid=%ld uid=%d euid=%d\n",
                   as_uid, (int)getuid(), (int)geteuid());
        }
        for (int i = first; i < argc; i++) check_path(argv[i]);
        return 0;
    }
    if (strcmp(argv[1], "mountinfo") == 0) {
        long as_uid = -1;
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "--as-uid") == 0 && i + 1 < argc) {
                as_uid = strtol(argv[++i], NULL, 10);
            }
        }
        if (as_uid >= 0) {
            if (geteuid() != 0) {
                fprintf(stderr, "ROOTDIAG_ASUID requires root (euid=%d)\n",
                        (int)geteuid());
                return 3;
            }
            if (drop_to_uid((uid_t)as_uid) != 0) return 3;
        }
        printf("ROOTDIAG_MOUNTINFO as_uid=%ld uid=%d euid=%d\n",
               as_uid, (int)getuid(), (int)geteuid());
        check_mountinfo();
        return 0;
    }
    usage(argv[0]);
    return 2;
}

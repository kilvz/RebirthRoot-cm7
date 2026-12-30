#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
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
#include <unistd.h>

#ifndef __NR_faccessat
#define __NR_faccessat 48
#endif
#ifndef __NR_fchownat
#define __NR_fchownat 54
#endif
#ifndef __NR_faccessat2
#define __NR_faccessat2 439
#endif
#ifndef __NR_gettid
#define __NR_gettid 178
#endif

static inline uint64_t cntvct(void) {
    uint64_t v;
    __asm__ volatile("mrs %0, cntvct_el0" : "=r"(v));
    return v;
}

static inline long raw_syscall6(long nr, long a1, long a2, long a3,
                                long a4, long a5, long a6) {
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a1;
    register long x1 __asm__("x1") = a2;
    register long x2 __asm__("x2") = a3;
    register long x3 __asm__("x3") = a4;
    register long x4 __asm__("x4") = a5;
    register long x5 __asm__("x5") = a6;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                     : "memory");
    return x0;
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
    CALL_FACCESSAT2_INVALID,
    CALL_DUCK_FACCESSAT,
    CALL_DUCK_FCHOWNAT
};

static long do_call(enum call_kind k, const char *path) {
    switch (k) {
    case CALL_FACCESSAT_INVALID:
        return raw_syscall6(__NR_faccessat, AT_FDCWD, (long)path, 8, 0, 0, 0);
    case CALL_FCHOWNAT_INVALID:
        return raw_syscall6(__NR_fchownat, AT_FDCWD, (long)path, -1, -1, 0x40, 0);
    case CALL_FACCESSAT_VALID:
        return raw_syscall6(__NR_faccessat, AT_FDCWD, (long)path, 4, 0, 0, 0);
    case CALL_FCHOWNAT_VALID:
        return raw_syscall6(__NR_fchownat, AT_FDCWD, (long)path, -1, -1, 0, 0);
    case CALL_FACCESSAT2_INVALID:
        return raw_syscall6(__NR_faccessat2, AT_FDCWD, (long)path, 8, 0, 0, 0);
    case CALL_DUCK_FACCESSAT:
        return raw_syscall6(__NR_faccessat, -1, 0, -1, 0, 0, 0);
    case CALL_DUCK_FCHOWNAT:
        return raw_syscall6(__NR_fchownat, -1, 0, 0, 0, -1, 0);
    case CALL_GETTID:
    default:
        return raw_syscall6(__NR_gettid, 0, 0, 0, 0, 0, 0);
    }
}

static const char *kind_name(enum call_kind k) {
    switch (k) {
    case CALL_FACCESSAT_INVALID: return "faccessat_mode8";
    case CALL_FCHOWNAT_INVALID: return "fchownat_flags0x40";
    case CALL_FACCESSAT_VALID: return "faccessat_valid_mode4";
    case CALL_FCHOWNAT_VALID: return "fchownat_valid_flags0";
    case CALL_GETTID: return "gettid";
    case CALL_FACCESSAT2_INVALID: return "faccessat2_mode8";
    case CALL_DUCK_FACCESSAT: return "duck_faccessat_neg1";
    case CALL_DUCK_FCHOWNAT: return "duck_fchownat_neg1";
    }
    return "unknown";
}

static int pin_cpu(int cpu) {
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    return sched_setaffinity(0, sizeof(set), &set);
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
    long ra = 0, rb = 0;
    for (int i = 0; i < 256; i++) {
        do_call(a, path);
        do_call(b, path);
    }
    for (size_t i = 0; i < n; i++) {
        uint64_t t0 = cntvct();
        long r = do_call(a, path);
        uint64_t t1 = cntvct();
        if (i == 0) ra = r;
        ta[i] = t1 - t0;
    }
    for (size_t i = 0; i < n; i++) {
        uint64_t t0 = cntvct();
        long r = do_call(b, path);
        uint64_t t1 = cntvct();
        if (i == 0) rb = r;
        tb[i] = t1 - t0;
    }
    qsort(ta, n, sizeof(uint64_t), cmp_u64);
    qsort(tb, n, sizeof(uint64_t), cmp_u64);

    size_t anomalies = 0;
    uint64_t sdiff = 0;
    for (size_t i = 0; i < n; i++) {
        if (ta[i] > tb[i] + 1) anomalies++;
        sdiff += ta[i] >= tb[i] ? ta[i] - tb[i] : tb[i] - ta[i];
    }
    const char *verdict = "INFO";
    if (duck_rule) verdict = anomalies > 7000 ? "SUSPECT" : "PASS";
    printf("TIMING label=%s a=%s b=%s cpu=%d n=%zu anomalies=%zu threshold=7000 "
           "verdict=%s a_p50=%" PRIu64 " a_p99=%" PRIu64 " a_max=%" PRIu64
           " b_p50=%" PRIu64 " b_p99=%" PRIu64 " b_max=%" PRIu64
           " mean_delta=%.2f a_ret=%ld b_ret=%ld a_errno=%d b_errno=%d\n",
           label, kind_name(a), kind_name(b), cpu, n, anomalies, verdict,
           pct(ta, n, 0.50), pct(ta, n, 0.99), ta[n - 1],
           pct(tb, n, 0.50), pct(tb, n, 0.99), tb[n - 1],
           (double)sdiff / (double)n,
           ra, rb,
           ra < 0 ? (int)(-ra) : 0, rb < 0 ? (int)(-rb) : 0);
    free(ta);
    free(tb);
}

static int run_timing(int requested_cpu, size_t n) {
    int cur = sched_getcpu();
    if (pin_cpu(requested_cpu) != 0) {
        printf("ROOTDIAG_PIN cpu=%d error=%d msg=\"%s\"\n",
               requested_cpu, errno, strerror(errno));
    }
    printf("ROOTDIAG_TIMING uid=%d euid=%d entry_cpu=%d pinned_cpu=%d "
           "cntvct_freq_hz=13000000 samples=%zu\n",
           (int)getuid(), (int)geteuid(), cur, requested_cpu, n);
    run_pair("duck_exact", CALL_FACCESSAT_INVALID, CALL_FCHOWNAT_INVALID,
             requested_cpu, n, true);
    run_pair("duck_args", CALL_DUCK_FACCESSAT, CALL_DUCK_FCHOWNAT,
             requested_cpu, n, true);
    run_pair("faccessat2_control", CALL_FACCESSAT2_INVALID, CALL_FCHOWNAT_INVALID,
             requested_cpu, n, false);
    run_pair("valid_control", CALL_FACCESSAT_VALID, CALL_FCHOWNAT_VALID,
             requested_cpu, n, false);
    run_pair("gettid_control", CALL_GETTID, CALL_GETTID,
             requested_cpu, n, false);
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
    fprintf(stderr, "usage: %s timing [--samples N] [--cpu N] | paths <path>...\n", argv0);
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
        int cpu = 4;
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "--samples") == 0 && i + 1 < argc) {
                n = (size_t)strtoul(argv[++i], NULL, 10);
            } else if (strcmp(argv[i], "--cpu") == 0 && i + 1 < argc) {
                cpu = atoi(argv[++i]);
            }
        }
        if (n < 100 || n > 200000) {
            fprintf(stderr, "invalid samples\n");
            return 2;
        }
        if (cpu < 0 || cpu > 64) cpu = 4;
        return run_timing(cpu, n);
    }
    if (strcmp(argv[1], "paths") == 0) {
        if (argc < 3) {
            usage(argv[0]);
            return 2;
        }
        for (int i = 2; i < argc; i++) check_path(argv[i]);
        return 0;
    }
    usage(argv[0]);
    return 2;
}

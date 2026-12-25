// LD_PRELOAD hook that keeps the olean address pool free and maps oleans into it.
//
// Build: cc -O2 -Wall -Wextra -Werror -shared -fPIC -o libaegis_mmap_lock.so aegis_mmap_lock.c
//
// A constructor reserves the pool with PROT_NONE. Lean 4.36 maps each olean at its stored base
// with MAP_FIXED_NOREPLACE, which the kernel refuses on top of our own reservation, so adding
// MAP_FIXED alone would not help: the hook replaces NOREPLACE by MAP_FIXED and does the overlap
// check itself, in 64 KiB units. A unit is handed out only while our reservation covers it, so
// MAP_FIXED can never destroy a live mapping. Anything unusual degrades to the plain system
// call, after which Lean falls back to reading the file and relocating it.
//
// The hook only affects speed. It is not a security boundary.
//
// The reservation counts towards RLIMIT_AS. Under such a limit it fails and the hook stays
// inactive; limit memory with cgroups instead.
//
// AEGIS_MMAP_LOCK_STATS=1 prints counters to stderr at exit.

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#if !defined(__linux__) || !(defined(__x86_64__) || defined(__aarch64__))
#error "supported targets: Linux on x86_64 and aarch64"
#endif
#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif

// Must match crates/pmev-cas/src/relocator.rs; a unit test there compares these lines.
#define POOL_START 0x1000000000ULL
#define POOL_END 0x7000000000ULL
// Not reserved: PIE executables and their heap live here with 39-bit addresses on arm64.
#define HOLE_START 0x5500000000ULL
#define HOLE_END 0x6600000000ULL
#define UNIT 0x10000ULL

#define UNITS ((POOL_END - POOL_START) / UNIT)
#define EXPORT __attribute__((visibility("default")))

// Bit set: the unit is covered by our PROT_NONE reservation and holds no olean.
static _Atomic uint64_t free_units[UNITS / 64];
// Length in bytes of the olean mapping that starts at each unit. Untouched pages cost nothing.
static _Atomic uint64_t mapped_bytes[UNITS];
static size_t page_size;
static atomic_bool active;
static atomic_ulong count_mapped, count_conflict, count_released;

static void *sys_mmap(uint64_t addr, size_t len, int prot, int flags, int fd, off_t off) {
    return (void *)syscall(SYS_mmap, addr, len, prot, flags, fd, off);
}

// True if [addr, addr + len) is nonempty and lies inside one of the two pool windows.
static int in_pool(uint64_t addr, uint64_t len) {
    if (len == 0 || addr < POOL_START || addr >= POOL_END) return 0;
    uint64_t end = addr < HOLE_START ? HOLE_START : POOL_END;
    if (addr >= HOLE_START && addr < HOLE_END) return 0;
    return len <= end - addr;
}

static int touches_pool(uint64_t addr, uint64_t len) {
    return len != 0 && addr < POOL_END && (addr >= POOL_START || len > POOL_START - addr);
}

static uint64_t unit_of(uint64_t addr) { return (addr - POOL_START) / UNIT; }

// Mask of the bits of word `w` that belong to units [first, last).
static uint64_t word_mask(uint64_t w, uint64_t first, uint64_t last) {
    uint64_t mask = ~0ULL;
    if (w == first / 64) mask &= ~0ULL << (first % 64);
    if (w == last / 64) mask &= (1ULL << (last % 64)) - 1;
    return mask;
}

static void release_units(uint64_t first, uint64_t last) {
    for (uint64_t w = first / 64; w * 64 < last; w++)
        atomic_fetch_or(&free_units[w], word_mask(w, first, last));
}

static void drop_units(uint64_t first, uint64_t last) {
    for (uint64_t w = first / 64; w * 64 < last; w++)
        atomic_fetch_and(&free_units[w], ~word_mask(w, first, last));
}

// Atomically takes units [first, last); fails without side effects if any is not free.
static int claim_units(uint64_t first, uint64_t last) {
    for (uint64_t w = first / 64; w * 64 < last; w++) {
        uint64_t mask = word_mask(w, first, last);
        uint64_t old = atomic_load(&free_units[w]);
        do {
            if ((old & mask) != mask) {
                if (w * 64 > first) release_units(first, w * 64);
                return 0;
            }
        } while (!atomic_compare_exchange_weak(&free_units[w], &old, old & ~mask));
    }
    return 1;
}

// Forget units whose reservation someone else is about to replace or remove.
static void drop_range(uint64_t addr, uint64_t len) {
    uint64_t start = addr < POOL_START ? POOL_START : addr;
    uint64_t end = len > POOL_END - addr ? POOL_END : addr + len;
    drop_units(unit_of(start), unit_of(end + UNIT - 1));
}

static int reserve(uint64_t start, uint64_t end) {
    void *p = sys_mmap(start, end - start, PROT_NONE,
                       MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE | MAP_FIXED_NOREPLACE, -1, 0);
    if (p == MAP_FAILED) return 0;
    if ((uint64_t)p != start) {  // Linux before 4.17 treats the address as a hint
        syscall(SYS_munmap, p, end - start);
        errno = EEXIST;
        return 0;
    }
    release_units(unit_of(start), unit_of(end));
    return 1;
}

// Reserves the unit-aligned part of a gap between existing mappings.
static int reserve_gap(uint64_t start, uint64_t end) {
    start = (start + UNIT - 1) & ~(UNIT - 1);
    end &= ~(UNIT - 1);
    return start < end && reserve(start, end);
}

// Something already lives in the window: reserve around it, as listed in /proc/self/maps.
static int reserve_gaps(uint64_t start, uint64_t end) {
    int fd = (int)syscall(SYS_openat, AT_FDCWD, "/proc/self/maps", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    int reserved = 0;
    uint64_t cursor = start, value = 0, low = 0;
    enum { LOW, HIGH, REST } state = LOW;
    char buf[4096];
    long n;
    while ((n = syscall(SYS_read, fd, buf, sizeof buf)) > 0) {
        for (long i = 0; i < n; i++) {
            char ch = buf[i];
            if (ch == '\n') {
                state = LOW;
                value = 0;
            } else if (state == REST) {
                continue;
            } else if (ch >= '0' && ch <= '9') {
                value = value * 16 + (uint64_t)(ch - '0');
            } else if (ch >= 'a' && ch <= 'f') {
                value = value * 16 + (uint64_t)(ch - 'a' + 10);
            } else if (state == LOW) {
                low = value;
                value = 0;
                state = HIGH;
            } else {
                state = REST;
                // Mapping [low, value); entries are sorted by address.
                if (low > cursor && cursor < end)
                    reserved |= reserve_gap(cursor, low < end ? low : end);
                if (value > cursor) cursor = value;
            }
        }
    }
    syscall(SYS_close, fd);
    if (n == 0 && cursor < end) reserved |= reserve_gap(cursor, end);
    return reserved;
}

static int reserve_window(uint64_t start, uint64_t end) {
    if (reserve(start, end)) return 1;
    return errno == EEXIST && reserve_gaps(start, end);
}

__attribute__((constructor)) static void aegis_init(void) {
    int saved = errno;
    page_size = (size_t)sysconf(_SC_PAGESIZE);
    int low = reserve_window(POOL_START, HOLE_START);
    int high = reserve_window(HOLE_END, POOL_END);
    if (page_size <= UNIT) atomic_store(&active, low || high);
    errno = saved;
}

__attribute__((destructor)) static void aegis_report(void) {
    const char *want = getenv("AEGIS_MMAP_LOCK_STATS");
    if (want == NULL || want[0] != '1') return;
    char line[160];
    int n = snprintf(line, sizeof line,
                     "aegis_mmap_lock active=%d mapped=%lu conflict=%lu released=%lu\n",
                     (int)atomic_load(&active), atomic_load(&count_mapped),
                     atomic_load(&count_conflict), atomic_load(&count_released));
    if (n > 0 && write(STDERR_FILENO, line, (size_t)n) < 0) return;
}

static void *map_file(uint64_t addr, size_t len, int prot, int flags, int fd, off_t off) {
    int strict = flags & MAP_FIXED_NOREPLACE;
    uint64_t first = unit_of(addr), last = unit_of(addr + len + UNIT - 1);
    if (!claim_units(first, last)) {
        atomic_fetch_add(&count_conflict, 1);
        if (!strict) return sys_mmap(addr, len, prot, flags, fd, off);
        errno = EEXIST;
        return MAP_FAILED;
    }
    void *p = sys_mmap(addr, len, prot, (flags & ~MAP_FIXED_NOREPLACE) | MAP_FIXED, fd, off);
    if (p == MAP_FAILED) {
        // The kernel may have dropped the reservation already; keep the units only if it is back.
        int saved = errno;
        if (sys_mmap(addr, len, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE | MAP_FIXED,
                     -1, 0) != MAP_FAILED)
            release_units(first, last);
        errno = saved;
        return p;
    }
    atomic_store(&mapped_bytes[first], len);
    atomic_fetch_add(&count_mapped, 1);
    return p;
}

EXPORT void *mmap(void *hint, size_t len, int prot, int flags, int fd, off_t off) {
    uint64_t addr = (uint64_t)hint;
    if (atomic_load(&active)) {
        int fixed = (flags & MAP_FIXED) != 0;
        // Lean 4.36 passes NOREPLACE; older releases pass the base as a plain hint.
        if (!fixed && fd >= 0 && !(flags & MAP_ANONYMOUS) && addr % UNIT == 0 && in_pool(addr, len))
            return map_file(addr, len, prot, flags, fd, off);
        if (fixed && touches_pool(addr, len)) drop_range(addr, len);
    }
    return sys_mmap(addr, len, prot, flags, fd, off);
}

#undef mmap64
EXPORT void *mmap64(void *hint, size_t len, int prot, int flags, int fd, off_t off) {
    return mmap(hint, len, prot, flags, fd, off);
}

EXPORT int munmap(void *start, size_t len) {
    uint64_t addr = (uint64_t)start;
    if (!atomic_load(&active) || !touches_pool(addr, len) || addr % page_size != 0)
        return (int)syscall(SYS_munmap, addr, len);
    if (!in_pool(addr, len)) {
        drop_range(addr, len);
        return (int)syscall(SYS_munmap, addr, len);
    }
    // Put the reservation back in one step, so no other thread can take the range in between.
    if (sys_mmap(addr, len, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE | MAP_FIXED, -1,
                 0) == MAP_FAILED)
        return -1;
    // Only a whole olean mapping frees its units; after a partial unmap they stay taken.
    uint64_t expected = len;
    if (addr % UNIT == 0 &&
        atomic_compare_exchange_strong(&mapped_bytes[unit_of(addr)], &expected, 0)) {
        release_units(unit_of(addr), unit_of(addr + len + UNIT - 1));
        atomic_fetch_add(&count_released, 1);
    }
    return 0;
}

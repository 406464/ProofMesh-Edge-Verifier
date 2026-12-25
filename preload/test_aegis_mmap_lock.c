// Test for aegis_mmap_lock.c. Linux only.
//
//   cc -O2 -Wall -Wextra -Werror -pthread -o test_aegis test_aegis_mmap_lock.c
//   LD_PRELOAD=$PWD/libaegis_mmap_lock.so ./test_aegis

#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "line %d: %s (errno %d)\n", __LINE__, #c, errno); exit(1); } } while (0)
#define BASE ((char *)0x2000000000)
#define SIZE 100000

static int fd;

static char *map_at(char *at, size_t len) {
    return mmap(at, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_FIXED_NOREPLACE, fd, 0);
}

static void *race(void *wins) {
    for (int i = 0; i < 2000; i++) {
        char *at = BASE + 0x100000 * (i % 7);
        char *p = map_at(at, SIZE);
        if (p == MAP_FAILED) {
            CHECK(errno == EEXIST);
            continue;
        }
        CHECK(p == at && p[0] == 'x');
        p[0] = 'y';  // private to the winner; a second owner would see it
        CHECK(munmap(p, SIZE) == 0);
        ++*(long *)wins;
    }
    return NULL;
}

int main(void) {
    char block[SIZE];
    memset(block, 'x', sizeof block);
    char name[] = "/tmp/aegis-test-XXXXXX";
    fd = mkstemp(name);
    CHECK(fd >= 0 && unlink(name) == 0 && write(fd, block, SIZE) == SIZE);

    // The pool is reserved: the kernel itself refuses it.
    CHECK(syscall(SYS_mmap, BASE, 4096, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0) == -1 &&
          errno == EEXIST);

    char *p = map_at(BASE, SIZE);
    CHECK(p == BASE && p[SIZE - 1] == 'x');
    p[0] = 'z';
    // Overlaps never replace a live mapping.
    CHECK(map_at(BASE, SIZE) == MAP_FAILED && errno == EEXIST);
    CHECK(map_at(BASE + 0x10000, SIZE) == MAP_FAILED && errno == EEXIST);
    CHECK(map_at(BASE - 0x10000, SIZE) == MAP_FAILED && errno == EEXIST);
    CHECK(p[0] == 'z' && p[SIZE - 1] == 'x');
    // A failed overlap leaves its free neighbour usable.
    CHECK(map_at(BASE - 0x10000, 0x10000) == BASE - 0x10000 && munmap(BASE - 0x10000, 0x10000) == 0);

    // A plain hint, as older Lean releases use, is honoured too.
    char *q = mmap(BASE + 0x40000, SIZE, PROT_READ, MAP_PRIVATE, fd, 0);
    CHECK(q == BASE + 0x40000 && munmap(q, SIZE) == 0);

    // Unmapping restores the reservation, after which the slot works again.
    CHECK(munmap(p, SIZE) == 0);
    CHECK(syscall(SYS_mmap, BASE, 4096, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0) == -1);
    CHECK(map_at(BASE, SIZE) == BASE && BASE[0] == 'x');

    // A failing call (bad descriptor) reports the error and keeps the slot.
    char *r = BASE + 0x80000;
    CHECK(mmap(r, SIZE, PROT_READ, MAP_PRIVATE | MAP_FIXED_NOREPLACE, 9999, 0) == MAP_FAILED && errno == EBADF);
    CHECK(map_at(r, SIZE) == r && munmap(r, SIZE) == 0);

    // After a caller takes pool memory with MAP_FIXED, the hook must not map over it.
    char *own = mmap(BASE + 0x200000, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    CHECK(own == BASE + 0x200000);
    own[0] = 'o';
    CHECK(map_at(own, SIZE) == MAP_FAILED && errno == EEXIST && own[0] == 'o');

    // Outside the pool nothing changes.
    char *any = mmap(NULL, SIZE, PROT_READ, MAP_PRIVATE, fd, 0);
    CHECK(any != MAP_FAILED && any[0] == 'x' && munmap(any, SIZE) == 0);
    CHECK(mmap(NULL, 0, PROT_READ, MAP_PRIVATE, fd, 0) == MAP_FAILED && errno == EINVAL);
    CHECK(munmap(BASE + 1, 4096) == -1 && errno == EINVAL);

    // A forked child inherits mappings and reservation.
    pid_t child = fork();
    CHECK(child >= 0);
    if (child == 0) {
        CHECK(BASE[0] == 'x' && map_at(BASE, SIZE) == MAP_FAILED);
        CHECK(map_at(BASE + 0x300000, SIZE) == BASE + 0x300000);
        _exit(0);
    }
    int status;
    CHECK(waitpid(child, &status, 0) == child && status == 0);
    CHECK(munmap(BASE, SIZE) == 0);

    pthread_t threads[8];
    long wins[8] = {0}, total = 0;
    CHECK(munmap(BASE + 0x200000, 4096) == 0);
    for (int i = 0; i < 8; i++) CHECK(pthread_create(&threads[i], NULL, race, &wins[i]) == 0);
    for (int i = 0; i < 8; i++) CHECK(pthread_join(threads[i], NULL) == 0);
    for (int i = 0; i < 8; i++) total += wins[i];
    CHECK(total > 0);
    puts("ok");
    return 0;
}

// SPDX-License-Identifier: GPL-2.0
/* Native regression: real faults, fork COW, permission changes and address
 * reuse while a single mm retains its PMD projection domain.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/prctl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define PMD_BYTES (2UL << 20)
#define PAGE_BYTES 4096UL

static uint64_t pagemap_entry(int fd, unsigned char *p)
{
	uint64_t entry = 0;
	long bytes;

	bytes = syscall(__NR_pread64, fd, &entry, sizeof(entry),
			(uintptr_t)p / PAGE_BYTES * sizeof(entry));
	return bytes == sizeof(entry) ? entry : 0;
}

static int control(unsigned long op, const void *addr, size_t len)
{
	return syscall(__NR_prctl, PR_TANGRAM_MM_UPDATE, op, (unsigned long)addr, len, 0UL);
}

#define CHECK(expr) do { if (!(expr)) { \
	printf("# line %d: %s (errno %d)\n", __LINE__, #expr, errno); \
	return 1; } } while (0)

struct update_worker {
	unsigned char *base;
	size_t len;
	pthread_barrier_t barrier;
	int error;
};

#define LAYOUT_ROUNDS 32
static void *toggle_domain(void *arg)
{
	struct update_worker *w = arg;
	int i;

	for (i = 0; i < LAYOUT_ROUNDS; i++) {
		unsigned long op = i & 1 ? PR_TANGRAM_MM_DEFAULT : PR_TANGRAM_MM_CUSTOM;

		pthread_barrier_wait(&w->barrier);
		if (control(op, w->base, w->len))
			w->error = 1;
		pthread_barrier_wait(&w->barrier);
	}
	return NULL;
}

/* Start with a free two-page hint spanning adjacent PMDs. First expand
 * into the hole in place; a PROT_NONE neighbour then forces MAYMOVE to
 * select a destination. Check bytes and the native resize semantics.
 */
static int auto_layout_round(unsigned char *hint)
{
	unsigned char *p, *to;
	volatile unsigned char *probe;
	int flags = MAP_PRIVATE | MAP_ANONYMOUS;

	p = mmap(hint, 2 * PAGE_BYTES, PROT_READ | PROT_WRITE, flags, -1, 0);
	CHECK(p != MAP_FAILED);
	probe = p;
	CHECK(probe[0] == 0);
	/* Establish anon_vma on page one before page two's first read fault. */
	probe[0] = 73;
	CHECK(probe[PAGE_BYTES] == 0);
	CHECK(!mprotect(p, 2 * PAGE_BYTES, PROT_READ));
	CHECK(!mprotect(p, 2 * PAGE_BYTES, PROT_READ | PROT_WRITE));
	CHECK(mremap(p, 2 * PAGE_BYTES, PAGE_BYTES, 0) == p);
	CHECK(mremap(p, PAGE_BYTES, 2 * PAGE_BYTES, 0) == p);
	CHECK(mremap(p, 2 * PAGE_BYTES, PAGE_BYTES, 0) == p);
	CHECK(mmap(p + PAGE_BYTES, PAGE_BYTES, PROT_NONE,
		   flags | MAP_FIXED_NOREPLACE, -1, 0) == p + PAGE_BYTES);
	to = mremap(p, PAGE_BYTES, 2 * PAGE_BYTES, MREMAP_MAYMOVE);
	CHECK(to != MAP_FAILED && to != p && to[0] == 73 && !to[PAGE_BYTES]);
	CHECK(!munmap(to, 2 * PAGE_BYTES) && !munmap(p + PAGE_BYTES, PAGE_BYTES));
	return 0;
}

static int concurrent_auto_layout(void)
{
	struct update_worker w = { .len = 8 * PMD_BYTES };
	unsigned char *area, *hole;
	pthread_t thread;
	int i, failed = 0;

	area = mmap(NULL, w.len + PMD_BYTES, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	CHECK(area != MAP_FAILED);
	w.base = (void *)(((uintptr_t)area + PMD_BYTES - 1) & ~(PMD_BYTES - 1));
	hole = w.base + 2 * PMD_BYTES - PAGE_BYTES;
	/* Leave an entire PMD initially empty when the default provider yields it. */
	CHECK(!munmap(hole, PMD_BYTES + PAGE_BYTES));
	CHECK(!pthread_barrier_init(&w.barrier, NULL, 2));
	CHECK(!pthread_create(&thread, NULL, toggle_domain, &w));
	for (i = 0; i < LAYOUT_ROUNDS; i++) {
		pthread_barrier_wait(&w.barrier);
		if (!failed)
			failed = auto_layout_round(hole);
		pthread_barrier_wait(&w.barrier);
	}
	CHECK(!pthread_join(thread, NULL));
	CHECK(!pthread_barrier_destroy(&w.barrier));
	CHECK(!munmap(area, w.len + PMD_BYTES));
	if (!failed)
		CHECK(!w.error);
	return failed;
}

static int mapping_cow(void)
{
	size_t len = 2 * PMD_BYTES;
	unsigned char *area, *base, *to;
	int status, fds[2], pagemap, private_read = 0;
	uint64_t entry;
	pid_t child;

	area = mmap(NULL, len + PMD_BYTES, PROT_READ | PROT_WRITE,
		    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	CHECK(area != MAP_FAILED);
	base = (unsigned char *)(((uintptr_t)area + PMD_BYTES - 1) & ~(PMD_BYTES - 1));
	CHECK(syscall(__NR_madvise, base, len, MADV_NOHUGEPAGE) == 0 || errno == EINVAL);
	pagemap = open("/proc/self/pagemap", O_RDONLY);
	CHECK(*(volatile unsigned char *)(base + PAGE_BYTES) == 0);
	if (pagemap >= 0) {
		entry = pagemap_entry(pagemap, base + PAGE_BYTES);
		CHECK((entry >> 63) && !(entry & (1ULL << 56)));
	}
	base[0] = 13;
	CHECK(control(PR_TANGRAM_MM_CUSTOM, base + PAGE_BYTES, len) == -1 &&
	      errno == EINVAL);
	CHECK(control(PR_TANGRAM_MM_QUERY, base + PAGE_BYTES, 0) == 0);
	CHECK(control(PR_TANGRAM_MM_CUSTOM, base, len) == 0);
	CHECK(control(PR_TANGRAM_MM_DEFAULT, base, len - PAGE_BYTES) == -1 &&
	      errno == EINVAL);
	CHECK(control(PR_TANGRAM_MM_QUERY, base, 0) == 1);
	CHECK(control(PR_TANGRAM_MM_QUERY, base + len - 1, 0) == 1);
	CHECK(control(PR_TANGRAM_MM_QUERY, base + PMD_BYTES, 0) == 1);
	CHECK(*(volatile unsigned char *)(base + PMD_BYTES) == 0);
	if (pagemap >= 0) {
		entry = pagemap_entry(pagemap, base + PMD_BYTES);
		CHECK(entry >> 63);
		private_read = !!(entry & (1ULL << 56));
	}
	CHECK(control(PR_TANGRAM_MM_CUSTOM, base, PMD_BYTES) == -1 && errno == EBUSY);
	CHECK(!control(PR_TANGRAM_MM_QUERY, (void *)((uintptr_t)base - 1), 0));
	CHECK(pipe(fds) == 0);
	child = fork();
	CHECK(child >= 0);
	if (!child) {
		char go;

		if (read(fds[0], &go, 1) != 1 ||
		    control(PR_TANGRAM_MM_QUERY, base, 0) || base[0] != 13)
			_exit(1);
		base[0] = 27;
		_exit(base[0] == 27 ? 0 : 1);
	}
	/* The native child still maps the old folio. Force a real COW copy
	 * in the parent while its custom PMD is active.
	 */
	base[0] = 17;
	CHECK(write(fds[1], "g", 1) == 1);
	CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
	CHECK(base[0] == 17 && control(PR_TANGRAM_MM_QUERY, base, 0) == 1);
	CHECK(!syscall(__NR_mprotect, base, PAGE_BYTES, PROT_NONE));
	CHECK(write(fds[1], base, 1) == -1 && errno == EFAULT);
	CHECK(!syscall(__NR_mprotect, base, PAGE_BYTES, PROT_READ | PROT_WRITE));
	to = mmap(NULL, PAGE_BYTES, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	CHECK(to != MAP_FAILED);
	CHECK((void *)syscall(__NR_mremap, base, PAGE_BYTES, PAGE_BYTES,
			      MREMAP_MAYMOVE | MREMAP_FIXED, to) == to);
	CHECK(to[0] == 17 && control(PR_TANGRAM_MM_QUERY, to, 0) == 0);
	CHECK(mmap(base, PAGE_BYTES, PROT_READ, MAP_FIXED | MAP_PRIVATE | MAP_ANONYMOUS,
		   -1, 0) == base && base[0] == 0);
	/* This fresh, isolated read-only VMA has no anon_vma. */
	if (pagemap >= 0) {
		entry = pagemap_entry(pagemap, base);
		CHECK((entry >> 63) && !(entry & (1ULL << 56)));
		close(pagemap);
	}
	CHECK(write(fds[1], "x", 1) == 1);
	CHECK(read(fds[0], base, 1) == -1 && errno == EFAULT);
	CHECK(control(PR_TANGRAM_MM_DEFAULT, base, len) == 0);
	CHECK(!control(PR_TANGRAM_MM_QUERY, base + PMD_BYTES, 0));
	CHECK(!control(PR_TANGRAM_MM_QUERY, base + len - 1, 0));
	CHECK(!munmap(to, PAGE_BYTES) && !munmap(area, len + PMD_BYTES));
	printf("ok 1 - fork COW, mprotect, mremap, reused VA and PMD handoff\n");
	if (private_read)
		printf("ok 2 - observed an exclusive private folio on a first read\n");
	else if (pagemap < 0)
		printf("ok 2 # SKIP pagemap unavailable\n");
	else
		printf("ok 2 # SKIP optional private allocation used the shared zero page\n");
	return 0;
}

int main(void)
{
	if (control(PR_TANGRAM_MM_QUERY, NULL, 0) < 0 &&
	    (errno == EINVAL || errno == ENOSYS)) {
		printf("TAP version 13\n1..0 # SKIP CONFIG_TANGRAM_MAPPING_LUC is unavailable\n");
		return 4;
	}

	printf("TAP version 13\n1..3\n");
	if (mapping_cow()) {
		puts("not ok 1 - fork COW, mprotect, mremap, reused VA and PMD handoff");
		puts("ok 2 # SKIP mapping setup failed");
		puts("ok 3 # SKIP mapping setup failed");
		return 1;
	}
	if (concurrent_auto_layout()) {
		puts("not ok 3 - concurrent automatic layout");
		return 1;
	}
	printf("ok 3 - non-fixed mmap, in-place resize and automatic move during updates\n");
	return 0;
}

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <string.h>
#include <signal.h>
#include <time.h>
#include <limits.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/vfs.h>
#include <sys/prctl.h>
#include <linux/magic.h>

#define MB              (1024UL * 1024)
#define ANON_SIZE       (8 * MB)
#define FILE_SIZE       (8 * MB)
#define MEMCG_LIMIT     (10 * MB)
#define DEFAULT_LOOPS   1000
#define NR_WORKERS      3

static char root[PATH_MAX];
static char a[PATH_MAX];
static char b[PATH_MAX];
static char c[PATH_MAX];
static char workers[PATH_MAX];

static pid_t pids[NR_WORKERS];
static pid_t reclaim_a_pid;
static pid_t reclaim_b_pid;

static double max_cb;
static double max_ba;
static double max_a;

struct vmstat {
	unsigned long long pgscan_anon;
	unsigned long long pgscan_file;
	unsigned long long pgsteal_anon;
	unsigned long long pgsteal_file;
};

static void die(const char *msg)
{
	perror(msg);
	exit(EXIT_FAILURE);
}

static void make_path(char *buf, size_t size,
		      const char *dir, const char *name)
{
	int ret;

	ret = snprintf(buf, size, "%s/%s", dir, name);
	if (ret < 0 || (size_t)ret >= size) {
		errno = ENAMETOOLONG;
		die("snprintf");
	}
}

static int write_file(const char *dir, const char *name,
		      const char *value)
{
	char path[PATH_MAX];
	int fd, saved_errno;
	ssize_t ret;
	size_t len = strlen(value);

	make_path(path, sizeof(path), dir, name);

	fd = open(path, O_WRONLY | O_CLOEXEC);
	if (fd < 0)
		return -1;

	ret = write(fd, value, len);
	saved_errno = errno;
	close(fd);

	if (ret < 0) {
		errno = saved_errno;
		return -1;
	}

	if ((size_t)ret != len) {
		errno = EIO;
		return -1;
	}

	return 0;
}

static void write_or_die(const char *dir, const char *name,
			 const char *value)
{
	if (write_file(dir, name, value)) {
		fprintf(stderr, "%s/%s: %s\n",
			dir, name, strerror(errno));
		exit(EXIT_FAILURE);
	}
}

static unsigned long long read_counter(const char *dir,
				       const char *name)
{
	char path[PATH_MAX];
	char buf[128];
	ssize_t ret;
	int fd;

	make_path(path, sizeof(path), dir, name);

	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		die(path);

	ret = read(fd, buf, sizeof(buf) - 1);
	close(fd);

	if (ret <= 0)
		die("read_counter");

	buf[ret] = '\0';

	return strtoull(buf, NULL, 10);
}

static void read_vmstat(struct vmstat *stats)
{
	char name[128];
	unsigned long long value;
	FILE *fp;

	memset(stats, 0, sizeof(*stats));

	fp = fopen("/proc/vmstat", "r");
	if (!fp)
		die("/proc/vmstat");

	while (fscanf(fp, "%127s %llu", name, &value) == 2) {
		if (!strcmp(name, "pgscan_anon"))
			stats->pgscan_anon = value;
		else if (!strcmp(name, "pgscan_file"))
			stats->pgscan_file = value;
		else if (!strcmp(name, "pgsteal_anon"))
			stats->pgsteal_anon = value;
		else if (!strcmp(name, "pgsteal_file"))
			stats->pgsteal_file = value;
	}

	fclose(fp);
}

static void dump_vmstat(struct vmstat *before,
			struct vmstat *after)
{
	printf("  pgscan_anon:  %llu\n",
	       after->pgscan_anon - before->pgscan_anon);
	printf("  pgscan_file:  %llu\n",
	       after->pgscan_file - before->pgscan_file);
	printf("  pgsteal_anon: %llu\n",
	       after->pgsteal_anon - before->pgsteal_anon);
	printf("  pgsteal_file: %llu\n",
	       after->pgsteal_file - before->pgsteal_file);
}

static void move_task(const char *dir, pid_t pid)
{
	char buf[32];

	snprintf(buf, sizeof(buf), "%d", pid);
	write_or_die(dir, "cgroup.procs", buf);
}

static void create_memcg(const char *dir)
{
	char buf[32];

	if (mkdir(dir, 0755))
		die(dir);

	snprintf(buf, sizeof(buf), "%lu", MEMCG_LIMIT);
	write_or_die(dir, "memory.max", buf);
	write_or_die(dir, "memory.swap.max", "max");
}

static void enable_memory(const char *dir)
{
	write_or_die(dir, "cgroup.subtree_control", "+memory");
}

static void stop_task(pid_t *pid)
{
	if (*pid <= 0)
		return;

	kill(*pid, SIGKILL);

	while (waitpid(*pid, NULL, 0) < 0 && errno == EINTR)
		;

	*pid = 0;
}

static void cleanup(void)
{
	int i;

	stop_task(&reclaim_a_pid);
	stop_task(&reclaim_b_pid);

	for (i = 0; i < NR_WORKERS; i++)
		stop_task(&pids[i]);

	rmdir(c);
	rmdir(b);
	rmdir(a);
	rmdir(workers);
	rmdir(root);
}

static void setup_child(pid_t parent)
{
	if (prctl(PR_SET_PDEATHSIG, SIGKILL))
		_exit(1);

	if (getppid() != parent)
		_exit(1);
}

static void worker(int start_fd, int ready_fd)
{
	volatile unsigned char *anon_buf;
	volatile unsigned char *file_buf;
	char filename[] = "./reparent-file-XXXXXX";
	long page_size;
	size_t i;
	int fd;
	char ch;

	if (read(start_fd, &ch, 1) != 1)
		_exit(1);

	close(start_fd);

	page_size = sysconf(_SC_PAGESIZE);
	if (page_size <= 0)
		_exit(1);

	/*
	 * Allocate anonymous memory.
	 */
	anon_buf = mmap(NULL, ANON_SIZE,
			PROT_READ | PROT_WRITE,
			MAP_PRIVATE | MAP_ANONYMOUS,
			-1, 0);
	if (anon_buf == MAP_FAILED) {
		perror("mmap anon");
		_exit(1);
	}

	for (i = 0; i < ANON_SIZE; i += page_size)
		anon_buf[i] = (unsigned char)(i / page_size);

	/*
	 * Allocate file-backed memory.
	 */
	fd = mkstemp(filename);
	if (fd < 0) {
		perror("mkstemp");
		_exit(1);
	}

	if (unlink(filename)) {
		perror("unlink");
		_exit(1);
	}

	if (ftruncate(fd, FILE_SIZE)) {
		perror("ftruncate");
		_exit(1);
	}

	file_buf = mmap(NULL, FILE_SIZE,
			PROT_READ | PROT_WRITE,
			MAP_SHARED, fd, 0);
	if (file_buf == MAP_FAILED) {
		perror("mmap file");
		_exit(1);
	}

	for (i = 0; i < FILE_SIZE; i += page_size)
		file_buf[i] = (unsigned char)(i / page_size);

	/*
	 * Make file folios clean so that reclaim can
	 * evict them without waiting for writeback.
	 */
	if (msync((void *)file_buf, FILE_SIZE, MS_SYNC)) {
		perror("msync");
		_exit(1);
	}

	close(fd);

	if (write(ready_fd, "R", 1) != 1)
		_exit(1);

	close(ready_fd);

	/*
	 * Keep both mappings alive after the worker has
	 * been moved out of the target memcg.
	 */
	for (;;)
		pause();
}

static void populate_memcg(const char *dir, int index)
{
	int start_pipe[2];
	int ready_pipe[2];
	pid_t parent = getpid();
	pid_t pid;
	char ch;

	if (pipe(start_pipe) || pipe(ready_pipe))
		die("pipe");

	pid = fork();
	if (pid < 0)
		die("fork");

	if (!pid) {
		setup_child(parent);

		close(start_pipe[1]);
		close(ready_pipe[0]);

		worker(start_pipe[0], ready_pipe[1]);
		_exit(0);
	}

	pids[index] = pid;

	close(start_pipe[0]);
	close(ready_pipe[1]);

	/*
	 * Move the worker before it allocates memory.
	 */
	move_task(dir, pid);

	if (write(start_pipe[1], "S", 1) != 1)
		die("start worker");

	close(start_pipe[1]);

	if (read(ready_pipe[0], &ch, 1) != 1) {
		fprintf(stderr,
			"Worker failed in %s, possibly memcg OOM\n",
			dir);
		exit(EXIT_FAILURE);
	}

	close(ready_pipe[0]);

	/*
	 * Moving a task does not migrate its existing
	 * memory charges in cgroup v2.
	 */
	move_task(workers, pid);
}

static pid_t start_reclaim(const char *dir)
{
	pid_t parent = getpid();
	pid_t pid;

	pid = fork();
	if (pid < 0)
		die("fork reclaim");

	if (!pid) {
		int ret;
		const char *request = "1M swappiness=100";

		setup_child(parent);

		for (;;) {
			ret = write_file(dir, "memory.reclaim",
					 request);

			if (ret && errno == EINVAL &&
			    strcmp(request, "1M")) {
				request = "1M";
				continue;
			}

			if (ret && (errno == ENOENT ||
				    errno == ENODEV))
				_exit(0);

			if (ret && errno != EAGAIN &&
			    errno != EINTR) {
				perror("memory.reclaim");
				_exit(1);
			}

			usleep(1000);
		}
	}

	return pid;
}

static double elapsed_ms(const struct timespec *start,
			 const struct timespec *end)
{
	return (end->tv_sec - start->tv_sec) * 1000.0 +
	       (end->tv_nsec - start->tv_nsec) / 1000000.0;
}

static double remove_memcg(const char *dir)
{
	struct timespec start, end;

	clock_gettime(CLOCK_MONOTONIC, &start);

	if (rmdir(dir))
		die(dir);

	clock_gettime(CLOCK_MONOTONIC, &end);

	return elapsed_ms(&start, &end);
}

static void dump_memcg(const char *name, const char *dir)
{
	char path[PATH_MAX];
	char key[128];
	unsigned long long value;
	unsigned long long anon = 0;
	unsigned long long file = 0;
	FILE *fp;

	make_path(path, sizeof(path), dir, "memory.stat");

	fp = fopen(path, "r");
	if (!fp)
		die(path);

	while (fscanf(fp, "%127s %llu", key, &value) == 2) {
		if (!strcmp(key, "anon"))
			anon = value;
		else if (!strcmp(key, "file"))
			file = value;
	}

	fclose(fp);

	printf("  %s: current=%llu KB, swap=%llu KB, "
	       "anon=%llu KB, file=%llu KB\n",
	       name,
	       read_counter(dir, "memory.current") / 1024,
	       read_counter(dir, "memory.swap.current") / 1024,
	       anon / 1024, file / 1024);
}

static void run_once(int iteration)
{
	struct vmstat before, after;
	double cb, ba, ar;
	int i;

	read_vmstat(&before);

	create_memcg(a);
	populate_memcg(a, 0);

	enable_memory(a);

	create_memcg(b);
	populate_memcg(b, 1);

	enable_memory(b);

	create_memcg(c);
	populate_memcg(c, 2);

	printf("Iteration %d:\n", iteration);

	dump_memcg("a", a);
	dump_memcg("b", b);
	dump_memcg("c", c);

	/*
	 * Concurrent reclaim from both parent memcgs.
	 */
	reclaim_a_pid = start_reclaim(a);
	reclaim_b_pid = start_reclaim(b);

	usleep(1000);

	/*
	 * c -> b
	 */
	printf("  Reparenting c -> b ...\n");
	fflush(stdout);

	cb = remove_memcg(c);

	stop_task(&reclaim_b_pid);

	/*
	 * b -> a
	 */
	printf("  Reparenting b -> a ...\n");
	fflush(stdout);

	ba = remove_memcg(b);

	stop_task(&reclaim_a_pid);

	/*
	 * a -> test root
	 */
	ar = remove_memcg(a);

	if (cb > max_cb)
		max_cb = cb;

	if (ba > max_ba)
		max_ba = ba;

	if (ar > max_a)
		max_a = ar;

	printf("  c -> b: %.3f ms, b -> a: %.3f ms, "
	       "a -> root: %.3f ms\n",
	       cb, ba, ar);

	/*
	 * Release the mappings only after removing
	 * all target memcgs.
	 */
	for (i = 0; i < NR_WORKERS; i++)
		stop_task(&pids[i]);

	read_vmstat(&after);
	dump_vmstat(&before, &after);

	printf("  Max latency: %.3f / %.3f / %.3f ms\n\n",
	       max_cb, max_ba, max_a);
}

int main(int argc, char **argv)
{
	const char *base = "/sys/fs/cgroup";
	struct vmstat before, after;
	struct statfs fs;
	char name[64];
	int loops = DEFAULT_LOOPS;
	int i;

	if (argc > 1)
		loops = atoi(argv[1]);

	if (argc > 2)
		base = argv[2];

	if (loops <= 0) {
		fprintf(stderr, "Invalid loop count\n");
		return EXIT_FAILURE;
	}

	/*
	 * File-backed memory must not be allocated
	 * from tmpfs or ramfs.
	 */
	if (statfs(".", &fs))
		die("statfs");

	if (fs.f_type == TMPFS_MAGIC ||
	    fs.f_type == RAMFS_MAGIC) {
		fprintf(stderr,
			"Run this test on a disk-backed filesystem, "
			"not tmpfs or ramfs\n");
		return EXIT_FAILURE;
	}

	setvbuf(stdout, NULL, _IOLBF, 0);
	signal(SIGPIPE, SIG_IGN);

	snprintf(name, sizeof(name),
		 "mglru-reparent-%d", getpid());

	make_path(root, sizeof(root), base, name);
	make_path(a, sizeof(a), root, "a");
	make_path(b, sizeof(b), a, "b");
	make_path(c, sizeof(c), b, "c");
	make_path(workers, sizeof(workers), root, "workers");

	enable_memory(base);

	if (mkdir(root, 0755))
		die(root);

	atexit(cleanup);

	enable_memory(root);

	if (mkdir(workers, 0755))
		die(workers);

	printf("MGLRU memcg reparent stress test\n");
	printf("Root: %s\n", root);
	printf("Loops: %d\n", loops);
	printf("Anon per worker: %lu MB\n", ANON_SIZE / MB);
	printf("File per worker: %lu MB\n", FILE_SIZE / MB);
	printf("Memory limit per memcg: %lu MB\n\n",
	       MEMCG_LIMIT / MB);

	read_vmstat(&before);

	for (i = 0; i < loops; i++)
		run_once(i + 1);

	read_vmstat(&after);

	printf("Completed %d iterations\n", loops);
	printf("Maximum c -> b latency: %.3f ms\n", max_cb);
	printf("Maximum b -> a latency: %.3f ms\n", max_ba);
	printf("Maximum a -> root latency: %.3f ms\n", max_a);

	printf("\nTotal reclaim statistics:\n");
	dump_vmstat(&before, &after);

	return 0;
}

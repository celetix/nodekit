/* Synthetic engine for the native volume/restart fixture, never an image input. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/sysmacros.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>
#define CHECK(x)                                                                                   \
    do {                                                                                           \
        if (!(x))                                                                                  \
            _exit(61);                                                                             \
    } while (0)
static void check_oom_adjustment(void) {
    char value[16];
    int fd = open("/proc/self/oom_score_adj", O_RDONLY | O_CLOEXEC);
    CHECK(fd >= 0 && read(fd, value, sizeof value) == 5 && !memcmp(value, "1000\n", 5));
    close(fd);
}

/* Fixture-only opcode: a disposable ancestor has already been capped at 32 MiB. */
static void pressure_worker(void) {
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        check_oom_adjustment();
        const size_t bytes = 64U << 20;
        volatile char *memory = malloc(bytes);
        CHECK(memory != NULL);
        for (size_t i = 0; i < bytes; i += 4096)
            memory[i] = 1;
        _exit(64); /* Reaching this point is not an OOM kill. */
    }
    for (;;)
        pause();
}

/* The namespace-init shell must reap adopted children while the engine is alive. */
static void check_reaping(void) {
    int ids[2], status;
    CHECK(pipe(ids) == 0);
    pid_t parent = fork();
    CHECK(parent >= 0);
    if (!parent) {
        close(ids[0]);
        pid_t child = fork();
        CHECK(child >= 0);
        if (child)
            _exit(0);
        for (int i = 0; i < 100 && getppid() != 1; i++)
            usleep(10000);
        CHECK(getppid() == 1);
        child = getpid();
        CHECK(write(ids[1], &child, sizeof child) == sizeof child);
        _exit(0);
    }
    close(ids[1]);
    pid_t adopted;
    CHECK(waitpid(parent, &status, 0) == parent && status == 0);
    CHECK(read(ids[0], &adopted, sizeof adopted) == sizeof adopted);
    close(ids[0]);
    for (int i = 0; i < 200; i++) {
        if (kill(adopted, 0) < 0 && errno == ESRCH)
            return;
        usleep(10000);
    }
    _exit(63);
}

int main(int argc, char **argv) {
    CHECK(argc == 2 && !strcmp(argv[1], "fixture"));
    check_oom_adjustment();
    CHECK(access("/dev/nvidiactl", F_OK) < 0 && access("/dev/nvidia7", F_OK) < 0 &&
          access("/dev/nvidia-uvm", F_OK) < 0);
    CHECK(getuid() == 10003 && geteuid() == 10003 && getgid() == 10003 && getgroups(0, NULL) == 0);
    CHECK(prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) == 1);
    CHECK(getenv("HOME") && !strcmp(getenv("HOME"), "/tmp"));
    CHECK(getenv("TMPDIR") && !strcmp(getenv("TMPDIR"), "/tmp"));
    CHECK(getenv("PATH") && !strcmp(getenv("PATH"), "/usr/bin:/bin"));
    struct stat io;
    CHECK(!fstat(0, &io) && S_ISCHR(io.st_mode) && io.st_rdev == makedev(1, 3));
    struct stat err;
    CHECK(!fstat(1, &io) && !fstat(2, &err) && S_ISFIFO(io.st_mode) &&
          io.st_dev == err.st_dev && io.st_ino == err.st_ino);
    char block[4096];
    memset(block, 'X', sizeof(block));
    block[0] = '\0';
    block[sizeof(block) - 1] = (char)0xff;
    for (int i = 0; i < 256; i++)
        CHECK(write(i % 2 ? STDERR_FILENO : STDOUT_FILENO, block, sizeof(block)) == sizeof(block));
    CHECK(write(1, "\nfixture-private-stdout\n", 24) == 24);
    CHECK(write(2, "fixture-private-stderr\n", 23) == 23);
    for (int i = 3; i < 32; i++)
        CHECK(fcntl(i, F_GETFD) < 0);
    CHECK(access("/attestation", F_OK) < 0 && access("/etc/nodekit", F_OK) < 0 &&
          access("/oldroot", F_OK) < 0);
    struct if_nameindex *ifs = if_nameindex();
    CHECK(ifs && ifs[0].if_name && !strcmp(ifs[0].if_name, "lo") && !ifs[1].if_name);
    if_freenameindex(ifs);
    struct statvfs v;
    CHECK(!statvfs("/usr", &v) && (v.f_flag & ST_RDONLY));
    CHECK(!statvfs("/model", &v) && (v.f_flag & ST_RDONLY) && (v.f_flag & ST_NOEXEC));
    CHECK(!statvfs("/jit", &v) && !(v.f_flag & (ST_RDONLY | ST_NOEXEC)));
    CHECK(access("/disk", F_OK) < 0 && errno == ENOENT);
    CHECK(access("/etc/ssl/certs/ca-certificates.crt", F_OK) < 0 && errno == ENOENT);
    CHECK(open("/model/config.json", O_RDONLY | O_CLOEXEC) >= 0);
    int weights = open("/model/model.safetensors", O_RDONLY | O_CLOEXEC);
    char content[8];
    CHECK(weights >= 0 && read(weights, content, sizeof(content)) == 7);
    CHECK(!memcmp(content, "weights", 7));
    close(weights);
    CHECK(open("/model/model.safetensors", O_WRONLY | O_CLOEXEC) < 0);
    CHECK(open("/tmp/generation", O_WRONLY | O_CREAT | O_EXCL, 0600) >= 0);
    CHECK(open("/dev/shm/generation", O_WRONLY | O_CREAT | O_EXCL, 0600) >= 0);
    int fd = open("/jit/kernel", O_CREAT | O_EXCL | O_WRONLY, 0600);
    int cold = fd >= 0;
    if (cold) {
        CHECK(write(fd, "verified-fixture", 16) == 16);
        close(fd);
    } else {
        CHECK(errno == EEXIST);
        CHECK(access("/jit/orphan", F_OK) == -1 && errno == ENOENT);
        char b[16];
        fd = open("/jit/kernel", O_RDONLY);
        CHECK(fd >= 0 && read(fd, b, 16) == 16 && !memcmp(b, "verified-fixture", 16));
        close(fd);
    }
    check_reaping();
    int s = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un a = {.sun_family = AF_UNIX};
    strcpy(a.sun_path, "/run/engine/ipc.sock");
    CHECK(s >= 0 && !bind(s, (void *)&a, sizeof(a)) && !listen(s, 4));
    char buf[8192];
    size_t n;
accept_request:
    fd = accept(s, NULL, NULL);
    CHECK(fd >= 0);
    memset(buf, 0, sizeof(buf));
    n = 0;
    while (n < sizeof(buf) - 1) {
        ssize_t r = read(fd, buf + n, sizeof(buf) - 1 - n);
        CHECK(r > 0);
        n += (size_t)r;
        if (buf[0] == '!')
            pressure_worker();
        char *end = strstr(buf, "\r\n\r\n");
        if (end && !strncmp(buf, "POST /pause HTTP/1.1\r\n", 22)) {
            dprintf(fd, "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n");
            close(fd);
            goto accept_request;
        }
        if (end && !strncmp(buf, "GET ", 4)) {
            int health = !strncmp(buf, "GET /health ", 12);
            CHECK(health || !strncmp(buf, "GET /v1/models ", 15));
            const char *body = health ? "" : "{\"data\":[{\"id\":\"fixture\"}]}";
            dprintf(fd, "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: %zu\r\n\r\n%s",
                    strlen(body), body);
            close(fd);
            goto accept_request;
        }
        if (end && strstr(end, "fixture"))
            break;
    }
    CHECK(!strncmp(buf, "POST /v1/chat/completions ", 26));
    char json[512];
    snprintf(json, sizeof(json),
             "{\"id\":\"fixture\",\"object\":\"chat.completion\",\"model\":\"fixture\",\"choices\":"
             "[{\"index\":0,\"finish_reason\":\"stop\",\"message\":{\"role\":\"assistant\","
             "\"content\":\"%s\"}}]}",
             cold ? "cold" : "warm");
    dprintf(fd,
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: "
            "close\r\nContent-Length: %zu\r\n\r\n%s",
            strlen(json), json);
    close(fd);
    if (cold) {
        pid_t worker = fork();
        CHECK(worker >= 0);
        if (!worker) {
            /* A leaked worker would retain the listener and write into the next
               generation's cache during Nodekit's restart delay. */
            usleep(250000);
            CHECK(open("/jit/orphan", O_CREAT | O_WRONLY, 0600) >= 0);
            for (;;)
                pause();
        }
    }
    return 0;
}

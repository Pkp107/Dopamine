// givemeroot_bridge.c — replacement for Sileo's setuid giveMeRoot helper.
//
// The stock giveMeRoot becomes root through (a) its setuid bit and (b) the
// Dopamine jb_oneshot_fix_setuid_now jbserver call. This kernel is built with
// CONFIG_SETUID=0, so exec of a setuid-root file does not change the uid, and
// this build has no jbserver. Instead this helper forwards
//
//     giveMeRoot <command> [args...]
//
// to the Terminus root daemon (the launchd-spawned uid-0 jailbreak child,
// see TerminusRootDaemonRun in Application/Dopamine/main.m) which runs the
// command as uid 0 and relays stdout/stderr/exit status back. `giveMeRoot
// whoami` prints "root", and a bare `giveMeRoot` exits 0, matching the stock
// helper's CLI.
//
// Socket: $TERMINUS_ROOTD_SOCK, else <per-app tmp>/.terminus-rootd.sock
// (confstr _CS_DARWIN_USER_TEMP_DIR, the Sileo data container tmp), else
// /var/tmp/terminus-rootd.sock.
//
// Wire format (intentionally duplicated in main.m): request u32 magic
// 0x314D5254, u32 argc, u32 envc, argc x [u32 len, bytes], envc x [u32 len,
// bytes]; response frames [u8 type][u32 len][bytes], type 1 stdout, 2 stderr,
// 3 status (4-byte exit code), sent last.

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/syslimits.h>
#include <unistd.h>

extern char **environ;

#ifndef _CS_DARWIN_USER_TEMP_DIR
#define _CS_DARWIN_USER_TEMP_DIR 65537
#endif

#define TRD_MAGIC 0x314D5254u

static int write_full(int fd, const void *buf, size_t len)
{
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = write(fd, (const char *)buf + sent, len - sent);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
        sent += (size_t)n;
    }
    return 0;
}

static int read_full(int fd, void *buf, size_t len)
{
    size_t got = 0;
    while (got < len) {
        ssize_t n = read(fd, (char *)buf + got, len - got);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
        got += (size_t)n;
    }
    return 0;
}

static int try_connect(const char *path)
{
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(path) >= sizeof(addr.sun_path)) { close(fd); return -1; }
    strlcpy(addr.sun_path, path, sizeof(addr.sun_path));
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

// Sockets are tried in order: $TERMINUS_ROOTD_SOCK, the per-app tmp dir
// (confstr _CS_DARWIN_USER_TEMP_DIR, i.e. the Sileo data container tmp where
// the daemon listens for the sandboxed app), then the public /var/tmp path.
static int connect_daemon(char *pathOut, size_t pathSize)
{
    const char *env = getenv("TERMINUS_ROOTD_SOCK");
    if (env && env[0] && strlen(env) < pathSize) {
        int fd = try_connect(env);
        if (fd >= 0) { snprintf(pathOut, pathSize, "%s", env); return fd; }
    }
    char tmp[1024];
    memset(tmp, 0, sizeof(tmp));
    size_t n = confstr(_CS_DARWIN_USER_TEMP_DIR, tmp, sizeof(tmp));
    if (n > 0 && n < sizeof(tmp)) {
        char candidate[PATH_MAX];
        snprintf(candidate, sizeof(candidate), "%s/.terminus-rootd.sock", tmp);
        int fd = try_connect(candidate);
        if (fd >= 0) { snprintf(pathOut, pathSize, "%s", candidate); return fd; }
    }
    const char *public = "/var/tmp/terminus-rootd.sock";
    int fd = try_connect(public);
    if (fd >= 0) { snprintf(pathOut, pathSize, "%s", public); return fd; }
    snprintf(pathOut, pathSize, "%s", env && env[0] ? env : public);
    return -1;
}

static int send_request(int fd, int argc, char **argv)
{
    int envc = 0;
    for (char **e = environ; e && *e; e++) envc++;
    uint32_t header[3] = { TRD_MAGIC, (uint32_t)argc, (uint32_t)envc };
    if (write_full(fd, header, sizeof(header))) return -1;
    for (int i = 0; i < argc; i++) {
        uint32_t len = (uint32_t)strlen(argv[i]);
        if (write_full(fd, &len, 4) || (len && write_full(fd, argv[i], len))) return -1;
    }
    for (int i = 0; i < envc; i++) {
        uint32_t len = (uint32_t)strlen(environ[i]);
        if (write_full(fd, &len, 4) || (len && write_full(fd, environ[i], len))) return -1;
    }
    return 0;
}

static int relay(int fd)
{
    int32_t status = 1;
    for (;;) {
        uint8_t header[5];
        if (read_full(fd, header, sizeof(header))) break;
        uint32_t len = 0;
        memcpy(&len, header + 1, 4);
        if (len > (16u << 20)) break;
        uint8_t *data = NULL;
        if (len) {
            data = malloc(len);
            if (!data || read_full(fd, data, len)) { free(data); break; }
        }
        if (header[0] == 1) {
            write_full(STDOUT_FILENO, data, len);
        } else if (header[0] == 2) {
            write_full(STDERR_FILENO, data, len);
        } else if (header[0] == 3 && len == 4) {
            memcpy(&status, data, 4);
        }
        free(data);
    }
    return status;
}

int main(int argc, char **argv)
{
    if (argc < 2) return 0;
    if (!strcmp(argv[1], "whoami")) {
        printf("root\n");
        return 0;
    }
    char path[PATH_MAX];
    int fd = connect_daemon(path, sizeof(path));
    if (fd < 0) {
        fprintf(stderr, "Error: failed to obtain root (Terminus root daemon is not running)\n");
        return 113;
    }
    int request_failed = send_request(fd, argc - 1, argv + 1);
    int status = request_failed ? 1 : relay(fd);
    close(fd);
    return status;
}

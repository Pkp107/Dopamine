// Tiny probe executable shipped inside the app bundle (as a framework binary)
// so that ESign re-signs it with the user's Apple Development certificate.
// Its only job is to prove whether AMFI allows executing a binary that carries
// that developer signature, and to record which uid/csflags it ran with.

#include <stdio.h>
#include <unistd.h>
#include <fcntl.h>
#include <string.h>
#include <stdlib.h>
#include <stdint.h>
#include <errno.h>

extern int csops(int pid, unsigned int ops, void *useraddr, size_t usersize);
#define CS_OPS_STATUS 0

int main(int argc, char **argv)
{
    const char *out = argc > 1 ? argv[1] : "/var/jb/jbtool.out";
    uint32_t csflags = 0;
    csops(getpid(), CS_OPS_STATUS, &csflags, sizeof(csflags));

    int fd = open(out, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd >= 0) {
        char buf[512];
        int n = snprintf(buf, sizeof(buf),
            "jbtool ran uid=%d euid=%d gid=%d egid=%d pid=%d csflags=%#x argv0=%s\n",
            getuid(), geteuid(), getgid(), getegid(), getpid(), csflags,
            argv[0] ? argv[0] : "(null)");
        if (n > 0) {
            ssize_t ignored = write(fd, buf, (size_t)n);
            (void)ignored;
        }
        close(fd);
    }
    return fd >= 0 ? 0 : 1;
}

//
//  main.m
//  Dopamine
//
//  Created by Lars Fröder on 23.09.23.
//

#import <UIKit/UIKit.h>
#import "DOAppDelegate.h"
#import "DOJailbreaker.h"

#import "DOEnvironmentManager.h"
#import <libjailbreak/info.h>
#import <libjailbreak/jbclient_xpc.h>
#import <dispatch/dispatch.h>
#import <dlfcn.h>
#import <grp.h>
#import <fcntl.h>
#import <unistd.h>
#import <errno.h>
#import <stdio.h>
#import <string.h>
#import <stdlib.h>
#import <sys/qos.h>
#import <sys/stat.h>

static NSString *gTerminusRootChildLogPath = nil;

extern void TerminusDebugServerStart(NSString *logPath);

// Raw, Foundation-free breadcrumb for the SETEXEC root transition. Nothing in
// the parent or the exec'd image logs between the last image_params write and
// main(), so this records how far the new image actually got: the constructor
// runs after dyld finished mapping and initializing, main-enter runs before any
// ObjC setup. Both /private/var/tmp (needs the escaped sandbox label) and the
// TERMINUS_ROOT_DOCS container path are tried. Failures are silent by design.
// The parent opens Documents/terminus.root.chan before the SETEXEC and leaves
// the descriptor inheritable. Writing to an already-open descriptor needs no
// path lookup, so these markers survive even when the post-exec sandbox label
// denies opening files in the container.
static int TerminusRootChildChanFd(void)
{
    const char *chanEnv = getenv("TERMINUS_ROOT_CHAN_FD");
    if (!chanEnv || !chanEnv[0]) return -1;
    int fd = atoi(chanEnv);
    return fd >= 3 ? fd : -1;
}

// The exec'd image inherits the app's stdout/stderr. Pipe writes are not
// mediated by the file sandbox, so they survive a restrictive post-exec label
// and show up in the same console capture as the parent's output.
static void TerminusRootChildConsoleMarker(const char *text, size_t length)
{
    if (!text || length == 0) return;
    ssize_t ignored = write(STDOUT_FILENO, text, length);
    (void)ignored;
    ignored = write(STDERR_FILENO, text, length);
    (void)ignored;
}

static void TerminusRootChildRawMarker(const char *stage)
{
    const char *rootExec = getenv("TERMINUS_ROOT_EXEC");
    const char *docs = getenv("TERMINUS_ROOT_DOCS");
    char line[512];
    int length = snprintf(line, sizeof(line),
        "%s pid=%d uid=%d euid=%d rootExec=%s docs=%s\n",
        stage, getpid(), getuid(), geteuid(),
        rootExec ? rootExec : "(null)", docs ? docs : "(null)");
    if (length <= 0) return;
    size_t lineLength = (size_t)length;
    if (lineLength >= sizeof(line)) lineLength = sizeof(line) - 1;
    if (rootExec && rootExec[0]) {
        TerminusRootChildConsoleMarker(line, lineLength);
    }
    int chanFd = TerminusRootChildChanFd();
    if (chanFd >= 0) {
        ssize_t ignored = write(chanFd, line, lineLength);
        (void)ignored;
    }
    const char *paths[2] = {
        "/private/var/tmp/terminus.root.enter",
        NULL
    };
    char docsPath[1200] = {0};
    if (docs && docs[0]) {
        snprintf(docsPath, sizeof(docsPath), "%s/terminus.root.enter", docs);
        paths[1] = docsPath;
    }
    for (int index = 0; index < 2; index++) {
        if (!paths[index]) continue;
        int fd = open(paths[index], O_WRONLY | O_CREAT | O_APPEND, 0644);
        if (fd < 0) continue;
        ssize_t ignored = write(fd, line, lineLength);
        (void)ignored;
        close(fd);
    }
}

// The parent opens a fan of inherited descriptors right before the SETEXEC so
// the kernel's fdt_exec() walks thousands of entries between the ip_origvattr
// copy and exec_handle_sugid() (see TerminusOpenExecWindowFan). The fan
// descriptors arrive in this image; close exactly that range again. The root
// channel descriptor from the environment is the only one inside the range
// that is still needed.
static void TerminusRootChildCloseFanFds(void)
{
    const char *loEnv = getenv("TERMINUS_FAN_LO");
    const char *hiEnv = getenv("TERMINUS_FAN_HI");
    if (!loEnv || !hiEnv || !loEnv[0] || !hiEnv[0]) return;
    int lo = atoi(loEnv);
    int hi = atoi(hiEnv);
    if (lo < 3 || hi < lo || hi > 65535) return;
    struct stat nullStat;
    if (stat("/dev/null", &nullStat) != 0) return;
    int keep = TerminusRootChildChanFd();
    for (int fd = lo; fd <= hi; fd++) {
        if (fd == keep) continue;
        // Only close descriptors that still refer to /dev/null: a fan slot
        // that the kernel dropped during the exec may have been reused by
        // dyld or Foundation before main().
        struct stat st;
        if (fstat(fd, &st) != 0) continue;
        if (!S_ISCHR(st.st_mode) || st.st_rdev != nullStat.st_rdev) continue;
        close(fd);
    }
}

// The tight copy polls write a heartbeat line per poller (terminus.tight.log
// in Documents). Mirror the tail into the root-child log so a missed transition
// shows whether each poller was running and what it read.
static void TerminusRootChildAppendLog(NSString *line);
static void TerminusRootChildLogTightHeartbeat(NSString *documentsDirectory)
{
    NSString *path = [documentsDirectory stringByAppendingPathComponent:@"terminus.tight.log"];
    NSString *content = [NSString stringWithContentsOfFile:path encoding:NSUTF8StringEncoding error:nil];
    if (!content.length) {
        TerminusRootChildAppendLog(@"root child: tight hb empty");
        return;
    }
    NSArray<NSString *> *lines = [content componentsSeparatedByString:@"\n"];
    NSUInteger count = lines.count;
    NSUInteger first = (count > 16) ? (count - 16) : 0;
    for (NSUInteger i = first; i < count; i++) {
        NSString *line = lines[i];
        if (!line.length) continue;
        TerminusRootChildAppendLog([@"root child: tight hb " stringByAppendingString:line]);
    }
}

static int TerminusRootChildNextAttempt(NSString *documentsDirectory)
{
    NSString *path = [documentsDirectory stringByAppendingPathComponent:@"terminus.root.attempts"];
    int attempt = 0;
    NSString *current = [NSString stringWithContentsOfFile:path encoding:NSUTF8StringEncoding error:nil];
    if (current.length) attempt = current.intValue;
    attempt++;
    [[NSString stringWithFormat:@"%d\n", attempt] writeToFile:path atomically:YES
        encoding:NSUTF8StringEncoding error:nil];
    return attempt;
}

__attribute__((constructor))
static void TerminusRootChildEarlyMarker(void)
{
    TerminusRootChildRawMarker("dyld-init");
}

static void TerminusRootChildAppendLog(NSString *line)
{
    if (!line.length) return;
    const char *chanText = [[line stringByAppendingString:@"\n"] UTF8String];
    TerminusRootChildConsoleMarker(chanText, strlen(chanText));
    int chanFd = TerminusRootChildChanFd();
    if (chanFd >= 0) {
        ssize_t ignored = write(chanFd, chanText, strlen(chanText));
        (void)ignored;
    }
    if (!gTerminusRootChildLogPath) return;
    NSData *data = [[line stringByAppendingString:@"\n"] dataUsingEncoding:NSUTF8StringEncoding];
    NSFileHandle *handle = [NSFileHandle fileHandleForWritingAtPath:gTerminusRootChildLogPath];
    if (!handle) {
        [[NSFileManager defaultManager] createFileAtPath:gTerminusRootChildLogPath contents:data attributes:nil];
        return;
    }
    @try {
        [handle seekToEndOfFile];
        [handle writeData:data];
        [handle closeFile];
    } @catch (__unused NSException *exception) {
    }
}

static void TerminusRootChildExceptionHandler(NSException *exception)
{
    NSString *message = [NSString stringWithFormat:@"root child: uncaught exception %@: %@", exception.name, exception.reason];
    if (gTerminusRootChildLogPath) {
        int fd = open(gTerminusRootChildLogPath.fileSystemRepresentation, O_WRONLY | O_CREAT | O_APPEND, 0644);
        if (fd >= 0) {
            const char *text = message.UTF8String;
            write(fd, text, strlen(text));
            write(fd, "\n", 1);
            close(fd);
        }
    }
    void (*shutdownFn)(void) = (void (*)(void))dlsym(RTLD_DEFAULT, "terminus_krw_shutdown");
    if (shutdownFn) shutdownFn();
    _exit(13);
}

typedef struct {
    char path[1024];
    char docs[1024];
} TerminusAppRootExecRequest;

static int TerminusAppExecHelperMain(int fd)
{
    static TerminusAppRootExecRequest request;
    size_t total = 0;
    while (total < sizeof(request)) {
        ssize_t n = read(fd, ((char *)&request) + total, sizeof(request) - total);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1;
        total += (size_t)n;
    }
    request.path[sizeof(request.path) - 1] = 0;
    request.docs[sizeof(request.docs) - 1] = 0;

    char docsEnv[1100];
    const char *prefix = "TERMINUS_ROOT_DOCS=";
    char *out = docsEnv;
    char *end = docsEnv + sizeof(docsEnv) - 1;
    while (*prefix && out < end) *out++ = *prefix++;
    const char *src = request.docs;
    while (*src && out < end) *out++ = *src++;
    *out = 0;

    char *argv[] = { request.path, NULL };
    char *envp[] = {
        (char *)"TERMINUS_ROOT_EXEC=1",
        docsEnv,
        (char *)"HOME=/var/mobile",
        (char *)"TMPDIR=/var/mobile/tmp",
        (char *)"PATH=/usr/bin:/bin:/usr/sbin:/sbin:/var/jb/usr/bin:/var/jb/bin",
        (char *)"TERMINUS_DEBUG_SERVER=1",
        NULL
    };
    for (int i = 3; i < 1024; i++) {
        if (i != fd) close(i);
    }
    close(fd);
    execve(request.path, argv, envp);
    return -1;
}

int main(int argc, char * argv[]) {
    TerminusRootChildRawMarker("main-enter");
    if (argc >= 2 && !strcmp(argv[1], "--terminus-exec-helper")) {
        // Fresh helper process: wait for the parent's exec request on fd 3,
        // then re-exec this binary with the root environment.
        int helperResult = TerminusAppExecHelperMain(3);
        return helperResult < 0 ? 20 : 0;
    }
    const char *rootExec = getenv("TERMINUS_ROOT_EXEC");
    if (rootExec && rootExec[0] && strcmp(rootExec, "0") != 0) {
        @autoreleasepool {
        const char *docsEnv = getenv("TERMINUS_ROOT_DOCS");
        NSString *documentsDirectory = (docsEnv && docsEnv[0])
            ? [NSString stringWithUTF8String:docsEnv]
            : [[[[NSFileManager defaultManager] URLsForDirectory:NSDocumentDirectory inDomains:NSUserDomainMask] firstObject] path];
        gTerminusRootChildLogPath = [documentsDirectory stringByAppendingPathComponent:@"terminus.root.log"];
        {
            NSString *pidPath = [documentsDirectory stringByAppendingPathComponent:@"terminus.root.pid"];
            [[NSString stringWithFormat:@"%d\n", getpid()] writeToFile:pidPath atomically:YES
                encoding:NSUTF8StringEncoding error:nil];
        }
        NSSetUncaughtExceptionHandler(TerminusRootChildExceptionHandler);
        TerminusRootChildCloseFanFds();
        TerminusRootChildAppendLog([NSString stringWithFormat:@"root child: start uid=%d euid=%d gid=%d egid=%d",
            getuid(), geteuid(), getgid(), getegid()]);
        TerminusRootChildLogTightHeartbeat(documentsDirectory);
        if (geteuid() != 0 && getenv("TERMINUS_LAUNCHD_ROOT")) {
            TerminusRootChildAppendLog([NSString stringWithFormat:
                @"root child: launchd spawn did not grant root (uid=%d euid=%d), exiting",
                getuid(), geteuid()]);
            return 15;
        }
        if (geteuid() != 0) {
            // The SETEXEC replaced the process image, but the setuid-root
            // transition did not land: this image is still the app as uid 501.
            // Run the flow again from a fresh exploit; it reaches the same
            // SETEXEC transition, so every attempt is an independent exec race.
            // Bounded so a systematic failure ends in the log.
            int attempt = TerminusRootChildNextAttempt(documentsDirectory);
            if (attempt > 5) {
                TerminusRootChildAppendLog([NSString stringWithFormat:
                    @"root child: not euid 0, attempts exhausted (%d), exiting", attempt]);
                return 10;
            }
            TerminusRootChildAppendLog([NSString stringWithFormat:
                @"root child: not euid 0, retrying the transition (attempt %d)", attempt]);
            dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
                int exitCode = 14;
                @autoreleasepool {
                    DOJailbreaker *jailbreaker = [[DOJailbreaker alloc] init];
                    NSError *error = nil;
                    BOOL didRemove = NO;
                    BOOL showLogs = YES;
                    [jailbreaker runWithError:&error didRemoveJailbreak:&didRemove showLogs:&showLogs];
                    TerminusRootChildAppendLog(error
                        ? [NSString stringWithFormat:@"root child: retry flow error: %@", error.localizedDescription]
                        : @"root child: retry flow returned without root");
                    void (*shutdownFn)(void) = (void (*)(void))dlsym(RTLD_DEFAULT, "terminus_krw_shutdown");
                    if (shutdownFn) shutdownFn();
                }
                _exit(exitCode);
            });
            dispatch_main();
        }
        if (getuid() != 0) {
            if (setgid(0) != 0) TerminusRootChildAppendLog([NSString stringWithFormat:@"root child: setgid(0) failed errno=%d", errno]);
            if (setuid(0) != 0) TerminusRootChildAppendLog([NSString stringWithFormat:@"root child: setuid(0) failed errno=%d", errno]);
            (void)setgroups(0, NULL);
        }
        TerminusRootChildAppendLog([NSString stringWithFormat:@"root child: ids uid=%d euid=%d gid=%d egid=%d",
            getuid(), geteuid(), getgid(), getegid()]);

        NSString *readyPath = [documentsDirectory stringByAppendingPathComponent:@"terminus.root.ready"];
        [[@"ready\n" dataUsingEncoding:NSUTF8StringEncoding] writeToFile:readyPath atomically:YES];
        TerminusRootChildAppendLog(@"root child: wrote ready marker");

        NSString *goPath = [documentsDirectory stringByAppendingPathComponent:@"terminus.root.go"];
        int waited = 0;
        while (![[NSFileManager defaultManager] fileExistsAtPath:goPath] && waited < 15000) {
            usleep(25000);
            waited += 25;
        }
        if (![[NSFileManager defaultManager] fileExistsAtPath:goPath]) {
            TerminusRootChildAppendLog(@"root child: go marker timeout, exiting");
            return 11;
        }
        TerminusRootChildAppendLog(@"root child: go marker seen");

        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            int exitCode = 12;
            @autoreleasepool {
                DOJailbreaker *jailbreaker = [[DOJailbreaker alloc] init];
                NSError *error = nil;
                BOOL didRemove = NO;
                BOOL showLogs = YES;
                [jailbreaker runWithError:&error didRemoveJailbreak:&didRemove showLogs:&showLogs];
                TerminusRootChildAppendLog(error
                    ? [NSString stringWithFormat:@"root child: flow error: %@", error.localizedDescription]
                    : @"root child: flow finished");
                if (getenv("TERMINUS_DEBUG_SERVER")) {
                    // Diagnostic web console. TerminusDebugServerStart blocks in
                    // its accept() loop, so it must not run on this thread: the
                    // finalisation below (SETEXEC uicache, carrier shutdown)
                    // has to proceed regardless.
                    TerminusRootChildAppendLog(@"root child: starting debug server");
                    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
                        TerminusDebugServerStart(gTerminusRootChildLogPath);
                    });
                }
                if (!error) {
                    TerminusRootChildAppendLog(@"root child: finalizing (userspace reboot)");
                    [jailbreaker finalize];
                }
                if (!getenv("TERMINUS_LAUNCHD_ROOT")) {
                    void (*shutdownFn)(void) = (void (*)(void))dlsym(RTLD_DEFAULT, "terminus_krw_shutdown");
                    if (shutdownFn) shutdownFn();
                }
                TerminusRootChildAppendLog(@"root child: exit");
                if (!error) exitCode = 0;
            }
            _exit(exitCode);
        });
        }
        dispatch_main();
    }

    if (argc >= 3) {
        if (!strcmp(argv[1], "trollstore")) {
            if (!strcmp(argv[2], "delete-bootstrap")) {
                [[DOEnvironmentManager sharedManager] deleteBootstrap];
            }
            else if (!strcmp(argv[2], "hide-jailbreak")) {
                [[DOEnvironmentManager sharedManager] setJailbreakHidden:YES];
            }
            return 0;
        }
    }
    
    if (argc >= 2) {
        // Legacy, called by Dopamine 1.x before initiating a jbupdate
        // As updating from 1.x to 2.x is unsupported, just initiate a device reboot
        if (!strcmp(argv[1], "prepare_jbupdate")) {
            [[DOEnvironmentManager sharedManager] reboot];
            return 0;
        }
    }
    
    if ([DOEnvironmentManager sharedManager].isJailbroken) {
        setenv("PATH", "/sbin:/bin:/usr/sbin:/usr/bin:/var/jb/sbin:/var/jb/bin:/var/jb/usr/sbin:/var/jb/usr/bin", 1);
        setenv("TERM", "xterm-256color", 1);
    }
    
    NSString * appDelegateClassName;
    @autoreleasepool {
        // Setup code that might create autoreleased objects goes here.
        appDelegateClassName = NSStringFromClass([DOAppDelegate class]);
    }
    return UIApplicationMain(argc, argv, nil, appDelegateClassName);
}

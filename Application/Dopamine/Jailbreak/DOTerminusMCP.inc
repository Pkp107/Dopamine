// Terminus MCP: root filesystem + kernel R/W server.
//
// This file is textually included at the end of DOJailbreaker.m so it shares
// the Terminus sandbox-escape and KRW helpers. Flow (enabled by the
// TerminusMCPMode Info.plist key or TERMINUS_MCP=1):
//   1. uid-501 app: Terminus exploit -> KRW -> arm the file sandbox escape ->
//      POSIX_SPAWN_SETEXEC into itself with TERMINUS_ROOT_EXEC=1 (uid 0).
//   2. uid-0 root child: fresh KRW carrier -> verify/seed the sandbox escape ->
//      serve MCP over HTTP (JSON-RPC 2.0, tools) on 0.0.0.0:8765.

#import "DOTerminusMCP.h"
#import <sys/socket.h>
#import <netinet/in.h>
#import <netinet/tcp.h>
#import <arpa/inet.h>
#import <netdb.h>
#import <net/if.h>
#import <ifaddrs.h>
#import <dirent.h>
#import <fnmatch.h>
#import <regex.h>
#import <pthread.h>
#import <signal.h>
#import <sys/mount.h>
#import <sys/sysctl.h>
#import <sys/time.h>
#import <sys/uio.h>
#import <time.h>

#define DOMCP_DEFAULT_PORT 8765
#define DOMCP_DISCOVERY_PORT 8766
#define DOMCP_DEFAULT_TOKEN "terminus"
#define DOMCP_MAX_HEADER (128 * 1024)
#define DOMCP_MAX_BODY (192ULL * 1024 * 1024)

static NSString *gDOMCPLogPath = nil;
static NSString *gDOMCPToken = nil;
static uint16_t gDOMCPPort = DOMCP_DEFAULT_PORT;
static uint64_t gDOMCPStartTime = 0;
static volatile uint64_t gDOMCPRequestCount = 0;
static NSLock *gDOMCPLogLock = nil;

static NSString *DOMCPDocumentsPath(void)
{
    const char *docsEnv = getenv("TERMINUS_ROOT_DOCS");
    if (docsEnv && docsEnv[0]) return [NSString stringWithUTF8String:docsEnv];
    NSString *docs = [[[[NSFileManager defaultManager] URLsForDirectory:NSDocumentDirectory inDomains:NSUserDomainMask] firstObject] path];
    return docs ?: @"/var/mobile/Documents";
}

static void DOMCPLog(NSString *format, ...)
{
    va_list args;
    va_start(args, format);
    NSString *line = [[NSString alloc] initWithFormat:format arguments:args];
    va_end(args);
    if (!line.length) return;
    NSString *text = [line stringByAppendingString:@"\n"];
    if (!gDOMCPLogLock) gDOMCPLogLock = [NSLock new];
    [gDOMCPLogLock lock];
    if (gDOMCPLogPath) {
        int fd = open(gDOMCPLogPath.fileSystemRepresentation, O_WRONLY | O_CREAT | O_APPEND, 0644);
        if (fd >= 0) {
            const char *bytes = text.UTF8String;
            size_t length = strlen(bytes);
            size_t done = 0;
            while (done < length) {
                ssize_t n = write(fd, bytes + done, length - done);
                if (n <= 0) break;
                done += (size_t)n;
            }
            close(fd);
        }
    }
    [gDOMCPLogLock unlock];
    fprintf(stderr, "[mcp] %s", text.UTF8String);
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

static NSString *DOMCPJSONString(id object)
{
    if (!object) return @"null";
    if ([object isKindOfClass:[NSString class]]) return object;
    if ([object isKindOfClass:[NSData class]]) {
        return [(NSData *)object base64EncodedStringWithOptions:0];
    }
    NSError *error = nil;
    NSData *data = [NSJSONSerialization dataWithJSONObject:object options:0 error:&error];
    if (!data) {
        return [NSString stringWithFormat:@"<json error: %@>", error.localizedDescription ?: @"?"];
    }
    return [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] ?: @"null";
}

static BOOL DOMCPJSONSafe(id object)
{
    if (!object) return NO;
    if ([object isKindOfClass:[NSString class]] || [object isKindOfClass:[NSNumber class]] ||
        [object isKindOfClass:[NSNull class]]) return YES;
    if ([object isKindOfClass:[NSArray class]]) {
        for (id item in (NSArray *)object) {
            if (!DOMCPJSONSafe(item)) return NO;
        }
        return YES;
    }
    if ([object isKindOfClass:[NSDictionary class]]) {
        NSDictionary *dict = (NSDictionary *)object;
        for (id key in dict) {
            if (![key isKindOfClass:[NSString class]]) return NO;
            if (!DOMCPJSONSafe(dict[key])) return NO;
        }
        return YES;
    }
    return NO;
}

static NSDictionary *DOMCPResultText(NSString *text, BOOL isError)
{
    return @{
        @"content": @[ @{ @"type": @"text", @"text": text ?: @"" } ],
        @"isError": @(isError),
    };
}

static NSDictionary *DOMCPResultJSON(id object)
{
    if (object && !DOMCPJSONSafe(object)) {
        NSMutableArray *clean = [NSMutableArray array];
        if ([object isKindOfClass:[NSArray class]]) {
            for (id item in (NSArray *)object) {
                if (DOMCPJSONSafe(item)) [clean addObject:item];
                else [clean addObject:[NSString stringWithFormat:@"%@", item]];
            }
            object = clean;
        } else {
            object = [NSString stringWithFormat:@"%@", object];
        }
    }
    return DOMCPResultText(DOMCPJSONString(object), NO);
}

static NSDictionary *DOMCPResultError(NSString *format, ...)
{
    va_list args;
    va_start(args, format);
    NSString *message = [[NSString alloc] initWithFormat:format arguments:args];
    va_end(args);
    return DOMCPResultText(message ?: @"error", YES);
}

static NSString *DOMCPStrArg(NSDictionary *args, NSString *key)
{
    id value = args[key];
    if ([value isKindOfClass:[NSString class]]) return (NSString *)value;
    return nil;
}

static BOOL DOMCPHasArg(NSDictionary *args, NSString *key)
{
    return args[key] != nil && args[key] != [NSNull null];
}

static BOOL DOMCPBoolArg(NSDictionary *args, NSString *key, BOOL fallback)
{
    id value = args[key];
    if ([value isKindOfClass:[NSNumber class]]) return [(NSNumber *)value boolValue];
    if ([value isKindOfClass:[NSString class]]) {
        NSString *s = [(NSString *)value lowercaseString];
        if ([s isEqualToString:@"1"] || [s isEqualToString:@"true"] || [s isEqualToString:@"yes"]) return YES;
        if ([s isEqualToString:@"0"] || [s isEqualToString:@"false"] || [s isEqualToString:@"no"]) return NO;
    }
    return fallback;
}

static long long DOMCPIntArg(NSDictionary *args, NSString *key, long long fallback)
{
    id value = args[key];
    if ([value isKindOfClass:[NSNumber class]]) return [(NSNumber *)value longLongValue];
    if ([value isKindOfClass:[NSString class]]) {
        const char *text = [(NSString *)value UTF8String];
        if (!text) return fallback;
        char *end = NULL;
        errno = 0;
        unsigned long long parsed = strtoull(text, &end, 0);
        if (end != text && errno == 0) return (long long)parsed;
    }
    return fallback;
}

static uint64_t DOMCPU64Arg(NSDictionary *args, NSString *key, uint64_t fallback)
{
    id value = args[key];
    if ([value isKindOfClass:[NSNumber class]]) return [(NSNumber *)value unsignedLongLongValue];
    if ([value isKindOfClass:[NSString class]]) {
        const char *text = [(NSString *)value UTF8String];
        if (!text || !text[0]) return fallback;
        char *end = NULL;
        errno = 0;
        unsigned long long parsed = strtoull(text, &end, 0);
        if (end != text && errno == 0) return (uint64_t)parsed;
    }
    return fallback;
}

static NSString *DOMCPModeString(mode_t mode)
{
    return [NSString stringWithFormat:@"%04o", (unsigned)(mode & 07777)];
}

static NSString *DOMCPTypeString(mode_t mode)
{
    if (S_ISREG(mode)) return @"file";
    if (S_ISDIR(mode)) return @"dir";
    if (S_ISLNK(mode)) return @"symlink";
    if (S_ISCHR(mode)) return @"char";
    if (S_ISBLK(mode)) return @"block";
    if (S_ISFIFO(mode)) return @"fifo";
    if (S_ISSOCK(mode)) return @"socket";
    return @"unknown";
}

static NSString *DOMCPISODate(time_t value)
{
    struct tm tmValue;
    gmtime_r(&value, &tmValue);
    char buffer[32] = {0};
    strftime(buffer, sizeof(buffer), "%Y-%m-%dT%H:%M:%SZ", &tmValue);
    return [NSString stringWithUTF8String:buffer];
}

static NSDictionary *DOMCPStatDictionary(const char *path, const struct stat *st, BOOL includeLinkTarget)
{
    NSMutableDictionary *dict = [NSMutableDictionary dictionary];
    dict[@"path"] = [NSString stringWithUTF8String:path] ?: @"";
    dict[@"type"] = DOMCPTypeString(st->st_mode);
    dict[@"mode"] = DOMCPModeString(st->st_mode);
    dict[@"mode_raw"] = @((unsigned)st->st_mode);
    dict[@"size"] = @((unsigned long long)st->st_size);
    dict[@"uid"] = @((unsigned)st->st_uid);
    dict[@"gid"] = @((unsigned)st->st_gid);
    dict[@"ino"] = @((unsigned long long)st->st_ino);
    dict[@"nlink"] = @((unsigned long long)st->st_nlink);
    dict[@"dev"] = @((unsigned long long)st->st_dev);
    dict[@"rdev"] = @((unsigned long long)st->st_rdev);
    dict[@"blocks"] = @((unsigned long long)st->st_blocks);
    dict[@"blksize"] = @((unsigned long long)st->st_blksize);
    dict[@"atime"] = DOMCPISODate(st->st_atime);
    dict[@"mtime"] = DOMCPISODate(st->st_mtime);
    dict[@"ctime"] = DOMCPISODate(st->st_ctime);
    dict[@"birthtime"] = DOMCPISODate(st->st_birthtime);
    dict[@"atime_unix"] = @((long long)st->st_atime);
    dict[@"mtime_unix"] = @((long long)st->st_mtime);
    dict[@"ctime_unix"] = @((long long)st->st_ctime);
    dict[@"birthtime_unix"] = @((long long)st->st_birthtime);
    dict[@"flags"] = @((unsigned)st->st_flags);
    if (includeLinkTarget && S_ISLNK(st->st_mode)) {
        char target[PATH_MAX + 1] = {0};
        ssize_t length = readlink(path, target, PATH_MAX);
        if (length > 0) {
            target[length] = 0;
            dict[@"link_target"] = [NSString stringWithUTF8String:target] ?: @"";
        }
    }
    return dict;
}

static int DOMCPMakeParents(NSString *path)
{
    NSString *parent = [path stringByDeletingLastPathComponent];
    if (!parent.length || [parent isEqualToString:@"/"]) return 0;
    const char *full = parent.fileSystemRepresentation;
    char buffer[PATH_MAX + 1];
    size_t length = strlen(full);
    if (length >= sizeof(buffer)) return ENAMETOOLONG;
    memcpy(buffer, full, length + 1);
    for (size_t i = 1; i < length; i++) {
        if (buffer[i] != '/') continue;
        buffer[i] = 0;
        if (mkdir(buffer, 0755) != 0 && errno != EEXIST) return errno;
        buffer[i] = '/';
    }
    if (mkdir(buffer, 0755) != 0 && errno != EEXIST) return errno;
    return 0;
}

// ---------------------------------------------------------------------------
// File tools
// ---------------------------------------------------------------------------

static NSDictionary *DOMCPToolFSStat(NSDictionary *args)
{
    NSString *path = DOMCPStrArg(args, @"path");
    if (!path.length) return DOMCPResultError(@"path is required");
    BOOL follow = DOMCPBoolArg(args, @"follow_symlinks", YES);
    struct stat st;
    int r = follow ? stat(path.fileSystemRepresentation, &st) : lstat(path.fileSystemRepresentation, &st);
    if (r != 0) {
        int err = errno;
        return DOMCPResultJSON(@{ @"path": path, @"exists": @NO, @"errno": @(err),
            @"error": [NSString stringWithUTF8String:strerror(err)] ?: @"error" });
    }
    NSMutableDictionary *dict = [DOMCPStatDictionary(path.fileSystemRepresentation, &st, !follow || DOMCPBoolArg(args, @"link_target", YES)) mutableCopy];
    dict[@"exists"] = @YES;
    return DOMCPResultJSON(dict);
}

static NSDictionary *DOMCPToolFSList(NSDictionary *args)
{
    NSString *path = DOMCPStrArg(args, @"path") ?: @".";
    long long limit = DOMCPIntArg(args, @"limit", 4000);
    if (limit <= 0) limit = 4000;
    if (limit > 50000) limit = 50000;
    BOOL includeDots = DOMCPBoolArg(args, @"include_dots", NO);
    DIR *dir = opendir(path.fileSystemRepresentation);
    if (!dir) {
        int err = errno;
        return DOMCPResultError(@"opendir(%@) failed: %s (errno %d)", path, strerror(err), err);
    }
    NSMutableArray *entries = [NSMutableArray array];
    BOOL truncated = NO;
    struct dirent *entry;
    while ((entry = readdir(dir)) != NULL) {
        const char *name = entry->d_name;
        if (!includeDots && (!strcmp(name, ".") || !strcmp(name, ".."))) continue;
        if ((long long)entries.count >= limit) { truncated = YES; break; }
        NSString *child = [path stringByAppendingPathComponent:[NSString stringWithUTF8String:name] ?: @""];
        struct stat st;
        if (lstat(child.fileSystemRepresentation, &st) != 0) continue;
        NSMutableDictionary *item = [NSMutableDictionary dictionary];
        item[@"name"] = [NSString stringWithUTF8String:name] ?: @"";
        item[@"type"] = DOMCPTypeString(st.st_mode);
        item[@"size"] = @((unsigned long long)st.st_size);
        item[@"mode"] = DOMCPModeString(st.st_mode);
        item[@"uid"] = @((unsigned)st.st_uid);
        item[@"gid"] = @((unsigned)st.st_gid);
        item[@"mtime_unix"] = @((long long)st.st_mtime);
        if (S_ISLNK(st.st_mode)) {
            char target[PATH_MAX + 1] = {0};
            ssize_t n = readlink(child.fileSystemRepresentation, target, PATH_MAX);
            if (n > 0) {
                target[n] = 0;
                item[@"link_target"] = [NSString stringWithUTF8String:target] ?: @"";
            }
        }
        [entries addObject:item];
    }
    closedir(dir);
    [entries sortUsingComparator:^NSComparisonResult(NSDictionary *a, NSDictionary *b) {
        return [a[@"name"] compare:b[@"name"]];
    }];
    return DOMCPResultJSON(@{ @"path": path, @"count": @(entries.count), @"truncated": @(truncated), @"entries": entries });
}

static NSDictionary *DOMCPToolFSRead(NSDictionary *args)
{
    NSString *path = DOMCPStrArg(args, @"path");
    if (!path.length) return DOMCPResultError(@"path is required");
    long long offset = DOMCPIntArg(args, @"offset", 0);
    long long length = DOMCPIntArg(args, @"length", -1);
    long long maxLength = DOMCPIntArg(args, @"max_length", 4 * 1024 * 1024);
    if (maxLength <= 0 || maxLength > 64LL * 1024 * 1024) maxLength = 64LL * 1024 * 1024;
    int fd = open(path.fileSystemRepresentation, O_RDONLY);
    if (fd < 0) {
        int err = errno;
        return DOMCPResultError(@"open(%@) failed: %s (errno %d)", path, strerror(err), err);
    }
    struct stat st;
    if (fstat(fd, &st) != 0) {
        int err = errno;
        close(fd);
        return DOMCPResultError(@"fstat(%@) failed: %s (errno %d)", path, strerror(err), err);
    }
    if (!S_ISREG(st.st_mode)) {
        close(fd);
        return DOMCPResultError(@"%@ is not a regular file (%@)", path, DOMCPTypeString(st.st_mode));
    }
    off_t size = st.st_size;
    off_t start = (off_t)offset;
    if (start < 0) {
        start = size + start;
        if (start < 0) start = 0;
    }
    if (start > size) start = size;
    off_t available = size - start;
    off_t want = available;
    if (length >= 0 && length < want) want = (off_t)length;
    BOOL truncated = NO;
    if (want > (off_t)maxLength) { want = (off_t)maxLength; truncated = YES; }
    else if (start + want < size && (length < 0 || want < (off_t)length)) { truncated = YES; }
    NSMutableData *data = [NSMutableData dataWithLength:(NSUInteger)want];
    uint8_t *bytes = data.mutableBytes;
    size_t done = 0;
    while (done < (size_t)want) {
        ssize_t n = pread(fd, bytes + done, (size_t)want - done, start + (off_t)done);
        if (n < 0) {
            if (errno == EINTR) continue;
            int err = errno;
            close(fd);
            return DOMCPResultError(@"pread(%@) failed: %s (errno %d)", path, strerror(err), err);
        }
        if (n == 0) break;
        done += (size_t)n;
    }
    close(fd);
    data.length = done;

    NSString *encoding = @"base64";
    NSString *payload = nil;
    if (done == 0) {
        encoding = @"utf8";
        payload = @"";
    } else {
        BOOL binary = NO;
        for (size_t i = 0; i < done && i < 8192; i++) {
            if (bytes[i] == 0) { binary = YES; break; }
        }
        if (!binary) {
            NSString *text = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
            if (text) {
                encoding = @"utf8";
                payload = text;
            }
        }
        if (!payload) payload = [data base64EncodedStringWithOptions:0];
    }
    return DOMCPResultJSON(@{
        @"path": path,
        @"size": @((unsigned long long)size),
        @"offset": @((unsigned long long)start),
        @"length": @((unsigned long long)done),
        @"truncated": @(truncated),
        @"encoding": encoding,
        @"data": payload ?: @"",
    });
}

static NSDictionary *DOMCPToolFSWrite(NSDictionary *args)
{
    NSString *path = DOMCPStrArg(args, @"path");
    if (!path.length) return DOMCPResultError(@"path is required");
    NSData *content = nil;
    NSString *base64 = DOMCPStrArg(args, @"content_base64");
    if (base64) {
        content = [[NSData alloc] initWithBase64EncodedString:base64 options:NSDataBase64DecodingIgnoreUnknownCharacters];
        if (!content) return DOMCPResultError(@"content_base64 is not valid base64");
    } else {
        NSString *text = DOMCPStrArg(args, @"content_text");
        if (!text) text = DOMCPStrArg(args, @"content");
        if (text) content = [text dataUsingEncoding:NSUTF8StringEncoding];
    }
    if (!content) return DOMCPResultError(@"content_base64 or content_text is required");
    BOOL append = DOMCPBoolArg(args, @"append", NO);
    BOOL createParents = DOMCPBoolArg(args, @"create_parents", YES);
    if (createParents) {
        int perr = DOMCPMakeParents(path);
        if (perr != 0 && perr != EEXIST) {
            return DOMCPResultError(@"cannot create parent directories for %@: %s (errno %d)", path, strerror(perr), perr);
        }
    }
    int flags = O_WRONLY | O_CREAT | (append ? O_APPEND : O_TRUNC);
    int fd = open(path.fileSystemRepresentation, flags, 0644);
    if (fd < 0) {
        int err = errno;
        return DOMCPResultError(@"open(%@) failed: %s (errno %d)", path, strerror(err), err);
    }
    const uint8_t *bytes = content.bytes;
    size_t length = content.length;
    size_t done = 0;
    while (done < length) {
        ssize_t n = write(fd, bytes + done, length - done);
        if (n < 0) {
            if (errno == EINTR) continue;
            int err = errno;
            close(fd);
            return DOMCPResultError(@"write(%@) failed: %s (errno %d)", path, strerror(err), err);
        }
        done += (size_t)n;
    }
    if (DOMCPHasArg(args, @"mode")) {
        NSString *modeArg = [args[@"mode"] description];
        mode_t mode = (mode_t)strtol(modeArg.UTF8String ?: "0", NULL, 8);
        if (mode) fchmod(fd, mode);
    }
    struct stat st;
    unsigned long long finalSize = (unsigned long long)done;
    if (fstat(fd, &st) == 0) finalSize = (unsigned long long)st.st_size;
    close(fd);
    return DOMCPResultJSON(@{ @"path": path, @"bytes_written": @((unsigned long long)done), @"size": @(finalSize) });
}

static NSDictionary *DOMCPToolFSMkdir(NSDictionary *args)
{
    NSString *path = DOMCPStrArg(args, @"path");
    if (!path.length) return DOMCPResultError(@"path is required");
    int perr = DOMCPMakeParents(path);
    if (perr != 0 && perr != EEXIST) {
        return DOMCPResultError(@"cannot create parent directories: %s (errno %d)", strerror(perr), perr);
    }
    mode_t mode = 0755;
    if (DOMCPHasArg(args, @"mode")) {
        mode = (mode_t)strtol([args[@"mode"] description].UTF8String ?: "0755", NULL, 8);
    }
    if (mkdir(path.fileSystemRepresentation, mode) != 0 && errno != EEXIST) {
        int err = errno;
        return DOMCPResultError(@"mkdir(%@) failed: %s (errno %d)", path, strerror(err), err);
    }
    chmod(path.fileSystemRepresentation, mode);
    return DOMCPResultJSON(@{ @"path": path, @"created": @YES, @"mode": DOMCPModeString(mode) });
}

static int DOMCPRemoveTree(const char *path, int depth)
{
    if (depth > 128) return ELOOP;
    struct stat st;
    if (lstat(path, &st) != 0) return errno;
    if (!S_ISDIR(st.st_mode)) return unlink(path) == 0 ? 0 : errno;
    if (chmod(path, 0700) != 0) { /* keep going; may still be removable */ }
    DIR *dir = opendir(path);
    if (!dir) return errno;
    char **names = NULL;
    size_t count = 0, capacity = 0;
    struct dirent *entry;
    while ((entry = readdir(dir)) != NULL) {
        if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, "..")) continue;
        if (count == capacity) {
            capacity = capacity ? capacity * 2 : 32;
            char **grown = realloc(names, capacity * sizeof(char *));
            if (!grown) { closedir(dir); return ENOMEM; }
            names = grown;
        }
        names[count++] = strdup(entry->d_name);
    }
    closedir(dir);
    int result = 0;
    for (size_t i = 0; i < count; i++) {
        char child[PATH_MAX + 1];
        int n = snprintf(child, sizeof(child), "%s/%s", path, names[i]);
        if (n > 0 && (size_t)n < sizeof(child)) {
            int r = DOMCPRemoveTree(child, depth + 1);
            if (r != 0 && result == 0) result = r;
        }
        free(names[i]);
    }
    free(names);
    if (result != 0) return result;
    return rmdir(path) == 0 ? 0 : errno;
}

static NSDictionary *DOMCPToolFSDelete(NSDictionary *args)
{
    NSString *path = DOMCPStrArg(args, @"path");
    if (!path.length) return DOMCPResultError(@"path is required");
    if ([path isEqualToString:@"/"]) return DOMCPResultError(@"refusing to delete /");
    BOOL recursive = DOMCPBoolArg(args, @"recursive", NO);
    struct stat st;
    if (lstat(path.fileSystemRepresentation, &st) != 0) {
        int err = errno;
        return DOMCPResultError(@"lstat(%@) failed: %s (errno %d)", path, strerror(err), err);
    }
    int r = 0;
    if (S_ISDIR(st.st_mode)) {
        if (!recursive) {
            r = rmdir(path.fileSystemRepresentation) == 0 ? 0 : errno;
        } else {
            r = DOMCPRemoveTree(path.fileSystemRepresentation, 0);
        }
    } else {
        r = unlink(path.fileSystemRepresentation) == 0 ? 0 : errno;
    }
    if (r != 0) return DOMCPResultError(@"delete(%@) failed: %s (errno %d)", path, strerror(r), r);
    return DOMCPResultJSON(@{ @"path": path, @"deleted": @YES });
}

static NSDictionary *DOMCPToolFSRename(NSDictionary *args)
{
    NSString *from = DOMCPStrArg(args, @"from");
    NSString *to = DOMCPStrArg(args, @"to");
    if (!from.length || !to.length) return DOMCPResultError(@"from and to are required");
    if (DOMCPBoolArg(args, @"create_parents", NO)) DOMCPMakeParents(to);
    if (rename(from.fileSystemRepresentation, to.fileSystemRepresentation) != 0) {
        int err = errno;
        return DOMCPResultError(@"rename(%@ -> %@) failed: %s (errno %d)", from, to, strerror(err), err);
    }
    return DOMCPResultJSON(@{ @"from": from, @"to": to, @"renamed": @YES });
}

static int DOMCPCopyFile(const char *from, const char *to, mode_t mode)
{
    int in = open(from, O_RDONLY);
    if (in < 0) return errno;
    int out = open(to, O_WRONLY | O_CREAT | O_TRUNC, mode & 07777);
    if (out < 0) { int err = errno; close(in); return err; }
    uint8_t *buffer = malloc(1 << 20);
    if (!buffer) { close(in); close(out); return ENOMEM; }
    int result = 0;
    for (;;) {
        ssize_t n = read(in, buffer, 1 << 20);
        if (n < 0) { if (errno == EINTR) continue; result = errno; break; }
        if (n == 0) break;
        size_t done = 0;
        while (done < (size_t)n) {
            ssize_t w = write(out, buffer + done, (size_t)n - done);
            if (w < 0) { if (errno == EINTR) continue; result = errno; break; }
            done += (size_t)w;
        }
        if (result) break;
    }
    free(buffer);
    fchmod(out, mode & 07777);
    close(in);
    close(out);
    return result;
}

static int DOMCPCopyTree(const char *from, const char *to, int depth, long long *files, long long *dirs)
{
    if (depth > 64) return ELOOP;
    struct stat st;
    if (lstat(from, &st) != 0) return errno;
    if (S_ISLNK(st.st_mode)) {
        char target[PATH_MAX + 1] = {0};
        ssize_t n = readlink(from, target, PATH_MAX);
        if (n < 0) return errno;
        target[n] = 0;
        if (symlink(target, to) != 0 && errno != EEXIST) return errno;
        return 0;
    }
    if (S_ISREG(st.st_mode)) {
        int r = DOMCPCopyFile(from, to, st.st_mode);
        if (r == 0 && files) (*files)++;
        return r;
    }
    if (!S_ISDIR(st.st_mode)) return EINVAL;
    if (mkdir(to, st.st_mode & 07777) != 0 && errno != EEXIST) return errno;
    chmod(to, st.st_mode & 07777);
    if (dirs) (*dirs)++;
    DIR *dir = opendir(from);
    if (!dir) return errno;
    int result = 0;
    struct dirent *entry;
    while ((entry = readdir(dir)) != NULL) {
        if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, "..")) continue;
        char src[PATH_MAX + 1], dst[PATH_MAX + 1];
        int n1 = snprintf(src, sizeof(src), "%s/%s", from, entry->d_name);
        int n2 = snprintf(dst, sizeof(dst), "%s/%s", to, entry->d_name);
        if (n1 <= 0 || (size_t)n1 >= sizeof(src) || n2 <= 0 || (size_t)n2 >= sizeof(dst)) { result = ENAMETOOLONG; break; }
        int r = DOMCPCopyTree(src, dst, depth + 1, files, dirs);
        if (r != 0) { result = r; break; }
    }
    closedir(dir);
    return result;
}

static NSDictionary *DOMCPToolFSCopy(NSDictionary *args)
{
    NSString *from = DOMCPStrArg(args, @"from");
    NSString *to = DOMCPStrArg(args, @"to");
    if (!from.length || !to.length) return DOMCPResultError(@"from and to are required");
    long long files = 0, dirs = 0;
    int r = DOMCPCopyTree(from.fileSystemRepresentation, to.fileSystemRepresentation, 0, &files, &dirs);
    if (r != 0) return DOMCPResultError(@"copy(%@ -> %@) failed: %s (errno %d)", from, to, strerror(r), r);
    return DOMCPResultJSON(@{ @"from": from, @"to": to, @"files": @(files), @"dirs": @(dirs) });
}

static NSDictionary *DOMCPToolFSChmod(NSDictionary *args)
{
    NSString *path = DOMCPStrArg(args, @"path");
    if (!path.length) return DOMCPResultError(@"path is required");
    if (!DOMCPHasArg(args, @"mode")) return DOMCPResultError(@"mode is required (octal string, e.g. \"0755\")");
    mode_t mode = (mode_t)strtol([args[@"mode"] description].UTF8String ?: "0", NULL, 8);
    BOOL follow = DOMCPBoolArg(args, @"follow_symlinks", YES);
    if (follow) {
        if (chmod(path.fileSystemRepresentation, mode) != 0) {
            int err = errno;
            return DOMCPResultError(@"chmod(%@) failed: %s (errno %d)", path, strerror(err), err);
        }
    } else {
        if (lchmod(path.fileSystemRepresentation, mode) != 0) {
            int err = errno;
            return DOMCPResultError(@"lchmod(%@) failed: %s (errno %d)", path, strerror(err), err);
        }
    }
    return DOMCPResultJSON(@{ @"path": path, @"mode": DOMCPModeString(mode) });
}

static NSDictionary *DOMCPToolFSChown(NSDictionary *args)
{
    NSString *path = DOMCPStrArg(args, @"path");
    if (!path.length) return DOMCPResultError(@"path is required");
    uid_t uid = (uid_t)DOMCPIntArg(args, @"uid", -1);
    gid_t gid = (gid_t)DOMCPIntArg(args, @"gid", -1);
    if (!DOMCPHasArg(args, @"uid")) uid = (uid_t)-1;
    if (!DOMCPHasArg(args, @"gid")) gid = (gid_t)-1;
    BOOL follow = DOMCPBoolArg(args, @"follow_symlinks", NO);
    int r = follow ? chown(path.fileSystemRepresentation, uid, gid) : lchown(path.fileSystemRepresentation, uid, gid);
    if (r != 0) {
        int err = errno;
        return DOMCPResultError(@"chown(%@) failed: %s (errno %d)", path, strerror(err), err);
    }
    return DOMCPResultJSON(@{ @"path": path, @"uid": @((long long)uid), @"gid": @((long long)gid) });
}

static NSDictionary *DOMCPToolFSSymlink(NSDictionary *args)
{
    NSString *target = DOMCPStrArg(args, @"target");
    NSString *linkPath = DOMCPStrArg(args, @"path");
    if (!linkPath.length) linkPath = DOMCPStrArg(args, @"link_path");
    if (!target.length || !linkPath.length) return DOMCPResultError(@"target and path are required");
    if (symlink(target.fileSystemRepresentation, linkPath.fileSystemRepresentation) != 0) {
        int err = errno;
        return DOMCPResultError(@"symlink(%@, %@) failed: %s (errno %d)", target, linkPath, strerror(err), err);
    }
    return DOMCPResultJSON(@{ @"target": target, @"path": linkPath });
}

static NSDictionary *DOMCPToolFSLink(NSDictionary *args)
{
    NSString *from = DOMCPStrArg(args, @"from");
    NSString *to = DOMCPStrArg(args, @"to");
    if (!from.length || !to.length) return DOMCPResultError(@"from and to are required");
    if (link(from.fileSystemRepresentation, to.fileSystemRepresentation) != 0) {
        int err = errno;
        return DOMCPResultError(@"link(%@, %@) failed: %s (errno %d)", from, to, strerror(err), err);
    }
    return DOMCPResultJSON(@{ @"from": from, @"to": to });
}

static NSDictionary *DOMCPToolFSXattr(NSDictionary *args)
{
    NSString *path = DOMCPStrArg(args, @"path");
    if (!path.length) return DOMCPResultError(@"path is required");
    NSString *action = DOMCPStrArg(args, @"action") ?: @"list";
    const char *p = path.fileSystemRepresentation;
    BOOL follow = DOMCPBoolArg(args, @"follow_symlinks", NO);
    if ([action isEqualToString:@"list"]) {
        ssize_t size = follow ? listxattr(p, NULL, 0, 0) : listxattr(p, NULL, 0, XATTR_NOFOLLOW);
        if (size < 0) return DOMCPResultError(@"listxattr failed: %s", strerror(errno));
        NSMutableData *data = [NSMutableData dataWithLength:(NSUInteger)size + 1];
        ssize_t got = follow ? listxattr(p, data.mutableBytes, (size_t)size, 0)
                             : listxattr(p, data.mutableBytes, (size_t)size, XATTR_NOFOLLOW);
        if (got < 0) return DOMCPResultError(@"listxattr read failed: %s", strerror(errno));
        NSMutableArray *names = [NSMutableArray array];
        const char *bytes = data.bytes;
        size_t i = 0;
        while (i < (size_t)got) {
            NSString *name = [NSString stringWithUTF8String:bytes + i];
            if (name.length) [names addObject:name];
            i += strlen(bytes + i) + 1;
        }
        return DOMCPResultJSON(@{ @"path": path, @"xattrs": names });
    }
    NSString *name = DOMCPStrArg(args, @"name");
    if (!name.length) return DOMCPResultError(@"name is required for %@", action);
    if ([action isEqualToString:@"get"]) {
        ssize_t size = follow ? getxattr(p, name.UTF8String, NULL, 0, 0, 0)
                              : getxattr(p, name.UTF8String, NULL, 0, 0, XATTR_NOFOLLOW);
        if (size < 0) return DOMCPResultError(@"getxattr(%@) failed: %s", name, strerror(errno));
        NSMutableData *data = [NSMutableData dataWithLength:(NSUInteger)size];
        ssize_t got = follow ? getxattr(p, name.UTF8String, data.mutableBytes, (size_t)size, 0, 0)
                             : getxattr(p, name.UTF8String, data.mutableBytes, (size_t)size, 0, XATTR_NOFOLLOW);
        if (got < 0) return DOMCPResultError(@"getxattr(%@) read failed: %s", name, strerror(errno));
        data.length = (NSUInteger)got;
        NSString *text = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
        return DOMCPResultJSON(@{ @"path": path, @"name": name, @"length": @(got),
            @"encoding": text ? @"utf8" : @"base64",
            @"value": text ?: [data base64EncodedStringWithOptions:0] });
    }
    if ([action isEqualToString:@"set"]) {
        NSData *value = nil;
        NSString *b64 = DOMCPStrArg(args, @"value_base64");
        if (b64) value = [[NSData alloc] initWithBase64EncodedString:b64 options:NSDataBase64DecodingIgnoreUnknownCharacters];
        else {
            NSString *text = DOMCPStrArg(args, @"value_text");
            if (text) value = [text dataUsingEncoding:NSUTF8StringEncoding];
        }
        if (!value) value = [NSData data];
        int flags = (int)DOMCPIntArg(args, @"flags", 0);
        int r = follow ? setxattr(p, name.UTF8String, value.bytes, value.length, 0, flags)
                       : setxattr(p, name.UTF8String, value.bytes, value.length, 0, flags | XATTR_NOFOLLOW);
        if (r != 0) return DOMCPResultError(@"setxattr(%@) failed: %s", name, strerror(errno));
        return DOMCPResultJSON(@{ @"path": path, @"name": name, @"set": @YES, @"length": @((unsigned long long)value.length) });
    }
    if ([action isEqualToString:@"remove"]) {
        int r = follow ? removexattr(p, name.UTF8String, 0) : removexattr(p, name.UTF8String, XATTR_NOFOLLOW);
        if (r != 0) return DOMCPResultError(@"removexattr(%@) failed: %s", name, strerror(errno));
        return DOMCPResultJSON(@{ @"path": path, @"name": name, @"removed": @YES });
    }
    return DOMCPResultError(@"unknown xattr action '%@' (list|get|set|remove)", action);
}

static NSDictionary *DOMCPToolFSDf(NSDictionary *args)
{
    NSString *path = DOMCPStrArg(args, @"path") ?: @"/";
    struct statfs fs;
    if (statfs(path.fileSystemRepresentation, &fs) != 0) {
        return DOMCPResultError(@"statfs(%@) failed: %s", path, strerror(errno));
    }
    unsigned long long blockSize = fs.f_bsize > 0 ? (unsigned long long)fs.f_bsize : (unsigned long long)fs.f_iosize;
    return DOMCPResultJSON(@{
        @"path": path,
        @"fs_type": @(fs.f_type),
        @"fstypename": [NSString stringWithUTF8String:fs.f_fstypename] ?: @"",
        @"mntonname": [NSString stringWithUTF8String:fs.f_mntonname] ?: @"",
        @"mntfromname": [NSString stringWithUTF8String:fs.f_mntfromname] ?: @"",
        @"block_size": @(blockSize),
        @"blocks": @((unsigned long long)fs.f_blocks),
        @"blocks_free": @((unsigned long long)fs.f_bfree),
        @"blocks_available": @((unsigned long long)fs.f_bavail),
        @"files": @((unsigned long long)fs.f_files),
        @"files_free": @((unsigned long long)fs.f_ffree),
        @"total_bytes": @((unsigned long long)fs.f_blocks * blockSize),
        @"free_bytes": @((unsigned long long)fs.f_bfree * blockSize),
        @"available_bytes": @((unsigned long long)fs.f_bavail * blockSize),
        @"flags": @((unsigned long long)fs.f_flags),
    });
}

// Directory walker shared by fs_find and fs_grep.
typedef void (^DOMCPWalkBlock)(NSString *path, const struct stat *st, int depth, BOOL *stop);

static void DOMCPWalkDirectory(NSString *root, int maxDepth, DOMCPWalkBlock block)
{
    struct stat rootStat;
    if (lstat(root.fileSystemRepresentation, &rootStat) != 0) return;
    BOOL stop = NO;
    block(root, &rootStat, 0, &stop);
    if (stop || maxDepth <= 0 || !S_ISDIR(rootStat.st_mode)) return;

    NSMutableArray *stack = [NSMutableArray array];
    [stack addObject:@[ root, @(1) ]];
    while (stack.count > 0 && !stop) {
        @autoreleasepool {
            NSArray *item = stack.lastObject;
            [stack removeLastObject];
            NSString *dirPath = item[0];
            int depth = [item[1] intValue];
            if (depth > maxDepth) continue;
            DIR *dir = opendir(dirPath.fileSystemRepresentation);
            if (!dir) continue;
            struct dirent *entry;
            while ((entry = readdir(dir)) != NULL && !stop) {
                if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, "..")) continue;
                NSString *name = [NSString stringWithUTF8String:entry->d_name];
                if (!name.length) continue;
                NSString *child = [dirPath stringByAppendingPathComponent:name];
                struct stat st;
                if (lstat(child.fileSystemRepresentation, &st) != 0) continue;
                block(child, &st, depth, &stop);
                if (stop) break;
                if (S_ISDIR(st.st_mode) && depth < maxDepth) {
                    [stack addObject:@[ child, @(depth + 1) ]];
                }
            }
            closedir(dir);
        }
    }
}

static NSDictionary *DOMCPToolFSFind(NSDictionary *args)
{
    NSString *root = DOMCPStrArg(args, @"root") ?: DOMCPStrArg(args, @"path");
    if (!root.length) root = @"/";
    NSString *namePattern = DOMCPStrArg(args, @"name");
    NSString *pathPattern = DOMCPStrArg(args, @"path_glob");
    NSString *type = DOMCPStrArg(args, @"type") ?: @"any";
    long long maxDepth = DOMCPIntArg(args, @"max_depth", 8);
    if (maxDepth < 0) maxDepth = 0;
    if (maxDepth > 64) maxDepth = 64;
    long long limit = DOMCPIntArg(args, @"limit", 500);
    if (limit <= 0) limit = 500;
    if (limit > 20000) limit = 20000;
    long long minSize = DOMCPIntArg(args, @"min_size", -1);
    BOOL wantFile = [type isEqualToString:@"f"] || [type isEqualToString:@"file"];
    BOOL wantDir = [type isEqualToString:@"d"] || [type isEqualToString:@"dir"];
    BOOL wantLink = [type isEqualToString:@"l"] || [type isEqualToString:@"symlink"];

    NSMutableArray *matches = [NSMutableArray array];
    __block BOOL truncated = NO;
    DOMCPWalkDirectory(root, (int)maxDepth, ^(NSString *path, const struct stat *st, int depth, BOOL *stop) {
        if (wantFile && !S_ISREG(st->st_mode)) return;
        if (wantDir && !S_ISDIR(st->st_mode)) return;
        if (wantLink && !S_ISLNK(st->st_mode)) return;
        if (minSize >= 0 && (long long)st->st_size < minSize) return;
        NSString *base = path.lastPathComponent;
        if (namePattern && fnmatch(namePattern.UTF8String, base.UTF8String ?: "", 0) != 0) return;
        if (pathPattern && fnmatch(pathPattern.UTF8String, path.UTF8String ?: "", 0) != 0) return;
        if ((long long)matches.count >= limit) { truncated = YES; *stop = YES; return; }
        [matches addObject:@{
            @"path": path,
            @"type": DOMCPTypeString(st->st_mode),
            @"size": @((unsigned long long)st->st_size),
            @"mode": DOMCPModeString(st->st_mode),
            @"uid": @((unsigned)st->st_uid),
            @"gid": @((unsigned)st->st_gid),
        }];
    });
    return DOMCPResultJSON(@{ @"root": root, @"count": @(matches.count), @"truncated": @(truncated), @"matches": matches });
}

static NSDictionary *DOMCPToolFSGrep(NSDictionary *args)
{
    NSString *root = DOMCPStrArg(args, @"path") ?: DOMCPStrArg(args, @"root") ?: @".";
    NSString *pattern = DOMCPStrArg(args, @"pattern");
    if (!pattern.length) return DOMCPResultError(@"pattern is required");
    BOOL useRegex = DOMCPBoolArg(args, @"regex", NO);
    BOOL caseInsensitive = DOMCPBoolArg(args, @"case_insensitive", NO);
    NSString *fileGlob = DOMCPStrArg(args, @"file_glob") ?: @"*";
    long long maxMatches = DOMCPIntArg(args, @"max_matches", 200);
    if (maxMatches <= 0) maxMatches = 200;
    if (maxMatches > 5000) maxMatches = 5000;
    long long maxFileSize = DOMCPIntArg(args, @"max_file_size", 2 * 1024 * 1024);
    if (maxFileSize <= 0) maxFileSize = 2 * 1024 * 1024;
    long long maxDepth = DOMCPIntArg(args, @"max_depth", 10);
    if (maxDepth < 0) maxDepth = 0;
    if (maxDepth > 64) maxDepth = 64;

    NSRegularExpression *regex = nil;
    if (useRegex) {
        NSError *error = nil;
        regex = [NSRegularExpression regularExpressionWithPattern:pattern
            options:(caseInsensitive ? NSRegularExpressionCaseInsensitive : 0) error:&error];
        if (!regex) return DOMCPResultError(@"invalid regex: %@", error.localizedDescription ?: @"?");
    }
    NSMutableArray *matches = [NSMutableArray array];
    __block BOOL truncated = NO;
    __block long long scannedFiles = 0;
    NSData *patternData = [pattern dataUsingEncoding:NSUTF8StringEncoding];
    DOMCPWalkDirectory(root, (int)maxDepth, ^(NSString *path, const struct stat *st, int depth, BOOL *stop) {
        if (!S_ISREG(st->st_mode)) return;
        if (st->st_size > maxFileSize) return;
        if (fnmatch(fileGlob.UTF8String, path.lastPathComponent.UTF8String ?: "", 0) != 0) return;
        if ((long long)matches.count >= maxMatches) { truncated = YES; *stop = YES; return; }
        NSData *data = [NSData dataWithContentsOfFile:path options:NSDataReadingMappedIfSafe error:nil];
        if (!data || data.length == 0) return;
        scannedFiles++;
        const uint8_t *bytes = data.bytes;
        size_t checkLength = MIN(data.length, (NSUInteger)8192);
        for (size_t i = 0; i < checkLength; i++) {
            if (bytes[i] == 0) return; // binary
        }
        NSString *text = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
        if (!text && !useRegex) {
            // Fall back to a raw byte search for non-UTF8 files.
            NSRange found = [data rangeOfData:patternData options:0 range:NSMakeRange(0, data.length)];
            if (found.location != NSNotFound) {
                [matches addObject:@{ @"path": path, @"line": @0, @"text": [data subdataWithRange:NSMakeRange(found.location, MIN(data.length - found.location, (NSUInteger)120))].description }];
            }
            return;
        }
        if (!text) return;
        NSArray<NSString *> *lines = [text componentsSeparatedByString:@"\n"];
        for (NSUInteger index = 0; index < lines.count; index++) {
            NSString *line = lines[index];
            BOOL hit = NO;
            if (regex) {
                hit = [regex firstMatchInString:line options:0 range:NSMakeRange(0, line.length)] != nil;
            } else {
                hit = [line rangeOfString:pattern
                    options:(caseInsensitive ? NSCaseInsensitiveSearch : 0)].location != NSNotFound;
            }
            if (!hit) continue;
            NSString *shown = line.length > 400 ? [[line substringToIndex:400] stringByAppendingString:@"..."] : line;
            if (shown.length && [shown hasSuffix:@"\r"]) shown = [shown substringToIndex:shown.length - 1];
            [matches addObject:@{ @"path": path, @"line": @((long long)index + 1), @"text": shown }];
            if ((long long)matches.count >= maxMatches) { truncated = YES; *stop = YES; return; }
        }
    });
    return DOMCPResultJSON(@{ @"root": root, @"pattern": pattern, @"files_scanned": @(scannedFiles),
        @"count": @(matches.count), @"truncated": @(truncated), @"matches": matches });
}

// ---------------------------------------------------------------------------
// Process / kernel / system tools
// ---------------------------------------------------------------------------

static NSDictionary *DOMCPToolProcList(NSDictionary *args)
{
    if (!gPrimitives.kreadbuf || !koffsetof(proc, pid) || !koffsetof(proc, list_next)) {
        return DOMCPResultError(@"kernel read primitive unavailable");
    }
    NSMutableArray *out = [NSMutableArray array];
    proc_iterate(^(uint64_t proc, bool *stop) {
        if (out.count >= 4096) { *stop = true; return; }
        uint32_t pid = kread32(proc + koffsetof(proc, pid));
        uint64_t ucred = proc_ucred(proc);
        uint32_t uid = (ucred && koffsetof(ucred, uid)) ? kread32(ucred + koffsetof(ucred, uid)) : 0xffffffffU;
        [out addObject:@{
            @"pid": @(pid),
            @"uid": @(uid),
            @"proc": [NSString stringWithFormat:@"0x%llx", proc],
        }];
    });
    return DOMCPResultJSON(@{ @"count": @(out.count), @"processes": out });
}

static NSDictionary *DOMCPToolKRWRead(NSDictionary *args)
{
    if (!gPrimitives.kreadbuf) return DOMCPResultError(@"kernel read primitive unavailable");
    uint64_t address = DOMCPU64Arg(args, @"address", 0);
    if (!address) return DOMCPResultError(@"address is required (hex string or number)");
    uint64_t size = DOMCPU64Arg(args, @"size", 64);
    if (size == 0) return DOMCPResultError(@"size must be positive");
    if (size > 0x10000) size = 0x10000;
    uint8_t *buffer = calloc(1, (size_t)size);
    if (!buffer) return DOMCPResultError(@"out of memory");
    int r = kreadbuf(address, buffer, (size_t)size);
    if (r != 0) {
        free(buffer);
        return DOMCPResultError(@"kreadbuf(0x%llx, %llu) failed: %d", address, size, r);
    }
    NSMutableString *hex = [NSMutableString stringWithCapacity:(NSUInteger)size * 2];
    for (uint64_t i = 0; i < size; i++) [hex appendFormat:@"%02x", buffer[i]];
    NSMutableString *ascii = [NSMutableString string];
    for (uint64_t i = 0; i < size && i < 512; i++) {
        uint8_t c = buffer[i];
        [ascii appendFormat:@"%c", (c >= 32 && c < 127) ? c : '.'];
    }
    free(buffer);
    return DOMCPResultJSON(@{ @"address": [NSString stringWithFormat:@"0x%llx", address],
        @"size": @(size), @"hex": hex, @"ascii": ascii });
}

static NSDictionary *DOMCPToolKRWWrite(NSDictionary *args)
{
    if (!gPrimitives.kwritebuf) return DOMCPResultError(@"kernel write primitive unavailable");
    uint64_t address = DOMCPU64Arg(args, @"address", 0);
    if (!address) return DOMCPResultError(@"address is required");
    NSData *data = nil;
    NSString *hexString = DOMCPStrArg(args, @"data_hex");
    if (hexString) {
        NSMutableData *bytes = [NSMutableData data];
        const char *hex = hexString.UTF8String;
        size_t length = strlen(hex);
        for (size_t i = 0; i + 1 < length; i += 2) {
            char pair[3] = { hex[i], hex[i + 1], 0 };
            unsigned int value = 0;
            if (sscanf(pair, "%x", &value) != 1) break;
            uint8_t byte = (uint8_t)value;
            [bytes appendBytes:&byte length:1];
        }
        data = bytes;
    } else {
        NSString *b64 = DOMCPStrArg(args, @"data_base64");
        if (b64) data = [[NSData alloc] initWithBase64EncodedString:b64 options:NSDataBase64DecodingIgnoreUnknownCharacters];
    }
    if (!data.length) return DOMCPResultError(@"data_hex or data_base64 is required");
    BOOL force = DOMCPBoolArg(args, @"force", NO);
    if (!force && gJBTerminusWriteIsSafe) {
        int safe = gJBTerminusWriteIsSafe(address);
        if (safe != 1) {
            return DOMCPResultError(@"write to 0x%llx refused by aperture safety check (%d); pass force=true to override",
                address, safe);
        }
    }
    int r = kwritebuf(address, data.bytes, data.length);
    if (r != 0) {
        return DOMCPResultError(@"kwritebuf(0x%llx, %lu) failed: %d", address,
            (unsigned long)data.length, r);
    }
    return DOMCPResultJSON(@{ @"address": [NSString stringWithFormat:@"0x%llx", address],
        @"bytes_written": @((unsigned long long)data.length) });
}

static NSDictionary *DOMCPToolSysInfo(NSDictionary *args)
{
    NSMutableDictionary *info = [NSMutableDictionary dictionary];
    struct utsname uts;
    if (uname(&uts) == 0) {
        info[@"sysname"] = [NSString stringWithUTF8String:uts.sysname] ?: @"";
        info[@"nodename"] = [NSString stringWithUTF8String:uts.nodename] ?: @"";
        info[@"release"] = [NSString stringWithUTF8String:uts.release] ?: @"";
        info[@"version"] = [NSString stringWithUTF8String:uts.version] ?: @"";
        info[@"machine"] = [NSString stringWithUTF8String:uts.machine] ?: @"";
    }
    char value[256] = {0};
    size_t size = sizeof(value);
    if (sysctlbyname("kern.osversion", value, &size, NULL, 0) == 0) info[@"os_build"] = [NSString stringWithUTF8String:value] ?: @"";
    size = sizeof(value);
    if (sysctlbyname("kern.osproductversion", value, &size, NULL, 0) == 0) info[@"os_version"] = [NSString stringWithUTF8String:value] ?: @"";
    size = sizeof(value);
    if (sysctlbyname("hw.model", value, &size, NULL, 0) == 0) info[@"hw_model"] = [NSString stringWithUTF8String:value] ?: @"";
    info[@"uid"] = @(getuid());
    info[@"euid"] = @(geteuid());
    info[@"gid"] = @(getgid());
    info[@"egid"] = @(getegid());
    info[@"pid"] = @(getpid());
    info[@"ppid"] = @(getppid());

    uint64_t memsize = 0;
    size = sizeof(memsize);
    if (sysctlbyname("hw.memsize", &memsize, &size, NULL, 0) == 0) info[@"memory_bytes"] = @(memsize);
    uint32_t pagesize = 0;
    size = sizeof(pagesize);
    if (sysctlbyname("hw.pagesize", &pagesize, &size, NULL, 0) == 0) info[@"page_size"] = @(pagesize);
    uint32_t ncpu = 0;
    size = sizeof(ncpu);
    if (sysctlbyname("hw.ncpu", &ncpu, &size, NULL, 0) == 0) info[@"cpu_count"] = @(ncpu);

    struct timeval boot;
    size = sizeof(boot);
    if (sysctlbyname("kern.boottime", &boot, &size, NULL, 0) == 0) {
        info[@"boot_time_unix"] = @((long long)boot.tv_sec);
    }
    struct timeval now;
    gettimeofday(&now, NULL);
    info[@"now_unix"] = @((long long)now.tv_sec);
    if (gDOMCPStartTime) {
        info[@"mcp_uptime_seconds"] = @((long long)now.tv_sec - (long long)gDOMCPStartTime);
    }

    uint32_t csflags = 0;
    if (csops(getpid(), CS_OPS_STATUS, &csflags, sizeof(csflags)) == 0) info[@"csflags"] = @(csflags);
    info[@"kernel_slide"] = [NSString stringWithFormat:@"0x%llx", (unsigned long long)gSystemInfo.kernelConstant.slide];
    info[@"krw_active"] = @(gPrimitives.kreadbuf != NULL && gPrimitives.kwritebuf != NULL);

    struct statfs rootfs;
    if (statfs("/", &rootfs) == 0) {
        unsigned long long blockSize = rootfs.f_bsize;
        info[@"root_total_bytes"] = @((unsigned long long)rootfs.f_blocks * blockSize);
        info[@"root_free_bytes"] = @((unsigned long long)rootfs.f_bfree * blockSize);
    }
    struct statfs varfs;
    if (statfs("/private/var", &varfs) == 0) {
        unsigned long long blockSize = varfs.f_bsize;
        info[@"data_total_bytes"] = @((unsigned long long)varfs.f_blocks * blockSize);
        info[@"data_free_bytes"] = @((unsigned long long)varfs.f_bfree * blockSize);
        info[@"data_available_bytes"] = @((unsigned long long)varfs.f_bavail * blockSize);
    }

    errno = 0;
    int forkCheck = sandbox_check(getpid(), "process-fork", 0);
    int forkErrno = errno;
    errno = 0;
    int fileCheck = sandbox_check(getpid(), "file-write-data", SANDBOX_FILTER_PATH, "/private/var/mobile/.terminus_mcp_probe");
    int fileErrno = errno;
    info[@"sandbox_process_fork"] = @(forkCheck);
    info[@"sandbox_process_fork_errno"] = @(forkErrno);
    info[@"sandbox_file_write_data"] = @(fileCheck);
    info[@"sandbox_file_write_data_errno"] = @(fileErrno);

    const char *probe = "/private/var/mobile/.terminus_mcp_probe";
    int fd = open(probe, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    info[@"probe_open"] = @(fd >= 0);
    if (fd >= 0) {
        write(fd, "ok", 2);
        close(fd);
        unlink(probe);
    } else {
        info[@"probe_errno"] = @(errno);
    }

    NSMutableArray *interfaces = [NSMutableArray array];
    struct ifaddrs *list = NULL;
    if (getifaddrs(&list) == 0) {
        for (struct ifaddrs *entry = list; entry; entry = entry->ifa_next) {
            if (!entry->ifa_addr) continue;
            int family = entry->ifa_addr->sa_family;
            if (family != AF_INET && family != AF_INET6) continue;
            char host[INET6_ADDRSTRLEN] = {0};
            if (family == AF_INET) {
                inet_ntop(AF_INET, &((struct sockaddr_in *)entry->ifa_addr)->sin_addr, host, sizeof(host));
            } else {
                inet_ntop(AF_INET6, &((struct sockaddr_in6 *)entry->ifa_addr)->sin6_addr, host, sizeof(host));
            }
            [interfaces addObject:@{
                @"name": [NSString stringWithUTF8String:entry->ifa_name] ?: @"",
                @"family": family == AF_INET ? @"ipv4" : @"ipv6",
                @"address": [NSString stringWithUTF8String:host] ?: @"",
                @"flags": @(entry->ifa_flags),
            }];
        }
        freeifaddrs(list);
    }
    info[@"interfaces"] = interfaces;
    return DOMCPResultJSON(info);
}

static NSDictionary *DOMCPToolLogRead(NSDictionary *args)
{
    NSString *name = DOMCPStrArg(args, @"name") ?: @"terminus.mcp.log";
    if ([name containsString:@"/"]) return DOMCPResultError(@"name must be a plain file name in the app Documents folder");
    long long lines = DOMCPIntArg(args, @"lines", 200);
    if (lines <= 0) lines = 200;
    if (lines > 5000) lines = 5000;
    NSString *path = [DOMCPDocumentsPath() stringByAppendingPathComponent:name];
    NSString *content = [NSString stringWithContentsOfFile:path encoding:NSUTF8StringEncoding error:nil];
    if (!content) {
        NSData *data = [NSData dataWithContentsOfFile:path];
        if (!data) return DOMCPResultError(@"cannot read %@", name);
        content = [[NSString alloc] initWithData:data encoding:NSISOLatin1StringEncoding] ?: @"";
    }
    NSArray<NSString *> *all = [content componentsSeparatedByString:@"\n"];
    NSUInteger start = all.count > (NSUInteger)lines ? all.count - (NSUInteger)lines : 0;
    NSArray<NSString *> *tail = [all subarrayWithRange:NSMakeRange(start, all.count - start)];
    NSString *joined = [tail componentsJoinedByString:@"\n"];
    if (joined.length > 256 * 1024) joined = [joined substringFromIndex:joined.length - 256 * 1024];
    return DOMCPResultJSON(@{ @"name": name, @"lines": @(tail.count), @"content": joined });
}

static NSDictionary *DOMCPToolNetFetch(NSDictionary *args)
{
    NSString *urlString = DOMCPStrArg(args, @"url");
    if (!urlString.length) return DOMCPResultError(@"url is required");
    NSURL *url = [NSURL URLWithString:urlString];
    if (!url) return DOMCPResultError(@"invalid url");
    NSString *method = DOMCPStrArg(args, @"method") ?: @"GET";
    NSMutableURLRequest *request = [NSMutableURLRequest requestWithURL:url];
    request.HTTPMethod = method;
    double timeout = (double)DOMCPIntArg(args, @"timeout", 30);
    if (timeout < 1) timeout = 1;
    if (timeout > 600) timeout = 600;
    request.timeoutInterval = timeout;
    NSDictionary *headers = args[@"headers"];
    if ([headers isKindOfClass:[NSDictionary class]]) {
        for (id key in (NSDictionary *)headers) {
            if ([key isKindOfClass:[NSString class]]) {
                [request setValue:[NSString stringWithFormat:@"%@", headers[key]] forHTTPHeaderField:key];
            }
        }
    }
    NSString *bodyB64 = DOMCPStrArg(args, @"body_base64");
    NSString *bodyText = DOMCPStrArg(args, @"body_text");
    if (bodyB64) {
        NSData *body = [[NSData alloc] initWithBase64EncodedString:bodyB64 options:NSDataBase64DecodingIgnoreUnknownCharacters];
        if (!body) return DOMCPResultError(@"body_base64 is not valid base64");
        request.HTTPBody = body;
    } else if (bodyText) {
        request.HTTPBody = [bodyText dataUsingEncoding:NSUTF8StringEncoding];
    }
    long long maxBytes = DOMCPIntArg(args, @"max_bytes", 8 * 1024 * 1024);
    if (maxBytes <= 0) maxBytes = 8 * 1024 * 1024;
    if (maxBytes > 64LL * 1024 * 1024) maxBytes = 64LL * 1024 * 1024;

    NSURLSessionConfiguration *config = [NSURLSessionConfiguration ephemeralSessionConfiguration];
    NSURLSession *session = [NSURLSession sessionWithConfiguration:config];
    dispatch_semaphore_t semaphore = dispatch_semaphore_create(0);
    __block NSData *responseData = nil;
    __block NSURLResponse *response = nil;
    __block NSError *taskError = nil;
    NSURLSessionDataTask *task = [session dataTaskWithRequest:request completionHandler:^(NSData *data, NSURLResponse *resp, NSError *error) {
        responseData = data;
        response = resp;
        taskError = error;
        dispatch_semaphore_signal(semaphore);
    }];
    [task resume];
    dispatch_semaphore_wait(semaphore, dispatch_time(DISPATCH_TIME_NOW, (int64_t)((timeout + 5) * NSEC_PER_SEC)));
    [session finishTasksAndInvalidate];
    if (!response && !taskError) return DOMCPResultError(@"request timed out");
    if (taskError && !response) return DOMCPResultError(@"request failed: %@", taskError.localizedDescription ?: @"?");
    NSInteger status = [response isKindOfClass:[NSHTTPURLResponse class]] ? ((NSHTTPURLResponse *)response).statusCode : 0;
    BOOL truncated = NO;
    if ((long long)responseData.length > maxBytes) {
        responseData = [responseData subdataWithRange:NSMakeRange(0, (NSUInteger)maxBytes)];
        truncated = YES;
    }
    NSMutableDictionary *out = [NSMutableDictionary dictionary];
    out[@"status"] = @(status);
    out[@"length"] = @((unsigned long long)responseData.length);
    out[@"truncated"] = @(truncated);
    out[@"url"] = response.URL.absoluteString ?: urlString;
    if (taskError) out[@"error"] = taskError.localizedDescription ?: @"?";
    if ([response isKindOfClass:[NSHTTPURLResponse class]]) {
        out[@"headers"] = ((NSHTTPURLResponse *)response).allHeaderFields ?: @{};
    }
    NSString *text = responseData.length ? [[NSString alloc] initWithData:responseData encoding:NSUTF8StringEncoding] : @"";
    BOOL looksBinary = NO;
    if (!text && responseData.length) looksBinary = YES;
    if (!looksBinary) {
        if (responseData.length > 512 * 1024) {
            out[@"encoding"] = @"base64";
            out[@"body"] = [responseData base64EncodedStringWithOptions:0];
        } else {
            out[@"encoding"] = @"utf8";
            out[@"body"] = text ?: @"";
        }
    } else {
        out[@"encoding"] = @"base64";
        out[@"body"] = [responseData base64EncodedStringWithOptions:0];
    }
    return DOMCPResultJSON(out);
}

static NSDictionary *DOMCPToolNetDownload(NSDictionary *args)
{
    NSString *urlString = DOMCPStrArg(args, @"url");
    NSString *dest = DOMCPStrArg(args, @"dest");
    if (!urlString.length || !dest.length) return DOMCPResultError(@"url and dest are required");
    NSURL *url = [NSURL URLWithString:urlString];
    if (!url) return DOMCPResultError(@"invalid url");
    int perr = DOMCPMakeParents(dest);
    if (perr != 0 && perr != EEXIST) return DOMCPResultError(@"cannot create parent dirs: %s", strerror(perr));
    double timeout = (double)DOMCPIntArg(args, @"timeout", 300);
    if (timeout < 5) timeout = 5;
    if (timeout > 3600) timeout = 3600;
    NSMutableURLRequest *request = [NSMutableURLRequest requestWithURL:url];
    request.timeoutInterval = timeout;
    NSURLSessionConfiguration *config = [NSURLSessionConfiguration ephemeralSessionConfiguration];
    NSURLSession *session = [NSURLSession sessionWithConfiguration:config];
    dispatch_semaphore_t semaphore = dispatch_semaphore_create(0);
    __block NSURL *tempURL = nil;
    __block NSURLResponse *response = nil;
    __block NSError *taskError = nil;
    NSURLSessionDownloadTask *task = [session downloadTaskWithRequest:request completionHandler:^(NSURL *location, NSURLResponse *resp, NSError *error) {
        response = resp;
        taskError = error;
        if (location) {
            tempURL = [NSURL fileURLWithPath:[NSTemporaryDirectory() stringByAppendingPathComponent:
                [NSString stringWithFormat:@"domcp-dl-%@", NSUUID.UUID.UUIDString]]];
            [[NSFileManager defaultManager] moveItemAtURL:location toURL:tempURL error:nil];
        }
        dispatch_semaphore_signal(semaphore);
    }];
    [task resume];
    dispatch_semaphore_wait(semaphore, dispatch_time(DISPATCH_TIME_NOW, (int64_t)((timeout + 10) * NSEC_PER_SEC)));
    [session finishTasksAndInvalidate];
    if (!tempURL) {
        return DOMCPResultError(@"download failed: %@", taskError.localizedDescription ?: @"timeout or no data");
    }
    NSInteger status = [response isKindOfClass:[NSHTTPURLResponse class]] ? ((NSHTTPURLResponse *)response).statusCode : 0;
    if (status >= 400) {
        [[NSFileManager defaultManager] removeItemAtURL:tempURL error:nil];
        return DOMCPResultError(@"download failed: HTTP %ld", (long)status);
    }
    [[NSFileManager defaultManager] removeItemAtPath:dest error:nil];
    NSError *moveError = nil;
    if (![[NSFileManager defaultManager] moveItemAtPath:tempURL.path toPath:dest error:&moveError]) {
        [[NSFileManager defaultManager] removeItemAtURL:tempURL error:nil];
        return DOMCPResultError(@"cannot move download to %@: %@", dest, moveError.localizedDescription ?: @"?");
    }
    off_t size = 0;
    int fd = open(dest.fileSystemRepresentation, O_RDONLY);
    if (fd >= 0) {
        struct stat st;
        if (fstat(fd, &st) == 0) size = st.st_size;
        close(fd);
    }
    return DOMCPResultJSON(@{ @"url": urlString, @"dest": dest, @"status": @(status), @"bytes": @((unsigned long long)size) });
}

static NSDictionary *DOMCPToolMCPStatus(NSDictionary *args)
{
    NSMutableArray *urls = [NSMutableArray array];
    struct ifaddrs *list = NULL;
    if (getifaddrs(&list) == 0) {
        for (struct ifaddrs *entry = list; entry; entry = entry->ifa_next) {
            if (!entry->ifa_addr || entry->ifa_addr->sa_family != AF_INET) continue;
            if (!(entry->ifa_flags & IFF_UP) || !(entry->ifa_flags & IFF_RUNNING)) continue;
            char host[INET_ADDRSTRLEN] = {0};
            inet_ntop(AF_INET, &((struct sockaddr_in *)entry->ifa_addr)->sin_addr, host, sizeof(host));
            if (!strcmp(host, "127.0.0.1")) continue;
            [urls addObject:[NSString stringWithFormat:@"http://%s:%u/mcp", host, (unsigned)gDOMCPPort]];
        }
        freeifaddrs(list);
    }
    return DOMCPResultJSON(@{
        @"name": @"terminus-mcp",
        @"version": @"1.0.0",
        @"port": @(gDOMCPPort),
        @"token": gDOMCPToken ?: @"",
        @"urls": urls,
        @"uid": @(getuid()),
        @"euid": @(geteuid()),
        @"pid": @(getpid()),
        @"started_unix": @((long long)gDOMCPStartTime),
        @"requests": @((unsigned long long)gDOMCPRequestCount),
    });
}

// ---------------------------------------------------------------------------
// Tool registry
// ---------------------------------------------------------------------------

static NSDictionary *DOMCPProps(NSDictionary *properties, NSArray *required)
{
    return @{ @"type": @"object", @"properties": properties, @"required": required ?: @[] };
}

static NSArray *DOMCPToolDefinitions(void)
{
    return @[
        @{ @"name": @"sys_info",
           @"description": @"Device, OS, uid, disk, network interface and sandbox status of the Terminus MCP root process.",
           @"inputSchema": DOMCPProps(@{}, @[]) },
        @{ @"name": @"mcp_status",
           @"description": @"Terminus MCP server status: listening URLs, port, token and counters.",
           @"inputSchema": DOMCPProps(@{}, @[]) },
        @{ @"name": @"fs_stat",
           @"description": @"stat(2) a path. Returns exists:false plus errno when missing.",
           @"inputSchema": DOMCPProps(@{ @"path": @{ @"type": @"string" }, @"follow_symlinks": @{ @"type": @"boolean" } }, @[ @"path" ]) },
        @{ @"name": @"fs_list",
           @"description": @"List a directory with type/size/mode/uid/gid/mtime per entry.",
           @"inputSchema": DOMCPProps(@{ @"path": @{ @"type": @"string" }, @"limit": @{ @"type": @"integer" }, @"include_dots": @{ @"type": @"boolean" } }, @[]) },
        @{ @"name": @"fs_read",
           @"description": @"Read a file. Text is returned as utf8, binary as base64. Defaults to at most 4 MiB (max_length up to 64 MiB); offset may be negative to seek from EOF.",
           @"inputSchema": DOMCPProps(@{ @"path": @{ @"type": @"string" }, @"offset": @{ @"type": @"integer" }, @"length": @{ @"type": @"integer" }, @"max_length": @{ @"type": @"integer" } }, @[ @"path" ]) },
        @{ @"name": @"fs_write",
           @"description": @"Create/overwrite/append a file from content_base64 or content_text. Optionally sets an octal mode string.",
           @"inputSchema": DOMCPProps(@{ @"path": @{ @"type": @"string" }, @"content_base64": @{ @"type": @"string" }, @"content_text": @{ @"type": @"string" }, @"append": @{ @"type": @"boolean" }, @"create_parents": @{ @"type": @"boolean" }, @"mode": @{ @"type": @"string" } }, @[ @"path" ]) },
        @{ @"name": @"fs_mkdir",
           @"description": @"Create a directory and any missing parents.",
           @"inputSchema": DOMCPProps(@{ @"path": @{ @"type": @"string" }, @"mode": @{ @"type": @"string" } }, @[ @"path" ]) },
        @{ @"name": @"fs_delete",
           @"description": @"Delete a file, symlink or directory (recursive=true removes a tree).",
           @"inputSchema": DOMCPProps(@{ @"path": @{ @"type": @"string" }, @"recursive": @{ @"type": @"boolean" } }, @[ @"path" ]) },
        @{ @"name": @"fs_rename",
           @"description": @"rename(2) from -> to.",
           @"inputSchema": DOMCPProps(@{ @"from": @{ @"type": @"string" }, @"to": @{ @"type": @"string" }, @"create_parents": @{ @"type": @"boolean" } }, @[ @"from", @"to" ]) },
        @{ @"name": @"fs_copy",
           @"description": @"Copy a file, symlink or directory tree.",
           @"inputSchema": DOMCPProps(@{ @"from": @{ @"type": @"string" }, @"to": @{ @"type": @"string" } }, @[ @"from", @"to" ]) },
        @{ @"name": @"fs_chmod",
           @"description": @"chmod a path. mode is an octal string such as \"4755\".",
           @"inputSchema": DOMCPProps(@{ @"path": @{ @"type": @"string" }, @"mode": @{ @"type": @"string" }, @"follow_symlinks": @{ @"type": @"boolean" } }, @[ @"path", @"mode" ]) },
        @{ @"name": @"fs_chown",
           @"description": @"chown/lchown a path (requires uid 0).",
           @"inputSchema": DOMCPProps(@{ @"path": @{ @"type": @"string" }, @"uid": @{ @"type": @"integer" }, @"gid": @{ @"type": @"integer" }, @"follow_symlinks": @{ @"type": @"boolean" } }, @[ @"path" ]) },
        @{ @"name": @"fs_symlink",
           @"description": @"Create a symbolic link at path pointing to target.",
           @"inputSchema": DOMCPProps(@{ @"target": @{ @"type": @"string" }, @"path": @{ @"type": @"string" } }, @[ @"target", @"path" ]) },
        @{ @"name": @"fs_link",
           @"description": @"Create a hard link from -> to.",
           @"inputSchema": DOMCPProps(@{ @"from": @{ @"type": @"string" }, @"to": @{ @"type": @"string" } }, @[ @"from", @"to" ]) },
        @{ @"name": @"fs_xattr",
           @"description": @"Extended attributes: action=list|get|set|remove with optional name, value_base64/value_text, flags.",
           @"inputSchema": DOMCPProps(@{ @"path": @{ @"type": @"string" }, @"action": @{ @"type": @"string" }, @"name": @{ @"type": @"string" }, @"value_base64": @{ @"type": @"string" }, @"value_text": @{ @"type": @"string" }, @"flags": @{ @"type": @"integer" }, @"follow_symlinks": @{ @"type": @"boolean" } }, @[ @"path" ]) },
        @{ @"name": @"fs_df",
           @"description": @"statfs(2) for a path: sizes and free space.",
           @"inputSchema": DOMCPProps(@{ @"path": @{ @"type": @"string" } }, @[]) },
        @{ @"name": @"fs_find",
           @"description": @"Recursively find entries under root. name is a fnmatch glob on the basename, path_glob on the full path; type f|d|l|any.",
           @"inputSchema": DOMCPProps(@{ @"root": @{ @"type": @"string" }, @"name": @{ @"type": @"string" }, @"path_glob": @{ @"type": @"string" }, @"type": @{ @"type": @"string" }, @"max_depth": @{ @"type": @"integer" }, @"limit": @{ @"type": @"integer" }, @"min_size": @{ @"type": @"integer" } }, @[]) },
        @{ @"name": @"fs_grep",
           @"description": @"Search text files under path for pattern (substring or regex); file_glob filters file names.",
           @"inputSchema": DOMCPProps(@{ @"path": @{ @"type": @"string" }, @"pattern": @{ @"type": @"string" }, @"regex": @{ @"type": @"boolean" }, @"case_insensitive": @{ @"type": @"boolean" }, @"file_glob": @{ @"type": @"string" }, @"max_matches": @{ @"type": @"integer" }, @"max_file_size": @{ @"type": @"integer" }, @"max_depth": @{ @"type": @"integer" } }, @[ @"pattern" ]) },
        @{ @"name": @"proc_list",
           @"description": @"List processes via kernel allproc walk: pid, ppid, uid, proc address.",
           @"inputSchema": DOMCPProps(@{}, @[]) },
        @{ @"name": @"krw_read",
           @"description": @"Read kernel virtual memory with the Terminus carrier. address as hex string; max 65536 bytes. Returns hex + ascii.",
           @"inputSchema": DOMCPProps(@{ @"address": @{ @"type": @"string" }, @"size": @{ @"type": @"integer" } }, @[ @"address" ]) },
        @{ @"name": @"krw_write",
           @"description": @"Write kernel virtual memory (aperture-safety checked unless force=true). data_hex or data_base64.",
           @"inputSchema": DOMCPProps(@{ @"address": @{ @"type": @"string" }, @"data_hex": @{ @"type": @"string" }, @"data_base64": @{ @"type": @"string" }, @"force": @{ @"type": @"boolean" } }, @[ @"address" ]) },
        @{ @"name": @"log_read",
           @"description": @"Read the tail of an app Documents log (terminus.mcp.log, terminus.log, terminus.root.log).",
           @"inputSchema": DOMCPProps(@{ @"name": @{ @"type": @"string" }, @"lines": @{ @"type": @"integer" } }, @[]) },
        @{ @"name": @"net_fetch",
           @"description": @"HTTP(S) request from the phone (method, headers, body_base64/body_text). Returns status, headers and body.",
           @"inputSchema": DOMCPProps(@{ @"url": @{ @"type": @"string" }, @"method": @{ @"type": @"string" }, @"headers": @{ @"type": @"object" }, @"body_base64": @{ @"type": @"string" }, @"body_text": @{ @"type": @"string" }, @"timeout": @{ @"type": @"integer" }, @"max_bytes": @{ @"type": @"integer" } }, @[ @"url" ]) },
        @{ @"name": @"net_download",
           @"description": @"Download an URL directly to a file path on the phone.",
           @"inputSchema": DOMCPProps(@{ @"url": @{ @"type": @"string" }, @"dest": @{ @"type": @"string" }, @"timeout": @{ @"type": @"integer" } }, @[ @"url", @"dest" ]) },
    ];
}

static NSDictionary *DOMCPCallTool(NSString *name, NSDictionary *args)
{
    if (!args || ![args isKindOfClass:[NSDictionary class]]) args = @{};
    if ([name isEqualToString:@"sys_info"]) return DOMCPToolSysInfo(args);
    if ([name isEqualToString:@"mcp_status"]) return DOMCPToolMCPStatus(args);
    if ([name isEqualToString:@"fs_stat"]) return DOMCPToolFSStat(args);
    if ([name isEqualToString:@"fs_list"]) return DOMCPToolFSList(args);
    if ([name isEqualToString:@"fs_read"]) return DOMCPToolFSRead(args);
    if ([name isEqualToString:@"fs_write"]) return DOMCPToolFSWrite(args);
    if ([name isEqualToString:@"fs_mkdir"]) return DOMCPToolFSMkdir(args);
    if ([name isEqualToString:@"fs_delete"]) return DOMCPToolFSDelete(args);
    if ([name isEqualToString:@"fs_rename"]) return DOMCPToolFSRename(args);
    if ([name isEqualToString:@"fs_copy"]) return DOMCPToolFSCopy(args);
    if ([name isEqualToString:@"fs_chmod"]) return DOMCPToolFSChmod(args);
    if ([name isEqualToString:@"fs_chown"]) return DOMCPToolFSChown(args);
    if ([name isEqualToString:@"fs_symlink"]) return DOMCPToolFSSymlink(args);
    if ([name isEqualToString:@"fs_link"]) return DOMCPToolFSLink(args);
    if ([name isEqualToString:@"fs_xattr"]) return DOMCPToolFSXattr(args);
    if ([name isEqualToString:@"fs_df"]) return DOMCPToolFSDf(args);
    if ([name isEqualToString:@"fs_find"]) return DOMCPToolFSFind(args);
    if ([name isEqualToString:@"fs_grep"]) return DOMCPToolFSGrep(args);
    if ([name isEqualToString:@"proc_list"]) return DOMCPToolProcList(args);
    if ([name isEqualToString:@"krw_read"]) return DOMCPToolKRWRead(args);
    if ([name isEqualToString:@"krw_write"]) return DOMCPToolKRWWrite(args);
    if ([name isEqualToString:@"log_read"]) return DOMCPToolLogRead(args);
    if ([name isEqualToString:@"net_fetch"]) return DOMCPToolNetFetch(args);
    if ([name isEqualToString:@"net_download"]) return DOMCPToolNetDownload(args);
    return nil;
}

// ---------------------------------------------------------------------------
// JSON-RPC 2.0 dispatch
// ---------------------------------------------------------------------------

static NSDictionary *DOMCPRPCError(id identifier, NSInteger code, NSString *message)
{
    return @{ @"jsonrpc": @"2.0",
        @"id": (identifier ?: [NSNull null]),
        @"error": @{ @"code": @(code), @"message": message ?: @"error" } };
}

static NSDictionary *DOMCPRPCResult(id identifier, id result)
{
    return @{ @"jsonrpc": @"2.0", @"id": (identifier ?: [NSNull null]), @"result": result ?: @{} };
}

static NSDictionary *DOMCPHandleRPC(NSDictionary *request, BOOL *isNotification)
{
    id identifier = request[@"id"];
    if (identifier == nil || identifier == [NSNull null]) {
        // JSON-RPC notification: never answer.
        *isNotification = YES;
        return nil;
    }
    id methodValue = request[@"method"];
    if (![methodValue isKindOfClass:[NSString class]]) {
        return DOMCPRPCError(identifier, -32600, @"Invalid Request");
    }
    NSString *method = (NSString *)methodValue;
    id params = request[@"params"];

    if ([method isEqualToString:@"initialize"]) {
        NSString *protocol = @"2025-06-18";
        if ([params isKindOfClass:[NSDictionary class]] && [params[@"protocolVersion"] isKindOfClass:[NSString class]]) {
            protocol = params[@"protocolVersion"];
        }
        return DOMCPRPCResult(identifier, @{
            @"protocolVersion": protocol,
            @"capabilities": @{
                @"tools": @{ @"listChanged": @NO },
                @"resources": @{ @"listChanged": @NO, @"subscribe": @NO },
                @"prompts": @{ @"listChanged": @NO },
                @"logging": @{},
            },
            @"serverInfo": @{ @"name": @"terminus-mcp", @"title": @"Terminus MCP", @"version": @"1.0.0" },
            @"instructions": @"Terminus MCP server running as uid 0 on the iPhone with an unsandboxed filesystem view and Terminus kernel read/write. Use fs_* tools for files, sys_info/mcp_status for device state, krw_read/krw_write for kernel memory, proc_list for processes, net_fetch/net_download for HTTP.",
        });
    }
    if ([method isEqualToString:@"ping"]) return DOMCPRPCResult(identifier, @{});
    if ([method isEqualToString:@"tools/list"]) return DOMCPRPCResult(identifier, @{ @"tools": DOMCPToolDefinitions() });
    if ([method isEqualToString:@"tools/call"]) {
        if (![params isKindOfClass:[NSDictionary class]]) return DOMCPRPCError(identifier, -32602, @"params must be an object");
        NSString *toolName = params[@"name"];
        if (![toolName isKindOfClass:[NSString class]]) return DOMCPRPCError(identifier, -32602, @"tool name missing");
        NSDictionary *arguments = [params[@"arguments"] isKindOfClass:[NSDictionary class]] ? params[@"arguments"] : @{};
        NSDictionary *result = DOMCPCallTool(toolName, arguments);
        if (!result) return DOMCPRPCError(identifier, -32602, [NSString stringWithFormat:@"Unknown tool: %@", toolName]);
        return DOMCPRPCResult(identifier, result);
    }
    if ([method isEqualToString:@"resources/list"]) return DOMCPRPCResult(identifier, @{ @"resources": @[] });
    if ([method isEqualToString:@"resources/templates/list"]) return DOMCPRPCResult(identifier, @{ @"resourceTemplates": @[] });
    if ([method isEqualToString:@"prompts/list"]) return DOMCPRPCResult(identifier, @{ @"prompts": @[] });
    if ([method isEqualToString:@"logging/setLevel"]) return DOMCPRPCResult(identifier, @{});
    return DOMCPRPCError(identifier, -32601, [NSString stringWithFormat:@"Method not found: %@", method]);
}

// ---------------------------------------------------------------------------
// HTTP server
// ---------------------------------------------------------------------------

typedef struct {
    int fd;
} DOMCPConnArg;

static NSData *DOMCPHTTPResponse(int status, NSString *reason, NSString *contentType, NSData *body)
{
    NSString *header = [NSString stringWithFormat:
        @"HTTP/1.1 %d %@\r\n"
         "Content-Type: %@\r\n"
         "Content-Length: %lu\r\n"
         "Connection: close\r\n"
         "Access-Control-Allow-Origin: *\r\n"
         "Access-Control-Allow-Headers: Authorization, Content-Type, X-MCP-Token, Mcp-Session-Id\r\n"
         "Access-Control-Allow-Methods: GET, POST, DELETE, OPTIONS\r\n"
         "Cache-Control: no-store\r\n"
         "\r\n",
        status, reason ?: @"OK", contentType ?: @"application/json",
        (unsigned long)(body ? body.length : 0)];
    NSMutableData *response = [[header dataUsingEncoding:NSUTF8StringEncoding] mutableCopy];
    if (body.length) [response appendData:body];
    return response;
}

static BOOL DOMCPSendAll(int fd, const void *bytes, size_t length)
{
    const uint8_t *cursor = bytes;
    size_t done = 0;
    while (done < length) {
        ssize_t n = send(fd, cursor + done, length - done, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return NO;
        }
        if (n == 0) return NO;
        done += (size_t)n;
    }
    return YES;
}

static BOOL DOMCPRecvExact(int fd, void *buffer, size_t length)
{
    uint8_t *cursor = buffer;
    size_t done = 0;
    while (done < length) {
        ssize_t n = recv(fd, cursor + done, length - done, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return NO;
        }
        if (n == 0) return NO;
        done += (size_t)n;
    }
    return YES;
}

static NSDictionary *DOMCPParseQuery(NSString *query)
{
    NSMutableDictionary *params = [NSMutableDictionary dictionary];
    if (!query.length) return params;
    for (NSString *pair in [query componentsSeparatedByString:@"&"]) {
        NSRange split = [pair rangeOfString:@"="];
        if (split.location == NSNotFound) continue;
        NSString *key = [pair substringToIndex:split.location];
        NSString *value = [pair substringFromIndex:split.location + 1];
        value = [value stringByRemovingPercentEncoding] ?: value;
        if (key.length) params[key] = value;
    }
    return params;
}

static NSString *DOMCPHeaderValue(NSDictionary *headers, NSString *lowerKey)
{
    NSString *value = headers[lowerKey];
    return [value isKindOfClass:[NSString class]] ? value : nil;
}

static BOOL DOMCPAuthorized(NSDictionary *headers, NSDictionary *query)
{
    NSString *expected = gDOMCPToken ?: @DOMCP_DEFAULT_TOKEN;
    NSString *auth = DOMCPHeaderValue(headers, @"authorization");
    if (auth.length) {
        NSString *lower = auth.lowercaseString;
        if ([lower hasPrefix:@"bearer "]) {
            NSString *token = [[auth substringFromIndex:7] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
            if ([token isEqualToString:expected]) return YES;
        }
        if ([auth isEqualToString:expected]) return YES;
    }
    NSString *direct = DOMCPHeaderValue(headers, @"x-mcp-token");
    if ([direct isEqualToString:expected]) return YES;
    if ([query[@"token"] isEqualToString:expected]) return YES;
    return NO;
}

static NSData *DOMCPServeHTTP(int fd)
{
    NSMutableData *raw = [NSMutableData data];
    NSRange headerEnd = NSMakeRange(NSNotFound, 0);
    uint8_t chunk[8192];
    while (raw.length < DOMCP_MAX_HEADER) {
        headerEnd = [raw rangeOfData:[NSData dataWithBytes:"\r\n\r\n" length:4]
                              options:0 range:NSMakeRange(0, raw.length)];
        if (headerEnd.location != NSNotFound) break;
        ssize_t n = recv(fd, chunk, sizeof(chunk), 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return nil;
        }
        if (n == 0) return nil;
        [raw appendBytes:chunk length:(NSUInteger)n];
    }
    if (headerEnd.location == NSNotFound) {
        NSData *body = [@"{\"error\":\"header too large\"}" dataUsingEncoding:NSUTF8StringEncoding];
        return DOMCPHTTPResponse(431, @"Request Header Fields Too Large", @"application/json", body);
    }
    NSData *headerData = [raw subdataWithRange:NSMakeRange(0, headerEnd.location)];
    NSString *headerText = [[NSString alloc] initWithData:headerData encoding:NSISOLatin1StringEncoding] ?: @"";
    NSData *bodyPrefix = [raw subdataWithRange:NSMakeRange(headerEnd.location + 4, raw.length - headerEnd.location - 4)];
    NSArray<NSString *> *lines = [headerText componentsSeparatedByString:@"\r\n"];
    if (lines.count == 0) return nil;
    NSArray<NSString *> *requestParts = [lines[0] componentsSeparatedByString:@" "];
    if (requestParts.count < 2) {
        NSData *body = [@"{\"error\":\"bad request\"}" dataUsingEncoding:NSUTF8StringEncoding];
        return DOMCPHTTPResponse(400, @"Bad Request", @"application/json", body);
    }
    NSString *method = requestParts[0].uppercaseString;
    NSString *target = requestParts[1];
    NSMutableDictionary *headers = [NSMutableDictionary dictionary];
    for (NSUInteger i = 1; i < lines.count; i++) {
        NSString *line = lines[i];
        NSRange colon = [line rangeOfString:@":"];
        if (colon.location == NSNotFound) continue;
        NSString *key = [[line substringToIndex:colon.location] lowercaseString];
        NSString *value = [[line substringFromIndex:colon.location + 1] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
        if (!key.length) continue;
        if (headers[key]) headers[key] = [NSString stringWithFormat:@"%@, %@", headers[key], value];
        else headers[key] = value;
    }
    NSRange queryRange = [target rangeOfString:@"?"];
    NSString *path = queryRange.location == NSNotFound ? target : [target substringToIndex:queryRange.location];
    NSDictionary *query = DOMCPParseQuery(queryRange.location == NSNotFound ? @"" : [target substringFromIndex:queryRange.location + 1]);
    gDOMCPRequestCount++;

    if ([method isEqualToString:@"OPTIONS"]) {
        return DOMCPHTTPResponse(204, @"No Content", @"text/plain", nil);
    }

    BOOL isPOST = [method isEqualToString:@"POST"];
    NSMutableData *body = nil;
    if (isPOST) {
        NSString *expect = DOMCPHeaderValue(headers, @"expect");
        if (expect.length && [expect.lowercaseString containsString:@"100-continue"]) {
            const char *cont = "HTTP/1.1 100 Continue\r\n\r\n";
            DOMCPSendAll(fd, cont, strlen(cont));
        }
        NSString *transfer = DOMCPHeaderValue(headers, @"transfer-encoding");
        if (transfer.length && [transfer.lowercaseString containsString:@"chunked"]) {
            body = [NSMutableData data];
            NSMutableData *pending = [bodyPrefix mutableCopy];
            for (;;) {
                // Ensure a size line is available.
                NSRange lineEnd = [pending rangeOfData:[NSData dataWithBytes:"\r\n" length:2] options:0 range:NSMakeRange(0, pending.length)];
                while (lineEnd.location == NSNotFound) {
                    ssize_t n = recv(fd, chunk, sizeof(chunk), 0);
                    if (n <= 0) return nil;
                    [pending appendBytes:chunk length:(NSUInteger)n];
                    lineEnd = [pending rangeOfData:[NSData dataWithBytes:"\r\n" length:2] options:0 range:NSMakeRange(0, pending.length)];
                }
                NSString *sizeLine = [[NSString alloc] initWithData:[pending subdataWithRange:NSMakeRange(0, lineEnd.location)] encoding:NSASCIIStringEncoding] ?: @"0";
                [pending replaceBytesInRange:NSMakeRange(0, lineEnd.location + 2) withBytes:NULL length:0];
                unsigned long long chunkSize = strtoull(sizeLine.UTF8String, NULL, 16);
                if (chunkSize == 0) break;
                if (body.length + chunkSize > DOMCP_MAX_BODY) break;
                while (pending.length < chunkSize + 2) {
                    ssize_t n = recv(fd, chunk, sizeof(chunk), 0);
                    if (n <= 0) return nil;
                    [pending appendBytes:chunk length:(NSUInteger)n];
                }
                [body appendData:[pending subdataWithRange:NSMakeRange(0, (NSUInteger)chunkSize)]];
                [pending replaceBytesInRange:NSMakeRange(0, (NSUInteger)chunkSize + 2) withBytes:NULL length:0];
            }
        } else {
            NSString *lengthString = DOMCPHeaderValue(headers, @"content-length");
            unsigned long long length = lengthString.length ? strtoull(lengthString.UTF8String, NULL, 10) : 0;
            if (length > DOMCP_MAX_BODY) {
                NSData *errBody = [@"{\"error\":\"body too large\"}" dataUsingEncoding:NSUTF8StringEncoding];
                return DOMCPHTTPResponse(413, @"Payload Too Large", @"application/json", errBody);
            }
            body = [bodyPrefix mutableCopy];
            if (body.length > length) body.length = (NSUInteger)length;
            if (body.length < length) {
                NSUInteger missing = (NSUInteger)length - body.length;
                NSMutableData *rest = [NSMutableData dataWithLength:missing];
                if (!DOMCPRecvExact(fd, rest.mutableBytes, missing)) return nil;
                [body appendData:rest];
            }
        }
    }

    if ([path isEqualToString:@"/health"]) {
        NSData *data = [@"ok\n" dataUsingEncoding:NSUTF8StringEncoding];
        return DOMCPHTTPResponse(200, @"OK", @"text/plain", data);
    }
    if ([path isEqualToString:@"/"] && [method isEqualToString:@"GET"]) {
        NSDictionary *status = @{
            @"service": @"terminus-mcp",
            @"endpoint": @"/mcp",
            @"port": @(gDOMCPPort),
            @"tools": @(DOMCPToolDefinitions().count),
            @"uid": @(getuid()),
            @"euid": @(geteuid()),
            @"pid": @(getpid()),
            @"requests": @((unsigned long long)gDOMCPRequestCount),
        };
        NSData *data = [[NSString stringWithFormat:@"%@\n", DOMCPJSONString(status)] dataUsingEncoding:NSUTF8StringEncoding];
        return DOMCPHTTPResponse(200, @"OK", @"application/json", data);
    }
    if ([path isEqualToString:@"/log"]) {
        if (!DOMCPAuthorized(headers, query)) {
            return DOMCPHTTPResponse(401, @"Unauthorized", @"text/plain", [@"bad token\n" dataUsingEncoding:NSUTF8StringEncoding]);
        }
        long long lines = [query[@"lines"] intValue] ?: 200;
        NSDictionary *args = @{ @"name": query[@"file"] ?: @"terminus.mcp.log", @"lines": @(lines) };
        NSDictionary *result = DOMCPToolLogRead(args);
        NSString *text = result[@"content"][0][@"text"] ?: @"";
        NSData *data = [text dataUsingEncoding:NSUTF8StringEncoding];
        return DOMCPHTTPResponse(200, @"OK", @"text/plain; charset=utf-8", data);
    }
    if ([path isEqualToString:@"/mcp"] || [path isEqualToString:@"/rpc"] || [path isEqualToString:@"/mcp/"]) {
        if (!DOMCPAuthorized(headers, query)) {
            NSData *data = [DOMCPJSONString(DOMCPRPCError([NSNull null], -32001, @"Unauthorized: send Authorization: Bearer <token>")) dataUsingEncoding:NSUTF8StringEncoding];
            return DOMCPHTTPResponse(401, @"Unauthorized", @"application/json", data);
        }
        if ([method isEqualToString:@"GET"]) {
            // Streamable HTTP SSE stream is not offered.
            NSData *data = [@"{\"error\":\"SSE stream not supported; use POST\"}" dataUsingEncoding:NSUTF8StringEncoding];
            return DOMCPHTTPResponse(405, @"Method Not Allowed", @"application/json", data);
        }
        if ([method isEqualToString:@"DELETE"]) {
            return DOMCPHTTPResponse(200, @"OK", @"application/json", [@"{}" dataUsingEncoding:NSUTF8StringEncoding]);
        }
        if (!isPOST) {
            return DOMCPHTTPResponse(405, @"Method Not Allowed", @"application/json",
                [@"{\"error\":\"use POST\"}" dataUsingEncoding:NSUTF8StringEncoding]);
        }
        NSError *jsonError = nil;
        id parsed = body.length ? [NSJSONSerialization JSONObjectWithData:body options:NSJSONReadingAllowFragments error:&jsonError] : nil;
        if (!parsed) {
            NSData *data = [DOMCPJSONString(DOMCPRPCError([NSNull null], -32700, @"Parse error")) dataUsingEncoding:NSUTF8StringEncoding];
            return DOMCPHTTPResponse(400, @"Bad Request", @"application/json", data);
        }
        if ([parsed isKindOfClass:[NSArray class]]) {
            NSMutableArray *responses = [NSMutableArray array];
            for (id item in (NSArray *)parsed) {
                if (![item isKindOfClass:[NSDictionary class]]) {
                    [responses addObject:DOMCPRPCError([NSNull null], -32600, @"Invalid Request")];
                    continue;
                }
                BOOL notification = NO;
                NSDictionary *response = DOMCPHandleRPC(item, &notification);
                if (response) [responses addObject:response];
            }
            if (responses.count == 0) return DOMCPHTTPResponse(202, @"Accepted", @"application/json", nil);
            NSData *data = [DOMCPJSONString(responses) dataUsingEncoding:NSUTF8StringEncoding];
            return DOMCPHTTPResponse(200, @"OK", @"application/json", data);
        }
        if (![parsed isKindOfClass:[NSDictionary class]]) {
            NSData *data = [DOMCPJSONString(DOMCPRPCError([NSNull null], -32600, @"Invalid Request")) dataUsingEncoding:NSUTF8StringEncoding];
            return DOMCPHTTPResponse(400, @"Bad Request", @"application/json", data);
        }
        BOOL notification = NO;
        NSDictionary *response = DOMCPHandleRPC(parsed, &notification);
        if (!response) return DOMCPHTTPResponse(202, @"Accepted", @"application/json", nil);
        NSData *data = [DOMCPJSONString(response) dataUsingEncoding:NSUTF8StringEncoding];
        return DOMCPHTTPResponse(200, @"OK", @"application/json", data);
    }
    NSData *notFound = [@"{\"error\":\"not found\"}" dataUsingEncoding:NSUTF8StringEncoding];
    return DOMCPHTTPResponse(404, @"Not Found", @"application/json", notFound);
}

static void *DOMCPConnectionThread(void *argument)
{
    int fd = ((DOMCPConnArg *)argument)->fd;
    free(argument);
    @autoreleasepool {
        struct timeval timeout = { .tv_sec = 120, .tv_usec = 0 };
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
        @try {
            NSData *response = DOMCPServeHTTP(fd);
            if (response.length) DOMCPSendAll(fd, response.bytes, response.length);
        } @catch (NSException *exception) {
            DOMCPLog(@"connection exception: %@: %@", exception.name, exception.reason);
        }
        shutdown(fd, SHUT_RDWR);
        close(fd);
    }
    return NULL;
}

static void *DOMCPDiscoveryThread(void *argument)
{
    @autoreleasepool {
        uint16_t port = (uint16_t)(uintptr_t)argument;
        int fd = socket(AF_INET, SOCK_DGRAM, 0);
        if (fd < 0) return NULL;
        int yes = 1;
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
        setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &yes, sizeof(yes));
        struct sockaddr_in address = {0};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_ANY);
        address.sin_port = htons(port);
        if (bind(fd, (struct sockaddr *)&address, sizeof(address)) != 0) {
            DOMCPLog(@"discovery: bind udp %u failed: %s", port, strerror(errno));
            close(fd);
            return NULL;
        }
        DOMCPLog(@"discovery: udp responder on %u", port);
        for (;;) {
            uint8_t buffer[512];
            struct sockaddr_in from = {0};
            socklen_t fromLength = sizeof(from);
            ssize_t n = recvfrom(fd, buffer, sizeof(buffer), 0, (struct sockaddr *)&from, &fromLength);
            if (n <= 0) continue;
            NSDictionary *status = @{
                @"service": @"terminus-mcp",
                @"version": @1,
                @"port": @(gDOMCPPort),
                @"token": gDOMCPToken ?: @"",
                @"uid": @(getuid()),
                @"pid": @(getpid()),
            };
            NSData *payload = [DOMCPJSONString(status) dataUsingEncoding:NSUTF8StringEncoding];
            sendto(fd, payload.bytes, payload.length, 0, (struct sockaddr *)&from, fromLength);
        }
        close(fd);
    }
    return NULL;
}

static void DOMCPServeForever(uint16_t port)
{
    int server = socket(AF_INET, SOCK_STREAM, 0);
    if (server < 0) {
        DOMCPLog(@"server: socket failed: %s", strerror(errno));
        return;
    }
    int yes = 1;
    setsockopt(server, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    setsockopt(server, SOL_SOCKET, SO_NOSIGPIPE, &yes, sizeof(yes));
    struct sockaddr_in address = {0};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_ANY);
    address.sin_port = htons(port);
    if (bind(server, (struct sockaddr *)&address, sizeof(address)) != 0) {
        DOMCPLog(@"server: bind %u failed: %s", port, strerror(errno));
        close(server);
        return;
    }
    if (listen(server, 32) != 0) {
        DOMCPLog(@"server: listen failed: %s", strerror(errno));
        close(server);
        return;
    }
    DOMCPLog(@"server: listening on 0.0.0.0:%u (token %@)", port, gDOMCPToken ?: @"");

    pthread_t discovery;
    if (pthread_create(&discovery, NULL, DOMCPDiscoveryThread, (void *)(uintptr_t)(port == DOMCP_DISCOVERY_PORT ? port + 1 : DOMCP_DISCOVERY_PORT)) == 0) {
        pthread_detach(discovery);
    }

    for (;;) {
        int client = accept(server, NULL, NULL);
        if (client < 0) {
            if (errno == EINTR) continue;
            DOMCPLog(@"server: accept failed: %s", strerror(errno));
            usleep(100000);
            continue;
        }
        int one = 1;
        setsockopt(client, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        setsockopt(client, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
        DOMCPConnArg *argument = malloc(sizeof(DOMCPConnArg));
        if (!argument) { close(client); continue; }
        argument->fd = client;
        pthread_t thread;
        pthread_attr_t attr;
        pthread_attr_init(&attr);
        pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
        if (pthread_create(&thread, &attr, DOMCPConnectionThread, argument) != 0) {
            close(client);
            free(argument);
            DOMCPLog(@"server: connection thread failed: %s", strerror(errno));
        }
        pthread_attr_destroy(&attr);
    }
}

// ---------------------------------------------------------------------------
// Entry points
// ---------------------------------------------------------------------------

BOOL DOTerminusMCPEnabled(void)
{
    const char *env = getenv("TERMINUS_MCP");
    if (env && env[0] && strcmp(env, "0") != 0) return YES;
    id value = [[NSBundle mainBundle] objectForInfoDictionaryKey:@"TerminusMCPMode"];
    if ([value isKindOfClass:[NSNumber class]]) return [(NSNumber *)value boolValue];
    if ([value isKindOfClass:[NSString class]]) return [(NSString *)value boolValue];
    return NO;
}

NSError *DOMCPRootTransition(NSString *appPath)
{
    if (!appPath.length) {
        return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedGetRoot
            userInfo:@{ NSLocalizedDescriptionKey: @"MCP root transition: no app path" }];
    }
    if (!gJBTerminusSetExecSpawn) {
        return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedGetRoot
            userInfo:@{ NSLocalizedDescriptionKey: @"MCP root transition: SETEXEC hook unavailable" }];
    }
    NSString *docs = DOMCPDocumentsPath();
    NSString *docsEnv = [NSString stringWithFormat:@"TERMINUS_ROOT_DOCS=%@", docs];
    NSString *goPath = [docs stringByAppendingPathComponent:@"terminus.root.go"];
    [[@"go\n" dataUsingEncoding:NSUTF8StringEncoding] writeToFile:goPath atomically:YES];
    char *argv[] = { (char *)appPath.fileSystemRepresentation, NULL };
    char *envp[] = {
        (char *)"TERMINUS_ROOT_EXEC=1",
        (char *)"TERMINUS_MCP=1",
        (char *)docsEnv.UTF8String,
        (char *)"HOME=/var/root",
        (char *)"TMPDIR=/var/tmp",
        (char *)"PATH=/usr/bin:/bin:/usr/sbin:/sbin:/var/jb/usr/bin:/var/jb/bin",
        NULL
    };
    DOTerminusLog(@"mcp: SETEXEC root transition starting docs=%s", docs.UTF8String);
    int r = gJBTerminusSetExecSpawn(appPath.fileSystemRepresentation, argv, envp);
    DOTerminusLog(@"mcp: SETEXEC root transition returned %d errno=%d", r, errno);
    return [NSError errorWithDomain:JBErrorDomain code:JBErrorCodeFailedGetRoot
        userInfo:@{ NSLocalizedDescriptionKey: [NSString stringWithFormat:@"MCP SETEXEC root transition failed (%d)", r] }];
}

void DOTerminusMCPRunServerInRootChild(void)
{
    signal(SIGPIPE, SIG_IGN);
    gDOMCPLogLock = [NSLock new];
    NSString *docs = DOMCPDocumentsPath();
    gDOMCPLogPath = [docs stringByAppendingPathComponent:@"terminus.mcp.log"];
    const char *portEnv = getenv("TERMINUS_MCP_PORT");
    if (portEnv && portEnv[0]) {
        int parsed = atoi(portEnv);
        if (parsed > 1024 && parsed < 65536) gDOMCPPort = (uint16_t)parsed;
    }
    const char *tokenEnv = getenv("TERMINUS_MCP_TOKEN");
    gDOMCPToken = tokenEnv && tokenEnv[0] ? [NSString stringWithUTF8String:tokenEnv] : @DOMCP_DEFAULT_TOKEN;
    gDOMCPStartTime = (uint64_t)time(NULL);

    DOMCPLog(@"mcp: root child starting uid=%d euid=%d gid=%d pid=%d docs=%@", getuid(), geteuid(), getgid(), getpid(), docs);

    // The credential carried through SETEXEC shares the app's sandbox label, and
    // the parent armed a bucket-0 read-write extension with path "/" in it.
    // Verify (and if needed re-arm) the file sandbox escape for this root cred.
    int sbx = DOTerminusSandboxEscape();
    DOMCPLog(@"mcp: sandbox escape result=%d", sbx);
    DOTerminusLogSBXReadTest();

    const char *probe = "/private/var/mobile/.terminus_mcp_root";
    int fd = open(probe, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) {
        DOMCPLog(@"mcp: root file probe FAILED errno=%d (%s); continuing anyway", errno, strerror(errno));
    } else {
        write(fd, "ok", 2);
        close(fd);
        unlink(probe);
        DOMCPLog(@"mcp: root file probe ok");
    }

    // Write a status file that is visible from the Files app (UIFileSharing).
    NSMutableArray *urls = [NSMutableArray array];
    struct ifaddrs *list = NULL;
    if (getifaddrs(&list) == 0) {
        for (struct ifaddrs *entry = list; entry; entry = entry->ifa_next) {
            if (!entry->ifa_addr || entry->ifa_addr->sa_family != AF_INET) continue;
            if (!(entry->ifa_flags & IFF_UP) || !(entry->ifa_flags & IFF_RUNNING)) continue;
            char host[INET_ADDRSTRLEN] = {0};
            inet_ntop(AF_INET, &((struct sockaddr_in *)entry->ifa_addr)->sin_addr, host, sizeof(host));
            if (!strcmp(host, "127.0.0.1")) continue;
            [urls addObject:[NSString stringWithFormat:@"http://%s:%u/mcp", host, (unsigned)gDOMCPPort]];
        }
        freeifaddrs(list);
    }
    NSDictionary *status = @{
        @"service": @"terminus-mcp",
        @"version": @"1.0.0",
        @"port": @(gDOMCPPort),
        @"token": gDOMCPToken ?: @"",
        @"urls": urls,
        @"uid": @(getuid()),
        @"euid": @(geteuid()),
        @"pid": @(getpid()),
        @"sandbox_escape": @(sbx),
        @"started": DOMCPISODate((time_t)gDOMCPStartTime),
    };
    NSString *statusText = [DOMCPJSONString(status) stringByAppendingString:@"\n"];
    [statusText writeToFile:[docs stringByAppendingPathComponent:@"terminus.mcp.status"] atomically:YES encoding:NSUTF8StringEncoding error:nil];
    [statusText writeToFile:[docs stringByAppendingPathComponent:@"mcp.txt"] atomically:YES encoding:NSUTF8StringEncoding error:nil];
    DOMCPLog(@"mcp: status %@", DOMCPJSONString(status));

    // Serve until the process dies. The returned error string (if bind fails)
    // is logged by the caller.
    DOMCPServeForever(gDOMCPPort);
    DOMCPLog(@"mcp: server stopped (bind/listen failed?)");
}

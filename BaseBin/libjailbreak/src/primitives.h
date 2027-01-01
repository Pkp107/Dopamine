#ifndef PRIMITIVES_H
#define PRIMITIVES_H

#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>
#include "primitives_external.h"

#define BIT(b)    (1ULL << (b))
#define ONES(x)          (BIT((x))-1)
#define PAC_MASK kconstant(pointer_mask)
#define SIGN(p)          ((p) & BIT(55))
#define UNSIGN_PTR(p)    (SIGN(p) ? ((p) | PAC_MASK) : ((p) & ~PAC_MASK))

typedef enum
{
	KALLOC_OPTION_GLOBAL, // Global Allocation, never manually freed
	KALLOC_OPTION_LOCAL, // Allocation attached to this process, freed on process exit
} kalloc_options;

void enumerate_pages(uint64_t start, size_t size, uint64_t pageSize, bool (^block)(uint64_t, size_t));

int kreadbuf(uint64_t kaddr, void* output, size_t size);
int kwritebuf(uint64_t kaddr, const void* input, size_t size);
int physreadbuf(uint64_t physaddr, void* output, size_t size);
int physwritebuf(uint64_t physaddr, const void* input, size_t size);
int vreadbuf(uint64_t tte_p, const void *addr, void *outdata, size_t datalen);
int vwritebuf(uint64_t tte_p, const void *addr, const void *indata, size_t datalen);
int proc_vreadbuf(uint64_t proc, const void *addr, void *outdata, size_t datalen);
int proc_vwritebuf(uint64_t proc, const void *addr, const void *indata, size_t datalen);

uint64_t physread64(uint64_t pa);
uint64_t physread_ptr(uint64_t va);
uint32_t physread32(uint64_t pa);
uint16_t physread16(uint64_t pa);
uint8_t physread8(uint64_t pa);

int physwrite64(uint64_t pa, uint64_t v);
int physwrite32(uint64_t pa, uint32_t v);
int physwrite16(uint64_t pa, uint16_t v);
int physwrite8(uint64_t pa, uint8_t v);

uint64_t kread64(uint64_t va);
uint64_t kread_ptr(uint64_t va);
uint64_t kread_smrptr(uint64_t va);
uint32_t kread32(uint64_t va);
uint16_t kread16(uint64_t va);
uint8_t kread8(uint64_t va);

int kwrite64(uint64_t va, uint64_t v);
int kwrite_ptr(uint64_t kaddr, uint64_t pointer, uint16_t salt);
int kwrite32(uint64_t va, uint32_t v);
int kwrite16(uint64_t va, uint16_t v);
int kwrite8(uint64_t va, uint8_t v);

int physaccess_mapped(uint64_t pa, uint64_t size, kernel_map_accessor accessorBlock);
int kaccess_mapped(uint64_t va, uint64_t size, kernel_map_accessor accessorBlock);

int kcall(uint64_t *result, uint64_t func, int argc, const uint64_t *argv);
int kexec(kRegisterState *state);

// Installed by the Terminus exploit framework once libjailbreak's translation
// layer is initialized. Routes logical kernel writes through the SPTM physical
// aperture for writable frames (read-only zone objects still take a permission
// fault there and are handled by Terminus's exec-based privilege transition).
typedef void (*jb_phys_write_install_t)(void);
extern jb_phys_write_install_t gJBTerminusInstallPhysWrite;

// SPTM-safe root transition: forks a child, re-executes the app and forges the
// child's image_params attributes so the kernel itself performs the setuid
// credential update. Returns 0 when the caller is already root, 1 when the root
// child completed the current milestone, negative on failure.
typedef int (*jb_terminus_root_exec_t)(const char *executablePath);
extern jb_terminus_root_exec_t gJBTerminusRootExec;

// POSIX_SPAWN_SETEXEC transition: replaces the current process without calling
// fork1/mac_proc_check_fork. A sibling thread rewrites the in-flight
// image_params->ip_origvattr so exec_handle_sugid() performs the setuid root
// update. Returns only on failure.
typedef int (*jb_terminus_setexec_spawn_t)(const char *executablePath, char *const argv[], char *const envp[]);
extern jb_terminus_setexec_spawn_t gJBTerminusSetExecSpawn;

// Launchd RemoteCall root spawn: installs a guarded exception session on a
// launchd thread and makes launchd posix_spawn the app binary as a root child.
// Returns 0 when launchd reported success, negative on preflight/session
// failure, positive with the posix_spawn error code when the kernel refused.
typedef int (*jb_terminus_launchd_root_t)(const char *executablePath, const char *documentsPath);
extern jb_terminus_launchd_root_t gJBTerminusLaunchdRoot;

// Uploads a trustcache_file_v1 as the BASEBIN trustcache from the app process.
typedef int (*jb_terminus_trust_file_t)(const char *path);
extern jb_terminus_trust_file_t gJBTerminusTrustFile;

// Optional stdout/stderr redirect for the next POSIX_SPAWN_SETEXEC image.
// The file actions are installed before the gate action, while the fake vfs
// context still carries the caller's own (sandbox-escaped) credential, so a
// path in the app container is writable. Must be set before the spawn; pass
// NULL to clear.
typedef void (*jb_terminus_setexec_redirect_t)(const char *path);
extern jb_terminus_setexec_redirect_t gJBTerminusSetExecRedirect;

// Returns 1 when a kernel store to `va` through the active Terminus write
// route (direct carrier or physical aperture) is backed by a writable EL1 PTE.
// TXM/SPTM-protected frames return 0 so callers can skip the write instead of
// taking a permission fault.
typedef int (*jb_terminus_write_safe_t)(uint64_t va);
extern jb_terminus_write_safe_t gJBTerminusWriteIsSafe;

// Direct carrier write (no physical-aperture alias). Used for SPTM frame type
// 11 pages (IOSurface/extension data) that are writable via their kernel VA but
// not via the aperture alias. Returns 0 on success.
typedef int (*jb_terminus_direct_kwrite_t)(uint64_t va, const void *buf, size_t len);
extern jb_terminus_direct_kwrite_t gJBTerminusDirectKwrite;

// Same PTE check as gJBTerminusWriteIsSafe but for a direct carrier store.
typedef int (*jb_terminus_direct_safe_t)(uint64_t va);
extern jb_terminus_direct_safe_t gJBTerminusWriteIsSafeDirect;

// Persisted logger published by the Terminus framework at exploit_init time.
typedef void (*jb_terminus_log_t)(const char *line);
extern jb_terminus_log_t gJBTerminusLogLine;
// Set once the Terminus aperture write route is installed; traces the first
// few hundred logical kernel writes into the persisted log.
extern int gJBTerminusTraceWrites;

int kmap(uint64_t pa, uint64_t size, void **uaddr);
int kalloc_with_options(uint64_t *addr, uint64_t size, kalloc_options options);
int kalloc(uint64_t *addr, uint64_t size);

int kfree(uint64_t addr, uint64_t size);

bool is_kcall_available(void);

#endif

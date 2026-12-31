# SETEXEC crash classes, guards and predictions

This file records every crash or near-crash the Terminus/Dopamine SETEXEC work
has produced, the guard that now prevents it, and the failure modes that are
expected next. It exists so a guard is never removed without knowing which
failure it holds back.

## Crash classes already observed

| # | Symptom | Root cause | Guard |
|---|---------|------------|-------|
| 1 | Kernel data abort at `pc ...` with `far 0x778`, thread in `open1()` | Fake `vfs_context.vc_thread` was NULL until `cloneproc()` published `ip_new_thread`; `open1()` does `get_bsdthread_info(vfs_context_thread(ctx))` and writes `uu_dupfd` at uthread+0x1a8 | Fake context is always installed with the spawning thread (`uthread - 0x5d0`); only `TerminusUpdateFakeCtxThread` swaps in `ip_new_thread`, and only after the gate parked |
| 2 | `EXC_GUARD`, `DUP on file descriptor 3 (guarded with 0x08fd4dbfade2dead)`, faulting stack `__posix_spawn -> terminus_setexec_spawn` | `exec_handle_file_actions()` captures the target proc once, `open1()` recomputes `vfs_context_proc()`; a `vc_thread` swap between those points made `open1` allocate the descriptor in the cloned proc and `dup2` resolve it in the spawning proc, where fd 3 is a guarded libdispatch descriptor | The spawning thread stays in the fake context for every file action; the swap to `ip_new_thread` happens in the patcher only after `fi_readers >= 2` (kernel parked), immediately before the gate release |
| 3 | App dies right after `gate parked` with no further log, app image never reaches dyld | Same class as #2 when the swap raced; patcher never reached stage 2 and `posix_spawn` never returned | Guard #2. If it still dies, the next suspects are AMFI/TXM refusing the dev-signed image after the point of no return, or the MAC label update in `exec_handle_sugid` |
| 4 | Kernel panic: `Unexpected fault in kernel physical aperture`, writing `ucred.svuid` / sandbox filter masks | Direct carrier/aperture writes to SPTM-protected frames (RO zones, `sb_filter`, page tables) | `gJBTerminusWriteIsSafe` / direct type checks; the credential path uses `zalloc_ro_mut`-equivalent aperture writes only for RO-zone classes that allow it |

## Guards added before any crash was seen

| Guard | Failure it prevents |
|-------|---------------------|
| `TerminusExecImageParamsLive()` before every fake-context/credential write | A spawn that aborts between two patcher polls leaves a freed `image_params`; the cached fake-context/cred pointers would write into freed kernel heap |
| Two consecutive identical `uid/gid/mode` samples before the sugid rewrite, plus a verify-and-retry after the write | The kernel's `ip_vattr -> ip_origvattr` copy landing after our rewrite and silently reverting uid/gid/mode, which would make `exec_handle_sugid` skip the setuid transition (or read half-copied attributes) |
| `FD_CLOEXEC` on both carrier socketpair ends | The carrier's socket queue pointing at an old-image page surviving into the new image if the patcher teardown races the task switch |
| Gate fd chosen from the free-fd scan and accounted for before the redirect fd | The kernel's `open1` allocating a different fd than the file action target, forcing a `dup2` in the exec window |
| Raw (Foundation-free) patcher log written before every `TerminusLog` | Losing the last reached stage when the process dies inside Foundation while a log line is prepared |

## Predicted failure modes and what to look for

1. **AMFI/TXM refusal of the dev-signed app image.** Symptom: platform binaries
   (`/usr/bin/truncate`) exec fine, but the app image never writes its dyld
   constructor marker `terminus.root.enter`. The next launch harvests the crash
   report; look for `Namespace EXEC` or a code-signing termination reason. If
   this happens, root exec exists but cannot launch our code; the alternatives
   are trust-cache/SPTM work or a non-exec handover.
2. **Root child is sandboxed.** The sugid transition changes the uid but the
   sandbox label may remain the app profile. The root child re-runs the exploit
   and the sandbox escape before `prepareBootstrap`; if `/var/jb` writes are
   denied, `ensureJailbreakRootExists`/`prepareBootstrap` log the failure.
3. **`SETEXEC /var/jb/jbtool` refused.** This is the direct AMFI test for the
   ESign-signed Procursus copies. `terminus.root.milestone` records
   `setexec-jbtool` before the attempt and `setexec-failed` afterwards;
   `jbtool.out` proves acceptance.
4. **Stage 2 missed its window.** If the patcher cannot complete the rewrite
   before `vm_map_exec`, the exec proceeds with launchd's credential (no setuid)
   and the carrier page is detached while sockets are still armed. The CLOEXEC
   guard makes the kernel drop the sockets at `fdt_exec`; the raw log's
   `vattr sample`/`vattr reverted` lines show whether this path was hit.
5. **Post-sugid uses of the fake credential.** `falloc_exec` and
   `VNOP_OPEN(ip_vp)` still consume `ip_vfs_context` after `exec_handle_sugid`.
   The old process keeps the referenced ucred alive until the task switch, so
   both are safe as long as the fake context never holds an invented or
   unowned credential.

## Rules for future changes

- Never swap `vc_thread` while `exec_handle_file_actions()` can be running.
- Never write through a cached `image_params` pointer without re-checking
  `uthread->uu_save.imgp` and the spawn path pointer.
- Never mark the attribute rewrite complete without reading the values back.
- Never let any carrier descriptor, page or queue outlive the image that owns
  it; the exec switch invalidates the map, not the kernel objects.

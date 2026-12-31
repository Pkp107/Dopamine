# SETEXEC crash classes, guards and predictions

This file records every crash or near-crash the Terminus/Dopamine SETEXEC work
has produced, the guard that now prevents it, and the failure modes that are
expected next. It exists so a guard is never removed without knowing which
failure it holds back.

## Crash classes already observed

| # | Symptom | Root cause | Guard |
|---|---------|------------|-------|
| 1 | Kernel data abort in `open1()` with `far 0x778`, NULL `vc_thread` | Fake `vfs_context.vc_thread` was NULL until `cloneproc()` published `ip_new_thread`; `open1()` does `get_bsdthread_info(vfs_context_thread(ctx))` | The fake context is installed only after `cloneproc()` has published `ip_new_thread`, with `vc_thread = ip_new_thread`, and it is never changed afterwards |
| 2 | `EXC_GUARD`, `DUP on file descriptor 3 (guarded with 0x08fd4dbfade2dead)`, in `__posix_spawn -> terminus_setexec_spawn` | `exec_handle_file_actions()` captures the target proc once while `open1()` resolves it again from `vc_thread`; a mid-action swap of `vc_thread` made `open1` allocate in the cloned proc and `dup2` look it up in the spawning proc, where fd 3 is a guarded libdispatch descriptor | No swap: the fake context is installed with the cloned thread from the start (after `cloneproc`), so file actions and `open1` always resolve the same proc and fd table |
| 3 | App dies right after `gate parked` with no further log, app image never reaches dyld (run 9d937f2, 2026-12-30 18:31) | Exec reached the point of no return and a later step failed (silent SIGKILL inside exec, no crash report). Top suspect is AMFI/TXM refusing the dev-signed app image; MAC label update in `exec_handle_sugid` is second | None yet; the JBTool-probe build answers the AMFI/TXM half independently |
| 4 | Kernel panic: `Unexpected fault in kernel physical aperture`, writing `ucred.svuid` / sandbox filter masks | Direct carrier/aperture writes to SPTM-protected frames (RO zones, `sb_filter`, page tables) | `gJBTerminusWriteIsSafe` / direct type checks; the credential path uses `zalloc_ro_mut`-equivalent aperture writes only for RO-zone classes that allow it |
| 5 | Run 71293a5: `gate parked readers=2` at 963 us, `stage1=0`, spawn waits 10 s and returns EPERM | `TerminusExecImageParamsLive()` tested `ip_user_fname` with `TerminusIsKernelPointer()`, but `ip_user_fname` is the **userspace** path pointer passed to `posix_spawn()`. The liveness check always failed, so `TerminusSetFakeCtxCred` never installed launchd's credential | Liveness now treats `ip_user_fname`/`ip_user_argv` as user pointers (non-zero, below 0x800000000000, equal to the captured path/argv) |
| 6 | Run f058206 (JBTool probe): `posix_spawn` returns 9 (EBADF) 3 us after ctx install | The kernel reached `exec_handle_file_actions()` before the fake context was installed and used the real context (`vc_thread = ip_new_thread`). `fdt_fork(in_exec)` does not copy CLOEXEC descriptors, so the redirect fd (marked CLOEXEC) was absent from the clone and `dup2(redirectFd, 1)` returned EBADF | Redirect fd is deliberately not CLOEXEC and is closed by an explicit `PSFA_CLOSE` action after the dup2s; the fake context is installed only after `ip_new_thread` exists so actions always run on the clone |

## Guards in place

| Guard | Failure it prevents |
|-------|---------------------|
| `TerminusExecImageParamsLive()` before every fake-context/credential write | A spawn that aborts between two patcher polls leaves a freed `image_params`; the cached fake-context/cred pointers would write into freed kernel heap |
| Fake context installed only after `ip_new_thread` is valid, `vc_thread = ip_new_thread` and never changed | Both #1 and #2: `exec_handle_file_actions()` and `open1()` cannot disagree on the target proc, and `vc_thread` is never NULL once the context is visible |
| Redirect fd inheritable + `PSFA_CLOSE` after the dup2, gate fd closed after its open | File actions must not reference a CLOEXEC fd the clone does not have (#6), and no FIFO/redirect descriptor should survive into the new image |
| First non-zero `ip_origvattr` mode snapshot is acted on immediately, post-write readback verifies and retries on `vattr reverted` | Stage 2 must land before `exec_handle_sugid`; waiting for a second identical poll cost two extra patcher iterations after the kernel's attribute copy |
| `FD_CLOEXEC` on both carrier socketpair ends | The carrier's socket queue pointing at an old-image page surviving into the new image if the patcher teardown races the task switch |
| Raw (Foundation-free) patcher log written before every `TerminusLog` | Losing the last reached stage when the process dies inside Foundation while a log line is prepared |

## Predicted failure modes and what to look for

1. **AMFI/TXM refusal of the dev-signed app image.** Symptom: platform binaries
   (`/usr/bin/truncate`) exec fine, but the app image never writes its dyld
   constructor marker `terminus.root.enter`. The next launch harvests the crash
   report; look for `Namespace EXEC` or a code-signing termination reason. If
   this happens, root exec exists but cannot launch our code; the alternatives
   are trust-cache/SPTM work or a non-exec handover. The JBTool-probe build
   separates this from an app-image-specific problem.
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
6. **File actions starting before the fake context is installed.** The kernel
   may enter `exec_handle_file_actions()` on the real context (which already
   carries the cloned thread). That is fine: the gate open still blocks, the
   patcher installs the context with the same cloned thread while the kernel is
   parked, and stage 1 changes only the credential. Any file action that needs
   a descriptor (redirect dup2) must therefore reference a descriptor the clone
   inherited — hence the non-CLOEXEC redirect fd.

## Rules for future changes

- Never install the fake context before `ip_new_thread` exists; never put any
  other thread (especially the spawning thread) into `vc_thread`.
- Never swap `vc_thread` while `exec_handle_file_actions()` can be running.
- Never use a CLOEXEC descriptor in a `posix_spawn` file action: the SETEXEC
  clone is made by `fdt_fork(in_exec)`, which drops it.
- Never write through a cached `image_params` pointer without re-checking
  `uthread->uu_save.imgp` and the spawn path/argv pointers (user addresses!).
- Never mark the attribute rewrite complete without reading the values back.
- Never let any carrier descriptor, page or queue outlive the image that owns
  it; the exec switch invalidates the map, not the kernel objects.

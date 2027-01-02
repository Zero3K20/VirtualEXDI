# ExdiVBox 0.3.64 — legacy EXDI / VirtualBox GDB backend (VS 2019)

A manual WinDbg break displays the KD-style “THIS IS NOT A BUG OR A SYSTEM CRASH” banner once at the stopped prompt. Use `g` to resume. The banner does not issue another interrupt, run a stack command, or synthesize a guest exception. Verified assertions show the assertion details and stack. Captured bugchecks show the stop code and four arguments. On AMD64, a kernel breakpoint can report a bugcheck if DbgEng supplies the data at that stop.

> **Compatibility status:** this is a source prototype, not a verified WinDbg 6.12
> kernel debugger. The supplied release's portable tests exercise synthetic GDB/RSP
> traffic only. WinDbg 6.12 activation and live VirtualBox 6.1.97 interoperability
> have not been verified here. In particular, the `0x8665` IOCTL response is
> experimental. Code breakpoints and physical-memory access are unavailable.
> AMD64 support uses [legacy EXDI](#amd64-windows-guests). WinDbg
> 6.12 has connected to x64 guests using this interface.
> Do not assume kernel-symbol or `!process` support.

This release replaces the EXDI v3 COM surface from 0.2.3 with the original legacy `IeXdiServer` interface from Microsoft's Windows XP SP1 source tree, and exposes the legacy `IeXdiX86ExContext` interface for extended x86 state. It retains the 0.2.3 GDB Remote Serial Protocol transport, including its target.xml register mapping and VirtualBox 6.1.97 r150532 compatibility fixes.

**Legacy ABI sources:** [Microsoft XP SP1 `exdi.idl`](https://github.com/tongzx/nt5src/blob/master/Source/XPSP1/NT/sdktools/debuggers/exdi/exdi.idl) and the [later legacy x86 extended-context contract](https://github.com/selfrender/Windows-Server-2003/blob/master/sdktools/debuggers/exdi/exdi.idl) (`IeXdiX86ExContext`, IID `353BA159-FF30-4AF9-86AE-393809FEF440`). `src/ExdiLegacyAbi.h` contains the C++ ABI declarations used by this implementation. The IID for `IeXdiServer` is `47486F67-6461-6C65-5844-495352435201`; the basic x86 context IID is `47486F67-6461-6C65-5844-495358383643`.

## Scope of this release

- Legacy `IeXdiServer`, `IeXdiX86Context`, and `IeXdiX86ExContext` are exposed for x86 guests.
- Intended first target: x86 Windows guests (Windows XP / Server 2003) using AMD64 WinDbg 6.12 or a later debugger that still accepts this legacy contract.
- AMD64 guests expose the [Server 2003 legacy `IeXdiX86_64Context` interface](https://github.com/selfrender/Windows-Server-2003/blob/master/sdktools/debuggers/exdi/exdi.idl#L3002-L3183) through the same server and proxy.
- Implemented inspection: target information, run status, x86 core registers, and virtual-memory reads. `IeXdiX86ExContext` attempts to read CR0–CR4, MXCSR, XMM0–XMM7 and segment descriptors from the GDB monitor or the VirtualBox Main COM API (`IMachineDebugger::getRegisters`), caching results for the halted stop. If neither source or the required fields are available, the extended call still returns the basic context and marks the unsupported optional groups unavailable. Basic `IeXdiX86Context` requests do not invoke either fallback; missing selectors use individual `p` reads as a fallback to VirtualBox's `g` packet.
- Implemented run/interrupt control through GDB RSP continue and Ctrl-C packets. Debugger-requested register and memory writes require a halt.
- Both x86 `SetContext` interfaces validate ordinary scalar requests against `target.xml` and skip values already observed at this stop. VirtualBox 6.1.97 can acknowledge a GDB `P` packet without replying, so the backend uses CPU 0's COM `setRegister` for changes and verifies each with a fresh lowercase `p` read. If VM lookup or COM fails, the request fails without sending `P`. Writes are sequential. A failed verification can leave the guest changed. The completed count includes unchanged and verified registers.
- Implemented virtual-memory writes through the standard GDB RSP `M` packet. Writes are chunked to the negotiated packet size and capped at 16 MiB per EXDI request.
- Deliberately not implemented: multi-instruction and range stepping, physical-memory access, code breakpoints, reboot, x87/SSE register groups, segment-descriptor writes, unavailable debug/system registers, and kernel-specific KD structures beyond the `KdVersionBlock` needed for kernel initialization. Unsupported requests return the legacy `EXDI_E_NOTIMPL` status or report zero available breakpoint resources. Avoid breakpoint commands and stepping over calls.
- The GDB backend connects to the VM's GDB stub and expects the target to be halted when it first attaches. Run and Halt resume execution and interrupt it through RSP; single instructions use the RSP `s` command. Virtual-memory writes are sent only while the guest is halted.

This is a compatibility/bring-up release, not a complete Windows kernel debugger. The COM ABI declarations are based on the cited IDL. This release also includes a reduced MIDL contract and proxy/stub build for COM surrogate activation, plus a small `VBoxConfig.exe` utility for configuring VirtualBox through its COM API. Neither the Visual Studio 2019 build nor WinDbg 6.12 activation can be executed in this environment; the user must build and test on Windows.

## AMD64 Windows guests

Use classic AMD64 WinDbg and start with a single-vCPU Windows 7 x64 VM. The server uses the existing VirtualBox GDB stub, legacy COM server and `-kx` connection. No serial port or KD pipe is needed.

1. Close existing sessions and build with `build.cmd x64 Release` from a VS 2019 developer prompt.
2. Run `register.cmd x64 Release` elevated to refresh both DLLs and register the new interface.
3. With the VM powered off, run `out\x64\Release\VBoxConfig.exe "Windows 7 x64" 1234`. Substitute your VM name and a free port.
4. Choose one launch method below. Use the same Windows account as VirtualBox.

For manual launch, boot Windows and run `launch.cmd "C:\Debuggers\windbg.exe" x64 x64 1234`. The existing VBoxAutoLaunch helper reserves a session for the VM that owns the specified port. It checks the VirtualBox configuration and passes the architecture to the COM surrogate. The WinDbg title includes the VM name, just as it does for automatic launches.

For automatic launch, refresh the installed watcher with `configure.cmd --auto-launch "C:\Debuggers\windbg.exe"`. Start the VM normally. Each VM gets its own architecture selection. The watcher recognizes AMD64 kernel and user selectors, including WOW64, with a high kernel address. If the CPU snapshot is incomplete, try manual launch after boot.

On AMD64, the proxy uses a separate output client without subscribing to startup events. Expect an initial debugger stop. Use `g` to continue when ready. The log reports `AMD64 discovery` with elapsed milliseconds and logical read count. One logical read may require several GDB requests.

With `configure.cmd --debug-output buffer` (the default), the server reads retained KdPrint text at attach and polls for new text while running. Only messages written to the guest ring are available. Look for `AMD64 KdPrint: base=` with the size, offset and wrap count. Zero offset and zero wraps indicate an empty ring. The first batch logs `AMD64 KdPrint published bytes=` on the server and `KdPrint DbgEng accepted batch bytes=` on delivery. Use `configure.cmd --debug-output off` before attaching to disable polling.

**Verification.** Check the session log for a successful QueryInterface for `4795B125-6CDE-4E76-B8D3-D5ED69ECE739`, `IeXdiX86_64Context::GetContext` and `AMD64 VDKG`. In WinDbg check `vertarget`, `r rip`, `dq @rsp L4`, `u @rip` and `lm m nt`. Try a single instruction step, continue and interrupt. A failed attach can leave the guest paused.

The AMD64 path supports CPU 0 general registers, control and segment groups, virtual memory reads and writes, and the existing run controls. Register writes require a halted guest and a matching target XML description. The server verifies changes individually. An error can leave earlier changes applied. System register reads depend on VirtualBox availability. Kernel discovery needs a readable kernel GS base and valid KPCR. A missing version pointer triggers a bounded search of the kernel image. AMD64 debug registers, user-defined breakpoints, SIMD, direct user-mode print capture, crash capture and multi-CPU selection remain unsupported. The detailed capture and watchpoint instructions below apply to x86.

## Build (Visual Studio 2019)

The solution contains a dedicated `ExdiVBoxProxy` project and a `VBoxConfig` project. It owns the MIDL/proxy build and is built as a dependency of `ExdiVBox`; there is no post-build event attached to the DLL project.

Open a VS 2019 Developer Command Prompt in this directory:

```bat
build.cmd x64 Release
```

For an AMD64 WinDbg process, build `x64`. The solution also retains Win32 configurations for a 32-bit debugger process. The DLL is written to `out\\x64\\Release\\ExdiVBox.dll`.

## VirtualBox GDB stub

For an existing x86 VM already exposing GDB on port 1234, rebuild and register the DLL. No environment variables or VM name are needed. For a different port or log path, run elevated `configure.cmd x86 1234 "%CD%\exdivbox.log"` with the desired values. Omitting the fourth argument clears the registry VM selection and leaves the VM settings alone. An explicit environment override still takes precedence.

ExdiVBox matches the server side of the active loopback TCP connection to the VirtualBox session PID. Automatic selection requires exactly one matching VM. A named VM must match the connection for register writes. On a session PID mismatch, extended reads can retry using the unique owner of the active GDB connection. Run the debugger under the same Windows user as VirtualBox. A TCP forwarding process prevents direct PID matching.

For a new VM, build the solution, then configure the VM through the VirtualBox Main COM API (replace the VM name):

```bat
configure.cmd x86 1234 "%CD%\\exdivbox.log" "Windows Server 2003"
```

`configure.cmd` calls the included `VBoxConfig.exe`, which writes the GDB provider, stub type, port, and GUI debugger setting through `IMachine::setExtraData`. It takes a shared lock, writes through the session machine and unlocks before returning. If the helper fails, check the reported operation, key and VirtualBox exception details. The script leaves existing ExdiVBox registry settings unchanged on helper failure, though earlier VM keys may already have been written. No `VBoxManage` command is required. Run this before starting the VM; the GDB stub settings take effect on the next VM start. Then start the VM and confirm that the listener is available on TCP port 1234. Keep the port firewalled/loopback-only. The supplied release reports prior testing of the RSP transport against VirtualBox 6.1.97 r150532; this does not verify the full EXDI server or WinDbg integration.

## Start classic WinDbg automatically

Each eligible x86 VM needs its own TCP GDB stub port. One installation supports up to **16 simultaneous automatic sessions**. The helper checks VirtualBox's per-VM settings independently, even if `EXDIVBOX_VM` and `EXDIVBOX_PORT` select a specific target for manual debugging.

1. Close old ExdiVBox WinDbg sessions. Build with `build.cmd x64 Release` and run `register.cmd x64 Release` elevated. **Re-register both DLLs when upgrading** to create the dedicated COM class and AppID for each slot.
2. If your VMs already have distinct GDB ports, leave their settings alone. Otherwise configure powered-off VMs under the VirtualBox user's account, for example:

   ```bat
   out\x64\Release\VBoxConfig.exe "ReactOS" 1234
   out\x64\Release\VBoxConfig.exe "Windows XP" 1235
   ```

3. From a normal prompt as that same user, install or refresh the watcher with your classic WinDbg path:

   ```bat
   configure.cmd --auto-launch "C:\Debuggers\windbg.exe"
   ```

Start either or both VMs normally. Every 250 ms the watcher checks the TCP table without connecting. It matches the process with the VirtualBox COM session and `VBoxInternal/DBGC/gdb` TCP provider, Gdb stub type and port. It skips occupied stubs, ambiguous listeners and bindings that exclude localhost. If all slots are occupied, new eligible VMs wait until a slot is free.

The watcher requires two consecutive CPU 0 snapshots with matching guest architectures, Windows segment selectors and a kernel address. It rejects real mode, disabled paging and 16-bit code when those fields are available. A listening socket or elapsed time alone cannot trigger an attach. If VirtualBox omits registers, the watcher tries its COM `info cpumguest verbose` output. If both are unavailable, automatic launch waits. Use manual launch after Windows boots in that case. No test connection occupies the stub. To update an installed watcher, repeat step 3 after rebuilding.

For both x86 and x64 guests, the watcher sets the WinDbg title with `-T`, for example `WinDbg - Windows 7 x64 Ultimate`. If VirtualBox provides no name, the title uses the VM process ID, for example `WinDbg - VM-1234`.

Each WinDbg gets `-kx "exdi:clsid={session-specific GUID},Kd=Ioctl"`. The watcher passes a private reservation for that VM's PID, creation time and port. The server checks TCP ownership again before GDB negotiation, including after early-boot reconnects. A missing or stale reservation fails the attach. The original CLSID and manual port settings remain available to `launch.cmd`.

Each automatic session has its own COM surrogate, control callbacks, KdPrint channel and bug-check monitor. Automatic sessions use buffer capture instead of sharing one configured serial pipe. Output set to `off` stays off. To verify isolation, interrupt one VM while the other runs, close its debugger, then confirm that the second debugger can still interrupt and resume its own guest.

**Automatic diagnostics.** The EXDI server and proxy share one diagnostic log per VM process beside the registered `ExdiVBox.dll`, normally in `out\x64\Release`. The header includes the VirtualBox VM name, VM process ID and GDB port. For example, a VM named Windows 7 on port 1234 creates `ExdiVBox-Windows 7-1234-<birth>.log`.

The numeric suffix is the VM process creation time. Reattaching to the same process appends to its log. Filenames limit the VM name to 64 characters and replace invalid characters with underscores. If the name is unavailable, logs identify the VM by PID. The DLL directory must be writable by the VirtualBox user. If a log cannot be opened, startup continues and diagnostics fall back to the configured log. Manual sessions keep using `EXDIVBOX_LOG`. Rebuild both DLLs and refresh the watcher with step 3 above when upgrading. Diagnostics may include guest memory contents.

While the watcher runs, exiting a VM process closes the WinDbg it launched for that VM. Resetting or pausing the guest and losing the TCP connection leave WinDbg open. Manual sessions and other VMs are unaffected. Automatic launches use `-Q` to skip the workspace prompt. Save workspace changes manually if needed. If WinDbg is still open ten seconds after VM exit, the watcher terminates that child process. Disabling or replacing the watcher releases existing sessions without closing them.

Enabling starts the watcher immediately, including for an already running eligible VM. It copies the helper to `%LOCALAPPDATA%\ExdiVBox` and adds `ExdiVBoxAutoLaunch` to the current user's Windows Run key for future sign-ins. It launches once per VM process while watching. Closing WinDbg, pausing or resetting the guest does not reopen it. Power off and start the VM again for another automatic launch. Rerun the enable command to update the installed helper or change debugger paths. To stop it and remove the sign-in entry without closing the VM or WinDbg:

```bat
configure.cmd --auto-launch off
```

For manual launch and ComProbe tests, disable the watcher first so they have exclusive use of the stub.

## Register and test

Run an elevated command prompt:

```bat
configure.cmd x86 1234 "%CD%\\exdivbox.log" "Windows Server 2003"
register.cmd x64 Release
set EXDIVBOX_ARCH=x86
set EXDIVBOX_PORT=1234
set EXDIVBOX_CACHE=0
set "EXDIVBOX_LOG=%CD%\\exdivbox.log"
out\\x64\\Release\\ComProbe.exe out\\x64\\Release\\ExdiVBox.dll
```

Expected probe output includes successful direct `DllGetClassObject`, `CreateInstance(IeXdiServer)`, and `QueryInterface(IeXdiX86Context)`, followed by `CoCreateInstance(CLSCTX_LOCAL_SERVER)` and a successful context-interface query through the COM surrogate. This last test exercises the proxy/stub registration used for out-of-process activation. `GetTargetInfo` initializes the GDB connection, so the configured VM and stub must be running and the guest initially halted.

Then launch WinDbg using the legacy EXDI syntax:

```bat
launch.cmd "C:\\Debuggers\\windbg.exe" x86 x64 1234
```

`register.cmd` registers both the EXDI DLL and its MIDL-generated proxy/stub. The EXDI DLL is registered for COM surrogate activation through `AppID\DllSurrogate`, because the no-`InProc` path used by older debuggers is out-of-process. `configure.cmd` stores the guest architecture, GDB port, and log path under `HKLM\SOFTWARE\ExdiVBox`; on 64-bit Windows it writes both registry views so either bitness of `dllhost.exe` can read the settings. The surrogate does not inherit the launching WinDbg process environment. `launch.cmd` selects the legacy `Kd=Ioctl` mode, which asks the EXDI server for `DBGKD_GET_VERSION64`; the server first checks the standard x86 boot-processor KPCR at `0xFFDFF000`. If that fails, it tries the current FS base and the PCR descriptor at GDT selector 0x30. A relocated PCR must point back to itself and reference a valid x86 version block. Look for `VDKG validated KPCR` in the server log. The launcher adds this mode automatically, so no version-block address is needed. WinDbg 6.12 compatibility still requires live validation.

### Closing WinDbg

After a successful local EXDI connection, the ExdiVBox surrogate watches the calling `windbg.exe` process. No launcher or registry change is needed. The watcher checks the host executable and ExdiVBox AppID and holds a handle to the original debugger process. Detaching while leaving WinDbg open does not trigger the watcher.

Rebuild **both DLLs** for 0.3.64. Earlier KD retry and presence settings are ignored. Start with a fresh guest boot when comparing output with older builds. If RPC cannot identify the client (for example 0x800706BD), the proxy in classic WinDbg publishes its PID through the same session mapping used for attach decisions. This requires the direct ExdiVBox `-kx` invocation and a VDKG request. The exit watcher can start even if kernel discovery fails. The server waits up to 60 seconds for the PID and checks the process image before monitoring it. This works independently of auto-resume and print output.

After WinDbg exits, COM has 1.5 seconds to close the host normally. If the dedicated host is still running and no other ExdiVBox object or server lock needs it, the host terminates itself. This last step bypasses normal DLL cleanup. If busy, the watcher retries for up to five more seconds. If the caller or surrogate cannot be verified, normal COM lifetime rules apply. Keep the registered AppIDs exclusive to ExdiVBox.

To verify, note the server PID on the log line `Watching connected WinDbg PID ... for exit`. Close WinDbg, wait several seconds and verify that this specific server PID has exited. Other COM surrogates should stay running. Open WinDbg again and confirm a fresh connection.

### Kernel messages in the WinDbg command window

Start classic WinDbg with the ExdiVBox `-kx` command below. The proxy sends text to the debugger output window. Settings are independent of auto-resume. Run the desired command from an elevated prompt, then restart WinDbg.

| Command | Source |
|---|---|
| `configure.cmd --debug-output buffer` | Default. Show retained x86 or AMD64 KdPrint text at attach and stream new bytes while running. |
| `configure.cmd --debug-output "\\.\pipe\ReactOSDebug"` | Live plain-text serial output from a local VirtualBox host pipe. |
| `configure.cmd --debug-output off` | Disable message forwarding. |

**ReactOS print diagnostics.** Buffer mode reads the guest log. ReactOS can log a string before returning STATUS_DEVICE_NOT_CONNECTED when KdDebuggerNotPresent is set. A driver that checks the return value may then log `DbgPrint() failed!`. The reader preserves both messages. It does not acknowledge KD packets or change guest debugger flags.

**Buffer mode.** Rebuild and register both DLLs together. No VirtualBox serial port, named pipe or launcher change is required. Start the VM and attach. While the guest runs, trigger a known kernel print and verify that it appears before pressing Ctrl+Break. Resume and check that previous messages are not repeated.

The run worker reads the x86 KDBG print fields and new buffer bytes over the existing VirtualBox GDB connection. It polls immediately after output and backs off to 10 ms when quiet. A per-session queue holds up to four batches while WinDbg renders previous messages. The server checks a full queue every 1 ms. During normal running a per-port Windows event wakes the proxy as soon as either queue publishes output. The 2 ms fallback keeps debugger callbacks moving even during quiet periods. The server requests immediate TCP acknowledgements on the loopback connection when supported and logs the result. These are requested waits. Actual latency also depends on VirtualBox, host scheduling and WinDbg. A busy guest can still overwrite a small ring.

When the writer advances during a copy, the server reuses the verified position for the next sample. If the writer laps the reader, the worker discards the inconsistent copy and retries after 1 ms without repeating kernel discovery. Failed memory reads still trigger rediscovery. To compare builds, use a numbered stream of guest messages, check for gaps or repeats in WinDbg, interrupt during the burst and verify that output resumes after `g`.

The proxy groups available lines into calls of up to 512 bytes and flushes callbacks once per accepted batch. It never waits for the batch to fill. Direct capture can queue 32 messages while WinDbg is busy.

When DbgEng rejects a batch, the proxy retains the unsent portion and retries it before reading another batch. Automatic launch diagnostics record the first successful sample per run and after recovery, the first nonempty publication per run, and the first batch accepted by DbgEng per session or after an output error. These entries contain counts and addresses only. A sample with zero new bytes can be normal when drivers are quiet.

**Guest restart.** Leave WinDbg running and restart ReactOS from inside the VM. While kernel memory is unavailable the worker retries discovery with delays capped at 250 ms. The worker keeps its cursor through one or two failed kernel discovery probes. After three consecutive failed probes it treats recovery as a possible reboot. On Windows 7 SP1 x86 it preserves the last cursor if the same wrapped ring advances within the same turn, the write-pointer field is unchanged and the guest interrupt clock confirms progress within ten seconds. Otherwise it reads the retained ring again, even if the kernel reuses the same addresses. A prolonged read outage can therefore replay old messages. Verify new boot messages appear before Ctrl+Break. The EXDI log can show `KdPrint waiting for guest kernel initialization` and `KdPrint guest kernel rediscovered`. This recovers print capture while the GDB connection stays open. Reattach if the VM process exits or the transport disconnects.

On x86, manual breaks, assertions and bugchecks collect only new bytes since the last known position. If that position is missing, reset or belongs to another buffer, the proxy records the current position without printing history. It checks KDBG first, then debugger data and matching nt symbols. A stub that ignores memory requests entirely can time out the debug connection. Use `--debug-output off` to disable polling. Each batch is limited to the newest 64 KiB. A busy guest can overwrite messages between polls. Filtered messages and output that the guest never writes to KdPrint cannot be recovered.

**Optional serial mode.** With the VM powered off, configure an unused VirtualBox serial port as Host Pipe. Have VirtualBox create the pipe at `\\.\pipe\ReactOSDebug` (leave Connect to existing pipe unchecked). Configure the guest to emit plain-text kernel debug output on that same port. For a ReactOS build with the text serial logger, use the corresponding COM port, for example COM1. Keep the GDB/EXDI connection on its usual TCP port. The proxy connects read-only, retries when disconnected and does not send serial commands. This mode replaces buffer output and does not decode binary KD packets. Do not share the pipe with a serial debugger or another reader.

In either mode, check the EXDI log for `Kernel output monitor enabled`. A command-line startup command such as `-c "g"` disables automatic resume by the proxy but leaves message forwarding enabled.

### Module discovery and deferred symbols

With the direct WinDbg EXDI launch, the proxy runs the equivalent of `.reload` at a retained initial break and after a continue ends in a stop, including a bug check. After a continue, the server checks the current KPCR, version block, kernel base and both list heads before requesting a refresh. If the guest mapping is unavailable or the lists are uninitialized, it logs `Automatic .reload deferred` and checks again at the next stop after a continue. The VM stays stopped until you resume it. Existing symbols may be stale in the meantime. Automatic startup and single steps skip the refresh. The private DbgEng client hides routine reload progress and forwards diagnostics. The EXDI trace records the result. Manual reloads, event filters and other clients retain their usual output. The supplied launcher omits verbose mode. WinDbg may still print startup messages before the proxy connects. WinDbg retains your symbol path and deferred loading settings. Check `lm` for the current process's modules. Missing PDBs or unreadable process memory can still leave frames unresolved.

At x86 kernel discovery ExdiVBox cross-checks the KPCR self pointer and the GDT entry for selector 0x30. If VirtualBox omits the FS descriptor while the CPU uses that selector, the server can supply the validated descriptor. See `Validated PCR selector` in the server log. A debugger warning during startup can precede a later successful lookup.

### Catching kernel assertions and debug breaks

Rebuild and register **both** 0.3.64 DLLs together. The v17 session mapping carries a dedicated kernel stop notice, even with `configure.cmd --debug-output off`. After kernel discovery, the server looks up `RtlAssert`, `DbgBreakPoint` and `DbgBreakPointWithStatus` in the x86 or AMD64 guest kernel exports. Check the log for `Kernel stop armed nt!RtlAssert` and the other two names after `g`. Each entry requires VirtualBox to accept a Z1 execution breakpoint. A rejected or missing site has no coverage. User data watchpoints take precedence during that Run.

On an exported function hit the VM stays halted at the function entry. The proxy prints the caller address and, for RtlAssert, the available expression, source file and line. It requests `kv` using the live registers and stack before the guest enters the debugger transport. Load matching driver symbols to see source names. If automatic stack display fails, run `kv` at the prompt. No guest code, return addresses or registers are rewritten.

For inline assertions, look for `Kernel stop armed INT 2C at`. The server resolves vector 0x2C from the guest IDT and requests its Z1 slot first, independently of export lookup. At the handler entry it checks the saved kernel return address and verifies the preceding bytes are `CD 2C`. A verified hit reports `STATUS_ASSERTION_FAILURE` (0xC0000420). WinDbg sees the original instruction, pre-interrupt stack and flags. The proxy requests `ln @$ip` and `kv`. Use a matching driver PDB for function and line information. The inline interrupt does not pass the expression as a string argument. If verification fails, the VM stays stopped at the real handler without a synthesized assertion context.

The reconstructed registers are read-only. Continue or single-step from the actual interrupt handler. Continuing with `g` executes the original guest routine, including any native debugger wait. To avoid immediately retrapping, that entry is omitted for the rest of this Run. To rearm it sooner, single-step away from the entry before continuing. This does not detect inline INT 3 instructions, custom assertion paths that bypass these exports, earlier events or deadlocks. The existing x86 bugcheck monitor remains separate.

### Breaking on x86 bug checks

Rebuild and register both 0.3.64 DLLs together. The shared channel is now v17. With the direct WinDbg EXDI command line and a validated kernel, the running worker checks the first word of KiBugCheckData about every 40 ms, independently of print capture. It verifies the KDBG pointer and nonzero code a second time before requesting a WinDbg interrupt. A zero sample rearms the monitor. Continuing the same crash does not request another break.

Look for `KiBugCheckData detected code=`, `Halt sent RSP interrupt`, `Run worker received stop` and a successful Halt notification. Check `.bugcheck` and `kb` at the prompt. This samples a running VM, so the stop can be later than the call to KeBugCheckEx. It needs a readable KDBG and a responsive VirtualBox stub. A rapid reset can happen between samples.

### Checking crash analysis in WinDbg 6.12

After a confirmed bug check, ExdiVBox reads the five x86 KiBugCheckData words again with the CPU stopped. It reports the debugger interrupt as a breakpoint exception at the saved PC when available. The guest STOP number and parameters remain in kernel memory. No register or guest memory is changed. An initial attach to an already crashed guest suppresses automatic resume.

For a confirmed crash, the server checks KDBG.SavedContext for an x86 CONTEXT on the current kernel stack. ReactOS saves this frame before reporting the crash over the serial transport. The server supplies its saved PC to both EXDI stop notifications and exception queries. Basic and extended GetContext requests use the same saved core registers until execution resumes, including across a symbol reload. This avoids relying on a temporary WinDbg scope. System registers, descriptors and guest memory still describe the live VM.

The saved registers are read-only. An unchanged core register echo is accepted without writing to the guest. Register edits are rejected during this view. Continue and single-step operate on the actual halted CPU, which can be inside kdcom. If the saved context is unavailable or invalid, EXDI keeps the live view. A saved stack shows the bug-check path and cannot guarantee a specific WinDbg failure bucket.

Before continuing, run

```text
.lastevent
.bugcheck
dd nt!KiBugCheckData L5
r eip
kb
!analyze -v
```

Compare the five words from `.bugcheck` with `Stopped KiBugCheckData` (server) and `DbgEng ReadBugCheckData` (proxy) in the EXDI log. The proxy entry requires the direct WinDbg launch and a recognized nt module. If the numbers match but the extension reports that the debuggee is ready to run, try `!analyze -v -f` and retain the transcript. Live analysis depends on the installed debugger extensions, matching symbols and the capture point.

### ReactOS COM1 notice and early attach

FreeLoader prints “You need to connect a debugger on port COM1” for a serial debug boot entry. VirtualBox's GDB stub uses a separate connection. Check the EXDI log to distinguish a paused VM from a running guest waiting for serial acknowledgements.

- Before Run, if the initial VDKG lookup fails, the proxy can continue the original plain attach trap without waiting for nt. It requires the matching WinDbg PID, EXDI session and a completed break or settled polling result. Look for `Early attach: resuming before nt is available`. The run worker retries the standard x86 boot PCR every 100 ms. If needed it also checks fresh CPU 0 FS and GDT data once per second for a relocated KPCR. It logs `Early attach: guest KdVersionBlock ready` on success. WinDbg gets a module refresh on the next stop. No extra interrupt is injected. Explicit startup breaks and reported exceptions take priority.
- ExdiVBox leaves guest KD retry counts and debugger presence flags unchanged. Serial KD startup can take longer when no native debugger acknowledges COM1 packets.

#### ReactOS, Windows XP and Windows Server 2003 x86 without COM1 (experimental)

Rebuild and register both 0.3.64 DLLs. With the VM powered off, disable
VirtualBox Serial Port 1 completely. Keep the existing GDB stub, default
buffer output and WinDbg launch method. No guest module, script, named pipe
or new registry settings are required for this experiment.

The normal reader remains preferred when KD is enabled and its ring is
readable. For x86 NT 5.1 and 5.2 targets the server can also observe the
INT 2D debug-service entry when KD is disabled or its ring is unavailable.
It checks the shared OS version, the processor's IDT and a recognized
handler entry. With a valid KD version block it requires build 2600 or
3790. Without one it can still try the shared version and fixed boot PCR.
This does not restore missing WinDbg kernel metadata.

Look for `Legacy DbgPrint armed at` in the server log. Trigger a known
driver print and an application DbgPrint. WinDbg displays both messages
without adding a source label. They may be absent from
`!dbgprint`. The proxy skips the ring while direct capture owns output.
On returning to polling the server starts at the current write position
to avoid replaying captured text. Messages during a transition can be missed.
Test Ctrl+Break and resume, then reboot and check for fresh messages.

If KD is disabled but its ring is readable, the server compares the last
direct message with the bytes appended since its breakpoint. After two
consecutive exact matches it logs `Legacy DbgPrint: verified ring output`
and leaves the breakpoint disarmed. Polling starts before the current
message runs. Compare numbered messages before and after the switch.
If a guest logs only some types of print, subsequent unlogged messages
will be absent. Reboot or a change of ring can trigger new discovery.

With an active NT 5.x breakpoint, a failed four-message buffer trial
no longer restarts while the ring cursor stays unchanged. The worker
samples the cursor during live discovery and refreshes the mapping at
least every eighth eligible check. A changed position, wrap count or
mapping triggers fresh verification. Direct output continues throughout.
On Windows 7 SP1 x86, a 512-byte memory reply can carry the exception
record and up to 400 bytes of inline text when they fit on one page.

Short direct prints can share a single GDB read with their stack record when both fit on the same page. The server logs `DbgPrint direct: first 64 prints, mean stop-to-resume us=` after 64 direct messages and reports the first message separately. This measures server time from receiving a trap through resume acknowledgement, excluding guest execution between prints and WinDbg rendering.

For NT 5.x x86 kernel prints with verified RF, the worker can reuse the
entry and caller instruction checks for up to 15 further messages or two
seconds, whichever comes first. Each stop still reads the registers, stack
frame and text. A different caller, failed decode, ring probe, loss of fast
resume or new run requires fresh checks. User-mode code is always checked.
If you modify kernel code while running, a change at the same address may
go unnoticed within that window. Set `EXDIVBOX_STRICT_PRINT_CODE` to `1`
(REG_SZ under `HKLM\SOFTWARE\ExdiVBox` for the COM surrogate) before
attaching to check instructions on every stop.

**Direct print registers on VirtualBox 6.1.97.** After RF verification,
x86 CPU 0 print traps (`T05thread:01;`) can use the host COM debugger's
`info cpumguest terse` snapshot. The worker checks two distinct snapshots
against GDB, rechecks repeated states and audits after 16 skipped reads.
It releases the shared VM lock before using the debugger reference and
releases the reference when the run worker exits. A rejected CPU dump
uses fresh GDB registers for that stop and resets the two-snapshot check.
The log distinguishes missing RF, invalid flags, EIP or CS mismatch and
format errors. `com-rejected` counts these rejected dumps. Three consecutive
rejections, a failed connection or call, a register disagreement during
comparison or a read taking at least 16 ms switches back to GDB for that run. The 16 ms test is applied after a call returns and is
not a timeout. This leaves all memory reads, stepping and resume on GDB.
Guest settings, kernel buffer polling and WinDbg register requests are
unchanged. The VM still stops for prints that bypass the buffer.

Look for `verified COM CPU 0 snapshots against GDB` or a `DbgPrint COM:`
fallback reason. In the 64-print sample, `com-read` gives the call count
and mean microseconds including parsing, excluding connection setup.
`g-skipped` counts GDB register requests replaced by COM. Compare numbered
output, mean stop-to-resume time, Ctrl+Break and resume with the same
workload. Set `EXDIVBOX_PRINT_COM` to `0` before attaching to disable the
experiment (REG_SZ under `HKLM\SOFTWARE\ExdiVBox` for the surrogate).
No new setting is required to try it.

In the EXDI log, `RSP direct` covers internal print stops up to the first
and 64th messages. `RSP live reads` separately samples background polling
and discovery. Each count/mean-us pair reports completed commands and
average microseconds per command. For example, `m-ack=76/32000` means
76 memory commands averaging 32 ms from send through acknowledgement.
`m-reply` measures from acknowledgement through receipt and validation
of the reply, including the outgoing ACK. The g fields cover registers
and c-ack covers continue. Retries count toward elapsed time.
Compare `code-reuses`, memory command count and message order across
the same workload with strict checking enabled and disabled.

NT 5.x direct capture and Windows 7 SP1 x86 user-mode capture still stop once per print.
Windows 7 kernel messages use the independent ring reader.
If the stub supplies the x86 resume flag (RF), the worker first checks a
normal step, then checks a step with the execution breakpoint armed.
Both must advance the expected instruction and stack and clear RF.
The log entry `verified RF resume with Z1 armed` under Legacy or User DbgPrint means
subsequent eligible prints can continue directly. No register writes are
required. An immediate repeat forces disarmed steps until a distinct
snapshot can be tested. A retrap during an armed step disables the shortcut
for the rest of that run. The timing line includes the number of RF continues.
Compare the mean and check for missing or repeated numbered messages,
then interrupt and resume. Direct capture can slow a busy VM and drop output if
WinDbg is busy. It yields to data watchpoints. An unsupported entry or
rejected breakpoint leaves the ring reader available. If the stub rejects
live insertion, the next normal Run retries. Unexpected traps stay visible
in WinDbg. The probe does not patch the IDT or change debugger flags.
It cannot recover filtered messages, calls skipped by a driver, or user
messages sent only to another debugger. It cannot satisfy a guest bootloader
waiting for a serial debugger. Live OS and VirtualBox testing is pending.

#### Windows 7 SP1 x86 user DbgPrint experiment

Use this only on a test VM. The Windows 7 x86 path observed in ntdll builds
an ANSI DBG_PRINTEXCEPTION_C record when the shared debugger flags are 01.
The EXDI server can observe the formatted string just before the exception
is raised. It leaves the exception and debugger flags alone. No guest driver or additional
transport is involved. It can display messages from any process using this
site, including sensitive application data.

Rebuild and register both DLLs together and connect normally with the default
buffer output. Discovery runs automatically per VM, both on Run and during
live polling. No script, address or per-port setting is needed. Previously
saved print addresses are ignored.

The server reads the system-call entry from the x86 shared page, verifies
the guest PE32 ntdll image and follows its DbgPrint export into the exception
path. Unreadable pages are retried while the VM runs. A changed system-call
entry, kernel base or decreasing guest uptime invalidates cached addresses.
An unrecognized layout leaves capture inactive.

Look for `User DbgPrint armed` in the EXDI server log and the application's
original text in WinDbg. These messages bypass
the kernel ring and may be absent from `!dbgprint`. Messages emitted before
discovery finishes cannot be replayed. If the stub rejects live breakpoint
insertion, the server retries on the next normal Run.

This is specific to the observed build 7601 x86 code pattern. It requires
a working VirtualBox Z1 execute breakpoint and instruction step. Each hit
pauses the VM, validates the instruction and stack record, forwards up to
511 message bytes and steps the push before continuing. A busy proxy can
drop a message, reported in the server log. An external interrupt may arrive before the push executes.
For CPU 0, the server checks the saved user frame, flags, unchanged registers
and the interrupt vector against the current IDT. A verified interrupt logs
`User DbgPrint: verified interrupt entry during push` and continues at the
guest handler. Windows returns to the push with RF set. A second interrupted
step before a successful push, an unverified stop or a manual break returns
control to WinDbg. A rejected Z1 while stopped disables capture
for that address until rediscovery after a reboot or a new session.
The probe stays inactive while EXDI data watchpoints are armed. This does
not capture every OutputDebugString implementation, stdout or application
log file. Live VirtualBox verification is pending.

#### x86 data breakpoints (experimental)

Rebuild and register the server and proxy together. This version uses shared channel v17. The server advertises up to four naturally aligned virtual-address watchpoints of 1, 2 or 4 bytes. It sends GDB Z2 for writes and Z4 for reads or writes. VirtualBox can reject requests if its hardware slots are occupied. Pure read, data comparison, partial address masks, pass counts, I/O and physical addresses are unsupported. Add, disable, enable or remove watchpoints while stopped. The server attempts removal on disconnect.

Classic WinDbg can set a data breakpoint by writing DR0–DR3, DR6 and DR7 through either x86 context interface. These registers now describe the debugger's virtual watchpoints. They do not expose or modify the guest OS's own debug registers. Identical requests through the context and breakpoint APIs share one hardware slot. If the stub reports a generic trap, ExdiVBox sets the corresponding DR6 bit only when one hardware watchpoint is active. Use a single watchpoint for diagnostics.

WinDbg receives the x86 single-step exception code (0x80000004) for a data breakpoint with the stopped PC. The proxy waits for break status before announcing the hit. A generic VirtualBox trap is marked as a possible hit. The server log includes EIP, EAX when available, DR6 and any implicated DR addresses. An ordinary step or manual interrupt clears stale hit bits.

In ACK mode, the client preserves early stop notifications and discards unsolicited console or stale data packets before the command acknowledgement. This keeps register and memory reads aligned after a watchpoint races a live KdPrint read.

After a stop, a malformed or incomplete bulk register reply causes one read retry. If needed, the server requests the PC through the target XML register number, then tries the verified VirtualBox COM session for x86. If no PC is available on a healthy connection, Halt can retry the stopped read. Recovery never sends a second continue or substitutes the previous PC. RSP tracing keeps a separate stop trace even after extensive live polling.

The `bl` list can appear before WinDbg sends the register context. Check the EXDI server log after `g` for `SetContext x86 DR7=` and `SetContext watchpoints armed=1`. An unsupported execution or I/O breakpoint, misaligned range, or rejected packet still produces an error.

Use `bc` with the specific ID shown by `bl` to remove a watchpoint.

#### Optional ReactOS guest module for _WINKD_ builds

1. Copy `guest/kdexdi` into the ReactOS source tree as `drivers/base/kdexdi`. Insert `add_subdirectory(kdexdi)` immediately after `add_subdirectory(kdcom)` in `drivers/base/CMakeLists.txt` inside the WINKD conditional.
2. In the configured ReactOS build directory run `ninja kdexdi`. Install `drivers/base/kdexdi/kdexdi.dll` in the guest's ReactOS System32 directory or rebuild the boot media with this target enabled. Leave kdcom.dll in place.
3. Duplicate the working FreeLoader entry. In the copy replace the serial debug options with `/DEBUG /DEBUGPORT=EXDI` and retain unrelated options. Boot the copy. FreeLoader can still show a debug notice naming EXDI. No COM port or pipe is required. Verify kdexdi.dll is on the boot volume, since a missing custom transport may fall back to kdcom.dll.
4. Use the usual WinDbg -kx command. Check live KdPrint output, then Ctrl+Break and run `lm` and `kb`. Select the original entry to switch back to serial debugging.

The guest module reports no serial debugger and returns immediately for KD packet operations. It relies on ReactOS logging to the circular buffer before checking debugger presence. Drivers checking DbgPrint's return value may still report failure. Interactive KD prompts, KD-only break-ins and serial commands are unavailable in that entry. EXDI run control and the external bug-check monitor remain independent. This module is for ReactOS only.

### Early boot on x86

If VirtualBox replies with `error: Invalid CPU mode` during initial negotiation, ExdiVBox retries that connection at 50 ms intervals for up to 100 retries, with a five-second retry window. Automatic launches use a ten-second retry window with 100 ms intervals, also covering TCP connection failures and disconnects before the first negotiation byte. The server rejects a mismatched TCP owner. It never retries an established session or replays a run, step or write.

To stay paused at the first accepted stop for this launch, use

```bat
windbg.exe -b -kx "exdi:clsid={A8DBEF92-8F0A-4A29-87F6-FFAA88A8C821},Kd=Ioctl"
```

The proxy also defers to `-d` and the engine's initial break options. This preserves an attach stop. It does not create KD module-load events after reboot or provide access to unsupported CPU modes. If the kernel is still initializing, its symbols and module list may be unavailable.

### Automatic resume in classic WinDbg

Version 0.3.64 keeps the initial EXDI stop visible to WinDbg for kernel discovery. Use the normal launcher or start a fresh WinDbg process directly:

```bat
windbg.exe -kx "exdi:clsid={A8DBEF92-8F0A-4A29-87F6-FFAA88A8C821},Kd=Ioctl"
```

Automatic resume is enabled by default for this command line. Close WinDbg before replacing the proxy DLL. To disable the feature, run `configure.cmd --auto-resume 0` elevated. To re-enable it, run `configure.cmd --auto-resume 1`. The switch changes only `EXDIVBOX_AUTO_RESUME` (REG_SZ) in the machine settings. Restart WinDbg after changing it. Remove any `-c "g"` from the shortcut to test the proxy. Existing `-c`, `-cf` and `-cfr` commands take precedence.

The proxy starts one worker after its generated class factory succeeds in windbg.exe. It requires the ExdiVBox CLSID in the direct -kx argument. Attaching through the GUI after launching WinDbg, other debuggers, the surrogate and the probe utilities retain manual control. No DbgEng import library is required. Rebuild and register both DLLs together.

**Experimental event handling in 0.3.64.** VirtualBox still halts on GDB attach. The server reports that halt so WinDbg can request VDKG and read the kernel. After VDKG succeeds, the proxy can return DEBUG_STATUS_GO from the first matching kernel image event while WinDbg processes it. This lets the engine issue Run before displaying a prompt. The proxy arms KdPrint collection before returning, including when no stopped inspection occurs. The event must match the validated x86 kernel base and an unused plain attach trap.

If the image event is missed but WinDbg reports a completed break, the proxy checks the server’s validated kernel base and unused attach stop. It requests GO immediately after dispatch, without the two nt memory probes or a stopped KdPrint read. If the callback is missing after successful discovery, the polling fallback checks nt readability for up to 60 seconds. Once the image callback requests continuation, the fallback is disabled so a debugger stop cannot trigger a second continue. Later Ctrl+Break stops stay under manual control. Start a fresh WinDbg process for a new automatic attach.

An optional external observer can create a Windows event named `Local\ExdiVBoxWinDbgReady-<PID>` using the decimal WinDbg process ID. The proxy signals an existing event before requesting GO. This signals readiness only. It does not confirm execution. The observer should not send a second continue.

With registry logging enabled, look for `ExdiVBoxProxy` entries in the existing EXDI log or debugger output. The first status should be halted. Check for `Ioctl VDKG` before `IeXdiServer::Run`. The server logs `Attach resume request:` followed by `kernel image event`, `completed wait` or `polling fallback`. This identifies the proxy request even when the proxy cannot append to the log. An unmarked Run has no recorded proxy request. Confirm actual resume with `IeXdiServer::Run` and running status. Press Ctrl+Break twice with a manual `g` between stops and verify each stays stopped. Repeat with automatic resume disabled to check the initial prompt. The `--run-control` probe checks the server independently and does not test WinDbg callbacks.

After connection, test register display, disassembly, memory reads, and resume/interrupt (for example `r`, `u @eip`, `db @eip L10`, `g`, and Ctrl+Break). Core register writes are available through WinDbg's register editing while the guest is halted; manual memory writes remain halted-only. Single-instruction stepping is experimental. Test `t` on a simple instruction in assembly mode. For example, with the guest halted on `pop ebp`, run:

```text
r
u @eip L2
t
r
u @eip L2
```

For a normal x86 `5d` instruction, expect EIP to increase by one and ESP by four. Look for `DoSingleStep entered`, `Step stop=`, and the new PC. The server waits for a stop and a fresh register snapshot before returning. A stub that rejects stepping receives no automatic continue. If the transport fails, reconnect and inspect the guest before retrying. A single instruction can execute even if its reply is lost. WinDbg `p` on a call may require temporary breakpoint support, which this build lacks.

To explicitly exercise the extended register groups through the COM surrogate, keep the guest halted and run:

```bat
out\x64\Release\ComProbe.exe out\x64\Release\ExdiVBox.dll --extended-context
```

The probe requests both system and SSE groups and prints CR0, CR2–CR4, MXCSR, and XMM0. This verifies the monitor-register path independently of WinDbg commands that may only request the basic context.

To exercise the new register-write path without changing the guest's register values, close WinDbg first so its GDB connection is released, keep the guest halted, and run:

```bat
out\x64\Release\ComProbe.exe out\x64\Release\ExdiVBox.dll --register-write
```

The probe reads the core x86 integer, control, and segment groups, passes the same values back through `IeXdiX86Context::SetContext`, then reads them again and compares the result. Look for `SetContext unchanged=16 changed or unknown=0`. This checks the no-op path only. To check resume in WinDbg, use `g` and Ctrl+Break. A changed register should log `VirtualBox COM setRegister` and a lowercase `p` read with tracing enabled.

For an explicit run/halt callback check, disconnect WinDbg and run
`out\x64\Release\ComProbe.exe out\x64\Release\ExdiVBox.dll --run-control`.
This resumes the guest for one second, interrupts it, and checks that the
surrogate delivers exactly one halted notification matching `GetRunStatus`.
The guest must initially be halted. A spontaneous stop is not yet reported
asynchronously; notification is currently sent after an explicit `Halt`.

Unregister with:

```bat
unregister.cmd x64 Release
```

## Configuration and diagnostics

| Variable | Default | Meaning |
|---|---:|---|
| `EXDIVBOX_ARCH` | `x86` | Guest architecture for the original manual CLSID. Reserved sessions select x86 or x64 independently. |
| `EXDIVBOX_PORT` | `1234` | VirtualBox GDB TCP port |
| `EXDIVBOX_VM` | automatic by PID | VM name or UUID used to attach through the VirtualBox Main COM API |
| `EXDIVBOX_REG_LAYOUT` | guest architecture | Optional RSP register layout override |
| `EXDIVBOX_CACHE` | `0` | Optional halted-memory page cache; leave disabled for initial tests |
| `EXDIVBOX_DEBUG_OUTPUT` | buffer | Registry only. Use buffer, off, or a local named pipe. |
| `EXDIVBOX_AUTO_RESUME` | `1` | Registry only. Resume on initial WinDbg attach. Set to `0` to start halted. |
| `EXDIVBOX_LOG` | unset | Manual diagnostic log path and automatic fallback |
| `EXDIVBOX_RSP_TRACE` | `0` | Enable detailed RSP trace |

When running under `dllhost.exe`, set these values with elevated `configure.cmd` because the surrogate does not inherit the launching process environment. Environment variables override the registry values when the server is loaded in-process.

For an RSP trace from the COM surrogate, enable it in both registry views before starting WinDbg, then close WinDbg and wait for the ExdiVBox surrogate to exit so the next connection reloads the setting:

```bat
reg add "HKLM\SOFTWARE\ExdiVBox" /v EXDIVBOX_RSP_TRACE /t REG_SZ /d 1 /f /reg:64
reg add "HKLM\SOFTWARE\ExdiVBox" /v EXDIVBOX_RSP_TRACE /t REG_SZ /d 1 /f /reg:32
```

If WinDbg displays `16.kd>` with a truncated instruction address, compare the logged EIP with the disassembly address. Check for a VM session PID mismatch. For an existing GDB-enabled VM on port 1234, running `configure.cmd x86 1234` elevated clears a stale VM selection and restores the default log and trace settings. Restart the debugger and surrogate after changing configuration.

On x86, if COM fails and the monitor lacks CS attributes, the server requests `info cpumguest verbose`. It checks the guest instruction pointer against the halted RSP snapshot before using the segment descriptors. This read-only fallback cannot authorize a register write. The log lists pending register changes before attempting COM updates.

The extended context first tries the GDB monitor `info registers`; if that command is unsupported or omits registers, the backend attaches to the already-running VM through the VirtualBox Client COM API, obtains `IConsole::debugger`, and calls `IMachineDebugger::getRegisters` for CPU 0. Optional `EXDIVBOX_VM` is the exact VM name or UUID supplied as the fourth argument to `configure.cmd`; it is stored in the ExdiVBox registry settings so the COM surrogate can use it. Register values are cached until resume. If the COM call fails or particular values are not supplied by the monitor/API, EXDI still returns the basic context and marks unsupported optional groups unavailable.

The log will include RSP commands and replies (including hex-decoded monitor console output) alongside EXDI virtual-memory read addresses and byte previews. Physical/peripheral-memory callbacks are also logged, but remain unsupported and return `EXDI_E_NOTIMPL`. The adapter logs EXDI requests, not WinDbg command names, so an extension command may produce output without generating a new adapter log entry when it uses cached data. These traces can reveal guest register and memory contents; enable them only while diagnosing and treat the resulting log as sensitive. Disable tracing by setting `EXDIVBOX_RSP_TRACE` back to `0` in both views.

If WinDbg fails, send the exact startup dialog and `exdivbox.log`. If it connects but reports an interface or target error, send the log from process startup through the first failed request. `ComProbe` separates class-factory/IID issues from debugger-specific activation behavior.

## Transport baseline

The retained GDB/RSP layer was previously tested against the VirtualBox 6.1.97 r150532 GDB stub. Synthetic tests cover initial asynchronous stop notification, qSupported negotiation, NUL padding, target XML, register ordering, individual segment-register reads, scalar P-packet register writes and error handling, checksum retry, chunked memory reads, and paging helpers. Those transport tests do not validate this new legacy COM ABI or WinDbg integration.


## 0.3.2 legacy IOCTL diagnostics

This build logs every call to the legacy `IeXdiServer::Ioctl` method. The log
contains the input size, output capacity, and up to 32 bytes of input. The
method still returns `EXDI_E_NOTIMPL`: the legacy XP SP1 IDL specifies the
method signature but does not define the WdbgExts IOCTL buffer framing. Do not
assume the operation number is at byte offset zero until the captured bytes
confirm it. Configure `EXDIVBOX_LOG` using `configure.cmd`, launch WinDbg using
the same command that successfully connected in 0.3.1, then inspect
`exdivbox.log` for `Legacy Ioctl called`.

## 0.3.3 failed-memory-read diagnostics

Failed GDB/RSP memory reads now log the exact guest virtual address and byte
length requested, the reply length, and the raw stub reply (for example,
`E1F`). The first 256 failures per server process are recorded in detail;
subsequent failures are suppressed after one notice to keep the log manageable. The
current register-write branch also logs the complete 64-bit legacy EXDI
`ADDRESS_TYPE` before converting it for the x86 guest. It only strips a
`0xffffffff` upper word when bit 31 of the low DWORD is set (a valid
sign-extended 32-bit address); other out-of-range values are rejected rather
than silently truncated. This makes it possible to distinguish a genuinely
low address such as `0x0000000000006067` from a malformed 64-bit address
that would previously have been displayed and sent as `0x6067`.
The `E..` value remains an opaque, stub-specific RSP error response: this build
does not assign it an undocumented meaning or change how reads are handled.
Use this build to identify whether WinDbg's failed probes overlap the known
Server 2003 kernel debugger-data and loaded-module-list addresses.


## 0.3.4 diagnostic note

This build logs entry/completion of the legacy target-info, run-status, x86
context, and virtual-memory methods. It is intended to determine whether WinDbg
6.12 is invoking `ReadVirtualMemory` during startup, whether it is reading the
known Windows kernel metadata addresses, and whether the `0x8665` IOCTL is the
only bootstrap operation. The IOCTL remains deliberately unimplemented.


## 0.3.6 diagnostic corrections

RSP read-failure log entries now carry the actual partial-copy HRESULT rather
than the default success HRESULT used for ordinary informational messages.
The legacy `ReadVirtualMemory` failure path additionally logs both the backend
HRESULT and the HRESULT returned to WinDbg. The IOCTL method clears its output
buffer and reports zero returned bytes; it still returns
`EXDI_E_NOTIMPL`. This is intentional: the captured `0x8665` request does not
establish a documented response structure, and this build does not fabricate
one.


## 0.3.7 EXDI initialization diagnostic experiment

This diagnostic build accepts the legacy `0x8665` IOCTL with `S_OK`, reports
zero returned bytes, and leaves the already-zero-initialized output buffer
untouched. This is an experiment prompted by WinDbg 6.12 reporting that it
cannot mark the version block for EXDI mode, and by a third-party trace that
showed the same request shape accepted with `S_OK`. The third-party output
payload was not captured, so this change does not claim to implement the
undocumented IOCTL payload contract.

The x86 `GetContext` log now includes all six segment selectors (CS, SS, GS,
FS, ES, DS). This allows the FS selector used for the PCR to be inspected even
when WinDbg has not established a current processor/thread context.


## Single-byte writes on VirtualBox

For a stopped x86 guest, if VirtualBox explicitly rejects a single kernel byte write with `E81`, ExdiVBox retries that byte via the VirtualBox monitor's `eb` command over the same GDB connection. It reports success only after a fresh read returns the requested byte. Other errors, timeouts, partial transfers and multi-byte writes do not trigger this retry. The byte-write fallback itself makes no unsolicited writes.

## 0.3.8 WriteVirtualMemory and PCR diagnostics

This version implements the legacy `WriteVirtualMemory` method over the GDB
Remote Serial Protocol `M` packet. Writes are chunked according to the target's
negotiated packet size, limited to 16 MiB per EXDI request, and invalidate the
optional page cache. The adapter supports resume/interrupt but still restricts
register and memory access to halted state. The new log entries show
the write address/count/width, completion status, or backend failure. It also
logs the `target.xml` register names/widths and values returned in the initial
`g` packet to help investigate FS/PCR selector resolution.

The experimental `0x8665` IOCTL remains separate from the `VDKG` request used
by `Kd=Ioctl`; its undocumented response is unchanged. The `VDKG` handler
returns the validated x86 version block to legacy dbgeng.

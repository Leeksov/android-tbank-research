# 03 · Native checks

All checks below are in T-Bank 8.9.1 `libi.so`. Flags are `(isImportant, isNotUnderTest)`. The process is
killed only by `(1, 1)` on a failed result ([05](05-reaction-policy.md)).

## Vector A: Frida and code patching (always on)

`sub_167A2C` runs the four functions every 30 s, collects their 24-byte result records and sends them in
one `CoreLogger.logData` batch.

Record layout:
- `+0` u8 isImportant;
- `+1` u8 isNotUnderTest;
- `+8` buffer pointer;
- `+16` buffer length.

| Function | Detects | ID | Flags | After reporting |
|---|---|---|---|---|
| `sub_14F7B0` | `rwxp` mappings belonging to `bionic/libc`. `/proc/self/maps` is read one byte per raw `read` syscall | 22 | (1,0) | — |
| `sub_152738` | thread names `gum-js-loop` or `gmain` in `/proc/self/task/*/status` | 17 | **(1,1)** | thread spins in `b .` |
| | only `pool-frida` | 40 | (0,0) | — |
| `sub_158E7C` | `linjector` in `/proc/self/fd` link targets | 18 | **(1,1)** | `brk #1` (SIGTRAP) |
| | `.*IOserver/0x[a-f0-9]+-[0-9]+$` | 41 | (0,0) | — |
| `sub_15B02C` | `frida` in executable mappings (except `com.samsung.accessory.friday`) | 16 | **(1,1)** | `abort()` |
| | `.*IOserver/[a-f0-9-]+-[0-9]+\.so$` | 39 | (0,0) | — |

`(1,1)` records go through `std::async` into `CoreLogger.logData`. The thread waits up to 6 s for delivery
and then terminates as listed.

## Vector B: emulator and frida-server (`exec2(true)` only)

`sub_16B89C` runs the three functions every 30 s once `exec2(true)` was called. Each function reports by
itself through `logOnEventData`.

| Function | Detects | ID | Flags |
|---|---|---|---|
| `sub_15D8C0` | `qemu.sf.fake_camera`, `vendor.qemu.sf.fake_camera` set | 31 | (0,0) |
| `sub_15EC40` | NDK Camera2 anomalies: camera list, `INFO_SUPPORTED_HARDWARE_LEVEL`, `LENS_FACING`, logical multi-camera | 35 | (0,0) |
| `sub_161728` | frida-server on `127.0.0.1:27042` (below) | 14 | (1,0) |

### frida-server probe (`sub_161728`)

```mermaid
sequenceDiagram
    participant C as libi.so
    participant S as 127.0.0.1:27042
    C->>S: TCP connect (probe)
    alt port closed
        C-->>C: isSuccess = 1
    else port open
        C->>S: GET /ws HTTP/1.1 · Upgrade: websocket · User-Agent: Frida/16.1.3
        S-->>C: any reply (status not checked)
        C->>S: WS frame: HostSession16.Ping(30) + HostSession16.EnumerateProcesses({})
        S-->>C: METHOD_RETURN
        Note over C: bytes [25..35] == "a(usa{sv})" → detected
        opt not detected
            C->>S: WS frame: HostSession17.EnumerateProcesses({"scope":"full"})
        end
        C->>S: new socket: "x" + "AUTH\r\n" (legacy D-Bus SASL)
        S-->>C: "REJECT…" → detected
    end
```

- **Blobs.** The three blobs at `0x60575`, `0x603CA` and `0x604CC` are plain client WebSocket frames:
  the HTTP upgrade request, then masked binary frames (RFC 6455) whose masking keys are in the frame
  headers. Decoded messages: [`data/frida_probe/dbus_messages.txt`](../data/frida_probe/dbus_messages.txt).
- **Detection.** `a(usa{sv})` is the reply signature of `HostSession.enumerate_processes`.
- **Polling.** Every `recvfrom` uses `MSG_DONTWAIT` and up to 10 × 100 ms of polling.
- **Legacy bug.** The legacy branch sends the string `"x00"` truncated to one byte (`x`) where a NUL byte
  was intended.

## ART scanner: LSPosed / Xposed (`exec5(true)` + foreground)

`sub_16CFE0`, period 30 s, runs only while `exec6` reports the app in the foreground.

```mermaid
flowchart TD
    A["dl_iterate_phdr + sub_170C54<br/>first *.so defining the symbol (libart)"] --> B["resolve JNIEnvExt::NewLocalRef / DeleteLocalRef,<br/>JavaVMExt::VisitRoots, SweepJniWeakGlobals,<br/>Runtime::instance_ / SweepSystemWeaks"]
    B --> C["StrongRootVisitor → VisitRoots<br/>WeakRootVisitor → SweepJniWeakGlobals"]
    C --> D["ClassLoadersChecker::OnRef(obj)"]
    D --> E{"IsInstanceOf<br/>BaseDexClassLoader?"}
    E -- yes --> F["findLoadedClass(target)"]
    F --> G{"pass 1: LSPHooker_<br/>pass 2: de/robv/android/xposed/XposedBridge"}
    G -- found --> H["report id 42, flags (1,1)<br/>wait ≤ 6 s → forced SIGSEGV"]
    G -- not found --> I["report id 42 success, flags (1,0)"]
```

- **Symbol resolution.** `sub_170C54` is a general ELF symbol resolver: `.so` suffix filter, `PT_DYNAMIC`,
  `DT_GNU_HASH` / `DT_HASH`, GLOBAL/WEAK with `st_shndx != 0`. Mode 8 stops at the first match. The
  `/system/`, `/vendor/`, `/oem/` prefixes only switch between hash and linear lookup in other modes.
- **Visitors.** The visitor classes keep their RTTI: `17StrongRootVisitor`, `15WeakRootVisitor`,
  `19ClassLoadersChecker`.
- **Why weak globals.** ART registers every class loader as a JNI weak global, so the walk also reaches
  in-memory loaders created by LSPlant. `LSPHooker_` is LSPlant's default stub class name.
- **Report.** The payload does not say which marker matched.
- T-Business sends this result with `(1,0)`, so there it is report-only. The scanner is disabled in T-Invest
  and T-Business anyway (`exec5(false)`).

## KernelSU (`exec7(true)` thread, `exec8`)

`sub_176804` / `exec8`:
- fork a child, which calls `syscall(__NR_reboot, 0xDEADBEEF, 0xCAFEBABE, 0, &fd)`, the KernelSU driver
  install magic;
- read the version and flags (LKM / non-LKM, late or early load, PR or release build, manager context,
  max features, safe mode);
- send the result to the parent through a pipe.

ID 47, flags (0,0): report only.

## Integrity thread (`sub_185594`)

Started by `Executor.exec(id)` at most once per 4 s. All file access uses raw syscalls.

| Check | Failure | ID | Flags | Native action |
|---|---|---|---|---|
| APK path: a `/proc/self/maps` line whose path contains the process name (from `/proc/self/cmdline`) and whose basename contains `base.apk` | not found (e.g. a `pkg:suffix` process) | 19 | (1,1) | `exit(-1)` |
| APK Signing Block v2 parse | exception | 19 | (1,1) | `exit(-1)` |
| signing certificate SHA-256 ∈ allow-list of 16 ([data](../data/integrity/signature_allowlist.txt)) | mismatch (`HASH MISMATCH`) | 19 | (1,1) | `exit(-1)` |
| CRC32 of each `classes*.dex` (ZIP central directory via miniz) ∈ `assets/default_config_bin.json` ([data](../data/integrity/default_config_bin.md)) | mismatch (`CHECKSUMS ARE INCORRECT`) | 21 | (1,1) | `exit(-1)` |
| `/system/framework/XposedBridge.jar` exists | present | 26 | (1,1) | forced SIGSEGV |
| `TracerPid` in `/proc/self/status` | ≠ 0 | 20 | (1,0) | — |
| ZIP read errors | — | 21 | (1,0) | — |

Before every native exit the record is handed to `std::async` → `CoreLogger.logData`. The thread waits up to
6 s, sets a cancel flag, sleeps 100 ms and exits.

- **Dex CRC.** The CRC values are read from the ZIP central directory, not recomputed over the data.
- **Allow-list.** It is shared by the T-app family. T-Bank and T-Business are signed with `5df281c2…`
  (`CN=TCSBank.Ru`), T-Invest with `7e1e428b…` (`CN=tinkoff`).

## Forced crashes

Two paths end in `BL _Unwind_Resume` (`sub_251E1C`) with a near-null argument after the report has been
delivered:
- the ART scanner after detection (id 42);
- the integrity thread when `XposedBridge.jar` exists (id 26).

The result is a SIGSEGV, which the handler from `JNI_OnLoad` converts into `_exit(1)` ([05](05-reaction-policy.md)).

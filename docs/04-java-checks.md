# 04 · Java checks (T-Bank)

The orchestrator is `rs0.g` (`classes.dex`). jadx cannot decompile `run()`, `e()` or `f()`; they were
reconstructed from `dexdump` with the decrypted string table (`tools/dex/dex_method_summary.py`,
`tools/dex/dexdump_annot.py`).

## `rs0.g.run()`

```mermaid
flowchart TD
    S([loop]) --> Q["flush report queues<br/>(3 queues, 30 s timeout)"]
    Q --> D{"24 h since<br/>last reset?"}
    D -- yes --> R["clear dedup maps, new SecureRandom salt<br/>emulator detector kx40.b3(ctx, 8)"]
    D -- no --> C28
    R --> C28["id 28 · root (RootBeer-like)"]
    C28 --> C38["id 38 · TWRP / magisk → anonymous rwxp"]
    C38 --> C27["id 27 · Xposed module APKs in /proc/self/maps"]
    C27 --> T{"izj.d.a<br/>(mband_155413)"}
    T -- true --> U["exec2(true)<br/>a 30 · b 34 · d 36 · c 37 · g 44 · e 0"]
    T -- false --> V
    U --> V["exec5(izj.d.b) · exec7(izj.d.c)"]
    V --> F{"izj.d.c<br/>(mc_29002)"}
    F -- true --> W["f() · id 46 root via su"]
    F -- false --> Z
    W --> Z["sleep 30 s"]
    Z --> S
```

An exception anywhere in the toggle block skips the rest of that block, including the sleep.

## Checks

| ID | Method | What | Toggle |
|---|---|---|---|
| 28 | `run` → `ct0.j` | `su`/`magisk`/`busybox` in 32 PATH directories; Magisk files (`/sbin/.magisk`, `/data/adb/magisk.db`, `/cache/magisk.log`, `/init.magisk.rc`, …); `which su`; `ro.build.type` userdebug/eng; `service.adb.root`; `ro.build.fingerprint`; rw mounts of system partitions; TWRP directories; 27 SuperSU paths | — |
| 38 | `run` → `at0.n` | if `/storage/emulated[/0]/TWRP` or a `magisk` file in 32 directories exists: anonymous `rwxp 00000000 00:00 0` mappings in `/proc/self/maps` | — |
| 27 | `run` | package names extracted from `/data/app/…/<pkg>-…` paths in `/proc/self/maps` ∩ 115 Xposed/LSPosed modules ([list](../data/xposed_modules.txt)) | — |
| 30 | `a` | `SystemProperties.get("qemu.sf.fake_camera")` via reflection | `mband_155413` |
| 34 | `b` | Camera2: hardware level, lens facing, physical camera ids | `mband_155413` |
| 36 | `d` | USB devices (vendor id, class, names containing `cam`) | `mband_155413` |
| 37 | `c` | USB accessories | `mband_155413` |
| 44 | `g` | Key Attestation ([07](07-key-attestation.md)), once per process | `mband_155413` |
| 0 | `e` | frida-server: `SocketChannel("localhost")` or `Socket("127.0.0.1")`, chosen at random, port 27042, 100 ms timeout; same WebSocket/D-Bus exchange as the native probe; no legacy AUTH branch | `mband_155413` |
| 46 | `f` | `Runtime.exec("su")`, then `[ -e "<path>" ] && echo Y \|\| echo N` for `SU_PATHS`, `DAEMON_PATHS` (ksud, magiskd, apd), `KSU_PATHS`, `MODULE_PATHS` (tricky_store, device_faker, sui, hybrid-mount, …) | `mc_29002` |

Notes:
- **`f()` only works on an already rooted device.** On a device without `su`, `exec("su")` throws and the
  result is "not found". Paths are tested only when root access is granted.
- **Emulator detector copies.** Besides `rs0.g`, an emulator detector is inlined together with its
  reporting code at about ten call sites in other app classes (R8 packages `kx40`, `sdg`, `zw40`, `ykb0`,
  `vs0`, `tdh`, `kv50`, `eln`, `a3k`). It checks:
  - QEMU, Genymotion and VirtualBox files, pipes and properties;
  - `Build.*` substrings;
  - known emulator IMEI, IMSI and phone numbers;
  - the 1600×900 screen size;
  - intel/amd in `/proc/cpuinfo`.

  These copies run only when MIAF is enabled.
- **T-Pay.** The T-Pay flow `y870.a.n` runs `su -e echo` and calls `Executor.exec8()`.

## Which Java checks can kill

The `CoreLogger` decision is inlined into each check with constant flags ([05](05-reaction-policy.md)).

| ID | Flags | Kill condition |
|---|---|---|
| 27 | (1,1) | first detection of a listed module |
| 28 | (0,1) | the result changed since the previous iteration (within the 24 h dedup window) |
| 38 | (0,1) | the result changed since the previous iteration |
| 30, 34, 36, 37, 44, 0, 46 | — | never |

The consequence for 28 and 38: a device that was already rooted when the app started produces a stable
result and is not killed by these two checks.

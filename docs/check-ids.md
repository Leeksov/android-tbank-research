# Check IDs

T-Bank 8.9.1. Flags = `(isImportant, isNotUnderTest)`. "Gate": what must be enabled for the check to run
(see [06](06-configuration.md)); every check additionally requires MIAF itself to be enabled.

| ID | Source | Check | Gate | Flags | Reaction |
|---|---|---|---|---|---|
| 0 | Java `rs0.g.e` | frida-server on :27042 (WebSocket/D-Bus) | `mband_155413` | const, no kill | report |
| 14 | native `sub_161728` | frida-server on :27042 (WebSocket/D-Bus, legacy AUTH) | `mband_155413` | (1,0) | report |
| 16 | native `sub_15B02C` | `frida` in executable mappings | — | (1,1) | **kill** + `abort()` |
| 17 | native `sub_152738` | threads `gum-js-loop` / `gmain` | — | (1,1) | **kill** (native thread spins) |
| 18 | native `sub_158E7C` | `linjector` in `/proc/self/fd` | — | (1,1) | **kill** + `brk #1` |
| 19 | native `sub_185594` | APK path / signing block / certificate allow-list | — | (1,1) | **kill** + `exit(-1)` |
| 20 | native `sub_185594` | `TracerPid` ≠ 0 | — | (1,0) | report |
| 21 | native `sub_185594` | dex CRC ∉ `default_config_bin.json` | — | (1,1) | **kill** + `exit(-1)` |
| 21 | native `sub_185594` | ZIP read errors | — | (1,0) | report |
| 22 | native `sub_14F7B0` | `rwxp` mapping of `bionic/libc` | — | (1,0) | report |
| 26 | native `sub_185594` | `/system/framework/XposedBridge.jar` | — | (1,1) | **kill** + SIGSEGV |
| 27 | Java `rs0.g.run` | Xposed/LSPosed module APK in `/proc/self/maps` (115 packages) | — | (1,1) | **kill** on first detection |
| 28 | Java `rs0.g.run` | root (binaries, Magisk files, props, mounts, SuperSU) | — | (0,1) | **kill** if result changed |
| 30 | Java `rs0.g.a` | `qemu.sf.fake_camera` property | `mband_155413` | const, no kill | report |
| 31 | native `sub_15D8C0` / `exec3` | fake camera properties | `mband_155413` | (0,0) | report |
| 32 | metadata | SDK version | — | — | — |
| 33 | metadata | device JSON | — | — | — |
| 34 | Java `rs0.g.b` | Camera2 characteristics | `mband_155413` | const, no kill | report |
| 35 | native `sub_15EC40` / `exec4` | NDK Camera2 characteristics | `mband_155413` | (0,0) | report |
| 36 | Java `rs0.g.d` | USB devices | `mband_155413` | const, no kill | report |
| 37 | Java `rs0.g.c` | USB accessories | `mband_155413` | const, no kill | report |
| 38 | Java `rs0.g.run` | TWRP/magisk → anonymous `rwxp` mappings | — | (0,1) | **kill** if result changed |
| 39 | native `sub_15B02C` | `IOserver/….so` mapping | — | (0,0) | report |
| 40 | native `sub_152738` | thread `pool-frida` only | — | (0,0) | report |
| 41 | native `sub_158E7C` | `IOserver/0x…` fd | — | (0,0) | report |
| 42 | native `sub_16CFE0` | `LSPHooker_` / `XposedBridge` in any class loader (ART root walk) | `mc_21971` + foreground | (1,1) | **kill** + SIGSEGV |
| 44 | Java `rs0.g.g` | Key Attestation verdict | `mband_155413` | const, no kill | report + T-Pay wipe |
| 46 | Java `rs0.g.f` | root paths via `su` | `mc_29002` | const, no kill | report |
| 47 | native `sub_176804` / `exec8` | KernelSU driver | `mc_29002` (thread) / T-Pay flow (`exec8`) | (0,0) | report |

On top of these, the Java emulator detector runs daily from `rs0.g` and at the inlined call sites
([04](04-java-checks.md)); its results are report-only.

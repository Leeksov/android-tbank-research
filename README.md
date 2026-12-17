# T-Bank Android RASP (MIAF) Research

Static reverse engineering of **MIAF**, T-Bank's in-house runtime application self-protection SDK
(`com.t.core.miaf`, Java module `rasp-sdk`, native module `rasp-ndk` → `libi.so`), as shipped in three
T-Bank Android apps:

| App | Package | Version |
|---|---|---|
| T-Bank | `com.idamob.tinkoff.android` | 8.9.1 (13626) |
| T-Invest | `ru.tinkoff.investing` | 7.19.0 (3035869) |
| T-Business | `ru.tinkoff.sme` | 3.39 (9652) |

Hashes: [`data/samples.md`](data/samples.md). All results are static (IDA 9.5 + Hex-Rays, Unicorn,
capstone, jadx, dexdump). Nothing here was confirmed on a device.

> Analysis only. No APKs, native libraries, IDA databases or full decompilation dumps are included,
> and no bypass is provided.

Out of scope: DexProtector. It is present, but only around the NSPK Mir HCE SDK in T-Bank
(`libprotector.ydsb.so`) and around the whole **Pay to phone** app (`ru.tinkoff.posterminal`), which does
not use MIAF.

## Key findings

- **One master switch.** In T-Bank, MIAF (including `System.loadLibrary("i")`) starts only when the
  remote integer toggle `mbank/preAuthorization/android/mband_197899_miaf_remote` is `2`, live or cached.
  A crash or ANR on the previous run clears the cache. T-Invest and T-Business start MIAF unconditionally.
- **Obfuscation is OLLVM-style.**
  - Bogus control flow: 674 opaque globals `x.N`/`y.N`, exported in `.dynsym`.
  - Control-flow flattening in 14 functions; instruction substitution.
  - Two XOR string layers: a 611-entry `id → string` table served to Java through `Executor.exec(long)`,
    and 187 lazily decrypted native strings.
  - Raw `svc` syscalls and manual ELF symbol resolution.

  All of it was removed or decoded; see [docs/02](docs/02-obfuscation.md) and [docs/10](docs/10-cff-unflattener.md).
- **Checks run in four places.**
  - Native thread pools started from `init_array`.
  - A native integrity thread.
  - A Java loop (`rs0.g`).
  - Copies of the emulator detector inlined at about ten call sites across the app.
- **The process is killed only for:**
  - Frida: thread names, `linjector` fd, `frida` in executable mappings;
  - LSPosed/Xposed: ART root walk, module APKs in `/proc/self/maps`, `XposedBridge.jar`;
  - APK signature or dex CRC mismatch;
  - root/TWRP, but only when the result *changes* between iterations.

  Emulator, camera, USB, KernelSU, frida-server port, TracerPid and Key Attestation results are report-only.
- **Kill is layered.** Java sends the report (waits ≤ 6 s) and kills itself with a randomized method and
  delay. The native side independently terminates with `abort`, `brk`, a forced SIGSEGV or `exit(-1)`.
  A custom handler turns every SIGSEGV/SIGABRT/SIGFPE/SIGILL/SIGBUS into a silent `_exit(1)`.
- **LSPosed detection walks ART internals.**
  - Resolves unexported `JavaVMExt::VisitRoots` / `SweepJniWeakGlobals` from `libart.so`.
  - Enumerates every JNI strong and weak global, which includes every registered class loader, even hidden
    in-memory ones.
  - Calls `findLoadedClass("LSPHooker_")` on each loader.
- **frida-server probe speaks the Frida protocol.** It sends a WebSocket upgrade to `127.0.0.1:27042` and
  D-Bus calls `re.frida.HostSession16/17.EnumerateProcesses`. A reply with signature `a(usa{sv})` means
  frida-server is running.
- **Key Attestation is weak.**
  - The challenge is the local `currentTimeMillis()`.
  - The revocation list is bundled in the APK.
  - Only a text verdict reaches the server, so the server cannot re-verify anything.
  - A failure wipes T-Pay data but does not kill the process.
- **Telemetry.** TLV records (including device IDs and, if available, location) are encrypted with ECDH
  P-256 + HKDF-SHA256 + AES-CFB8 and posted to `https://tmiaf.ru/miaf/api/v1/miaf-metrics`.

## Architecture

```mermaid
flowchart LR
    subgraph Java["Java · com.t.core.miaf.sdk (rasp-sdk)"]
        T["Remote toggles<br/>CoreFeatures / CoreMiaf"] --> O["rs0.g.run()<br/>30 s loop"]
        O --> JC["Java checks<br/>27 28 38 · 30 34 36 37 44 0 46"]
        L["MiafAppLifecycleObserver<br/>onStart / onStop"]
        CL["CoreLogger<br/>logData / logOnEventData"]
        JC --> CL
    end
    subgraph Native["Native · libi.so (rasp-ndk)"]
        I["init_array ctor<br/>sub_14F0F4"] --> VA["Vector A loop<br/>Frida / rwx libc"]
        I --> VB["Vector B loop<br/>camera / frida-server"]
        I --> ART["ART scanner<br/>LSPosed / Xposed"]
        I --> KSU["KernelSU thread"]
        EX["Executor.exec(id)"] --> INT["Integrity thread<br/>signature / dex CRC / TracerPid"]
        SIG["Signal handler<br/>_exit(1)"]
    end
    O -- "exec2 / exec5 / exec7" --> Native
    L -- "exec6" --> Native
    VA & VB & ART & KSU & INT -- "JNI CoreLoggerParams" --> CL
    CL --> R["Reaction<br/>report · T-Pay wipe · kill"]
    R --> S[("tmiaf.ru")]
```

## Documentation

| # | Document | Contents |
|---|---|---|
| 01 | [Architecture](docs/01-architecture.md) | components, JNI surface, threads, start-up |
| 02 | [Obfuscation](docs/02-obfuscation.md) | BCF, CFF, string layers, syscalls |
| 03 | [Native checks](docs/03-native-checks.md) | Frida, rwx, camera, frida-server, ART scanner, KernelSU, integrity |
| 04 | [Java checks](docs/04-java-checks.md) | `rs0.g` loop, root, Xposed modules, USB, camera |
| 05 | [Reaction policy](docs/05-reaction-policy.md) | kill decision, kill methods, signal handler |
| 06 | [Configuration](docs/06-configuration.md) | remote toggles, crash-loop guard |
| 07 | [Key Attestation](docs/07-key-attestation.md) | key generation, chain checks, weaknesses |
| 08 | [Telemetry](docs/08-telemetry.md) | record format, encryption, endpoint |
| 09 | [App comparison](docs/09-app-comparison.md) | T-Bank vs T-Invest vs T-Business, address map |
| 10 | [CFF unflattener](docs/10-cff-unflattener.md) | tool design and verification |
| — | [Check IDs](docs/check-ids.md) | every check ID with source, flags and reaction |

## Repository layout

```
docs/            write-ups (start with 01)
data/
  samples.md                 APK and libi.so hashes
  strings/                   decrypted string tables (Java id table, native strings) for all three apps
  integrity/                 signature allow-list, decoded default_config_bin.json
  frida_probe/               decoded D-Bus messages of the frida-server probe
  xposed_modules.txt         115 Xposed/LSPosed module packages searched in /proc/self/maps
tools/
  miaf_strings.py            dump the Executor.exec id → string table (Unicorn, runs init_array)
  miaf_native_strings.py     decrypt the lazy native string structs
  ollvm_unflatten_v2.py      AArch64 OLLVM CFF unflattener
  verify_unfl.py             differential verifier (original vs patched, Unicorn)
  run_unfl.sh, verify_all.sh drivers for the 14 CFF functions of T-Bank 8.9.1
  cmp_dec.py, reach.py       pseudocode / reachability comparison
  obf_stats.py               syscall and opaque-global statistics
  ws_decode.py, dbus_parse.py  decode the frida-server probe frames
  ida/                       IDAPython: BCF removal, headless batch decompilation
  dex/                       jadx post-processing and dexdump annotation with decrypted strings
```

## Reproducing

Requirements: Python 3.9+ with `lief`, `capstone`, `unicorn`; IDA Pro 9.x with Hex-Rays for the `ida/`
scripts; Android build-tools (`dexdump`) and jadx for `dex/`.

```sh
# string tables
python3 tools/miaf_strings.py        path/to/libi.so > strings.json
python3 tools/miaf_native_strings.py path/to/libi.so > native_strings.json

# CFF unflattening + verification (T-Bank 8.9.1 libi.so)
LIBI=path/to/libi.so tools/run_unfl.sh libi_unfl.so unfl.log
LIBI=path/to/libi.so tools/verify_all.sh libi_unfl.so verify/

# decompile with IDA (CAVES = trampoline count written next to the output)
CAVES=$(cat libi_unfl.so.caves) DEC_OUT=dec DEC_LIST=17bc58,161728 idat -A -S tools/ida/ida_batch_dec.py libi_unfl.so

# replace Executor.exec(id) calls in jadx output with the decrypted strings
python3 tools/dex/jadx_inline_exec.py data/strings/miaf_strings_tbank_app.json jadx/sources jadx_inlined/
```

The unflattened library is for static analysis only: trampolines are written into `.eh_frame`.

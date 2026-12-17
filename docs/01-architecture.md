# 01 · Architecture

Addresses refer to T-Bank 8.9.1 `libi.so` (arm64-v8a) unless stated otherwise. The same functions in
T-Invest and T-Business are mapped in [09](09-app-comparison.md).

## Components

| Layer | Identifier | Role |
|---|---|---|
| Java SDK | `com.t.core.miaf.sdk` (Kotlin module `rasp-sdk`) | orchestration, Java-side checks, reaction, transport |
| JNI bridge | `com.t.core.miaf.ndk.Executor` (module `rasp-ndk`) | string table, native check triggers, mode flags |
| Native | `libi.so` | native checks, integrity, signal handler |
| Logging bridge | `com.t.core.miaf.sdk.log.CoreLogger`, `CoreLoggerParams` | native → Java result channel (not obfuscated) |
| App glue (T-Bank) | `rs0.g`, `izj.d`, `eak.*`, `sdg.*`, `pk7.p`, `q6e.a` (R8 names) | toggles, start-up, Java check loop |

The library is loaded by a static initializer: `qs0.a.<clinit>` in T-Bank, `y0p0.<clinit>` in T-Invest,
`mh4.<clinit>` in T-Business.

## JNI surface

| Native | Signature | Effect |
|---|---|---|
| `JNI_OnLoad` | — | stores `JavaVM*`, caches `CoreLogger` / `CoreLoggerParams` global refs, installs the signal handler |
| `exec` | `(J)Ljava/lang/String;` | looks up the decrypted string for an id ([02](02-obfuscation.md)); at most once per 4 s also spawns the integrity thread |
| `exec2` | `(Z)V` | `word_285030` = 1/2: enable or disable the vector-B loop |
| `exec5` | `(Z)V` | `word_285034` = 1/2: enable or stop the ART scanner |
| `exec6` | `(Z)V` | `word_285036` = 1/2: app in foreground (from `MiafAppLifecycleObserver.onStart/onStop`) |
| `exec7` | `(Z)V` | `word_285032` = 1/2: enable or disable the KernelSU thread |
| `exec3` | `()V` | one-shot fake-camera property check (id 31); never called from Java in any of the three apps |
| `exec4` | `()V` | one-shot Camera2 check (id 35); never called from Java |
| `exec8` | `()V` | one-shot KernelSU check (id 47); called from the T-Pay flow `y870.a.n` |

Mode flags are tri-state: `0` = not set yet (threads poll every 50 ms), `1` = on, `2` = off.

## Threads

```mermaid
sequenceDiagram
    participant Loader as System.loadLibrary("i")
    participant Ctor as init_array sub_14F0F4
    participant VA as Vector A loop sub_167A2C
    participant VB as Vector B loop sub_16B89C
    participant ART as ART scanner sub_16CFE0
    participant KSU as KernelSU sub_176804
    participant Java as rs0.g / Executor
    participant INT as Integrity sub_185594

    Loader->>Ctor: constructors run
    Ctor->>VA: pthread_create (detached)
    Ctor->>VB: pthread_create
    Ctor->>ART: pthread_create
    Ctor->>KSU: pthread_create
    Loader->>Loader: JNI_OnLoad (JavaVM, classes, sigaction)
    Note over VA,KSU: all wait for JavaVM*, then for their mode flag
    loop every 30 s
        VA->>VA: rwx libc, Frida threads / fd / maps
    end
    Java->>VB: exec2(true)
    loop every 30 s while flag = 1
        VB->>VB: fake camera, Camera2, frida-server
    end
    Java->>ART: exec5(flag), exec6(foreground)
    Java->>KSU: exec7(flag)
    Java->>INT: Executor.exec(id) (≤ 1 per 4 s)
    INT->>INT: APK path, signature, dex CRC, TracerPid, XposedBridge.jar
```

| Thread | Entry | Gate | Period |
|---|---|---|---|
| Vector A | `sub_167A2C` | none | 30 s |
| Vector B | `sub_16B89C` | `exec2(true)` | 30 s |
| ART scanner | `sub_16CFE0` | `exec5(true)` and `exec6(true)` | 30 s; `exec5(false)` ends the thread |
| KernelSU | `sub_176804` | `exec7(true)` | — |
| Integrity | `sub_185594` (via `sub_1852C0`) | any `Executor.exec` call | ≤ 1 start per 4 s |

Vector A and vector B are `std::vector<void(*)(Result*)>` filled by the constructor `sub_17B9F8`:
- vector A = `{sub_14F7B0, sub_152738, sub_158E7C, sub_15B02C}`;
- vector B = `{sub_15D8C0, sub_15EC40, sub_161728}`.

Each check runs in its own thread through `std::async`.

## Result channel

Every native result is a little-endian buffer `{u16 checkId, u8 isSuccess, u32 len, payload}`. It reaches
Java as `new CoreLoggerParams(ByteBuffer data, boolean isImportant, boolean isNotUnderTest)` through
`JNIEnv->NewObjectV` (wrapper `sub_93250`). Then one of two methods is called (`sub_93388`):
- `CoreLogger.logOnEventData(params)` for single events;
- `CoreLogger.logData(List, boolean)` for batches.

The two flags decide whether Java kills the process ([05](05-reaction-policy.md)).

Java-side checks build the same buffers. Their `CoreLogger` logic is inlined by the compiler with constant
flags.

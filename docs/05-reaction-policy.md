# 05 · Reaction policy

## Decision

`com.t.core.miaf.sdk.log.CoreLogger` is not obfuscated. The field names of
`CoreLoggerParams(ByteBuffer data, boolean isImportant, boolean isNotUnderTest)` come from its Kotlin
metadata.

```mermaid
flowchart TD
    A["result buffer<br/>{u16 id, u8 isSuccess, …}"] --> B{"entry point"}
    B -- logOnEventData --> C{"isSuccess?"}
    C -- yes --> X([nothing])
    C -- no --> D["encrypt + send"]
    D --> K1{"isImportant && isNotUnderTest"}
    B -- logData --> E["dedup by (id, salted SHA-256 of buffer)"]
    E -- repeat --> X
    E -- new / changed --> F["encrypt + send"]
    F --> K2{"((!isSuccess && isImportant) || changed)<br/>&& isNotUnderTest"}
    K1 -- true --> KILL["kill"]
    K2 -- true --> KILL
    D & F --> CLN{"cleanup = kill ||<br/>(!isSuccess && id ∉ report-only sets)"}
    CLN -- true --> TPAY["tPayCleanUpAction<br/>(wipe T-Pay data)"]
```

- **Report-only sets** (no T-Pay wipe on their own): `{1,10}`, `{21,22,23,0,14}`, `{39,40,41,43}`,
  `{32,33}` (metadata records) and `{30,31,34,35,36,37}` (emulator, camera, USB).
- **`isNotUnderTest = 1`** is only ever set on failure records, so in practice **kill ⇔ flags (1,1)**. The
  two exceptions are Java checks 28 and 38 (`(0,1)`), which kill when their result changes.

The full per-ID table is in [check-ids.md](check-ids.md).

## Kill sequence

```mermaid
sequenceDiagram
    participant Chk as check
    participant J as Java reaction
    participant Srv as tmiaf.ru
    participant N as native thread
    Chk->>J: failure record (1,1)
    par
        J->>Srv: POST encrypted report
    and
        J->>J: tPayCleanUpAction
    end
    J->>J: wait ≤ 6 s
    J->>J: thread: sleep SecureRandom(0–5000 ms)
    J->>J: kill -9 pid / Process.sendSignal(pid, 9) / read missing /data/local/tmp/UUID.bak
    N->>N: after ≤ 6 s: abort / brk #1 / forced SIGSEGV / exit(-1) / spin
```

Java kill variants:
- `Runtime.exec("kill -9 " + pid)`;
- `Process.sendSignal(pid, 9)` (T-Bank) or the hidden `Process.sendSignalQuiet(Os.getpid(), 9)` through
  reflection (T-Invest);
- reading a non-existent `/data/local/tmp/<uuid>.bak`, which throws and crashes the app like an ordinary
  bug.

The variant and the delay are chosen at random.

The native side does not rely on Java ([03](03-native-checks.md)):

| ID | Native action after reporting |
|---|---|
| 16 | `abort()` |
| 17 | infinite loop; the process stays alive unless Java kills it |
| 18 | `brk #1` (SIGTRAP, not caught by the handler) |
| 42, 26 | `_Unwind_Resume` with a near-null argument → SIGSEGV |
| 19, 21 | `exit(-1)` |

## Signal handler (`sub_1851EC`)

`JNI_OnLoad` installs it with `sigaction(SA_SIGINFO, oldact = NULL)` for SIGSEGV, SIGABRT, SIGFPE, SIGILL
and SIGBUS. The body is `write(1, " ", 1); _exit(1)`. It sends no report and does not read `siginfo`.

Consequences:
- **No tombstone.** Native crashes and `abort()` in the process leave no tombstone and do not reach
  previously installed native crash reporters, because the old handler is discarded. ART's own fault
  handlers run first through `libsigchain`, so only real crashes get here.
- **The crash-loop guard does not count MIAF's kills.** `ApplicationExitInfo` records `EXIT_SELF` instead of
  `CRASH_NATIVE`, so the guard in [06](06-configuration.md) ignores MIAF's own `abort` and forced SIGSEGV.
  `brk #1` (id 18) is the exception.

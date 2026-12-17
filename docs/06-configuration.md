# 06 · Configuration (T-Bank)

T-Invest and T-Business have no toggles: MIAF starts in `Application.onCreate` with fixed parameters
([09](09-app-comparison.md)). Everything below applies to T-Bank.

## Remote toggles

| Toggle id | Group · ticket | Type / default | Controls |
|---|---|---|---|
| `mbank/preAuthorization/android/mband_197899_miaf_remote` "miaf remote" | `CoreMiaf` · MBAND-197899 | int / 0 | whether MIAF runs at all |
| `mbank/android/core_miaf/mband_155413_miaf_remote` "miaf unstable remote" | `CoreFeatures` · MBAND-155413 | bool / false | `izj.d.a`: native vector B + Java checks 30 34 36 37 44 0 |
| `mbank/android/core_miaf/mc_21971_check_42_remote` "check 42 remote" | `CoreFeatures` · MC-21971 | bool / false | `izj.d.b`: ART scanner (`exec5`) |
| `mbank/android/core_miaf/mc_29002_check_46_remote` "checks 46 and 47" | `CoreFeatures` · MBAND-197508 | bool / false | `izj.d.c`: KernelSU thread (`exec7`) + Java `f()` (46) |

## Start-up

```mermaid
flowchart TD
    A["app start · sdg.u1"] --> B{"previous exit was<br/>crash / ANR?<br/>(ApplicationExitInfo, Sentry on old Android)"}
    B -- yes --> C["save_data = false<br/>(reset local cache)"]
    B -- no --> D{"save_data?"}
    C --> D
    D -- true --> E["init 'immediately' · pk7.p(15)"]
    D -- false --> F
    E --> F["foreground: fetch miaf remote<br/>retries after 3 s, 30 s, 300 s, 3000 s"]
    F --> G{"value"}
    G -- 2 --> H["save_data = true<br/>init 'delayed' · pk7.p(16) if not yet"]
    G -- 1 --> I["save_data = false<br/>(off from next start)"]
    G -- "0 / error" --> J["no change"]
    E & H --> K["copy unstable toggles → izj.d.a/b/c<br/>q6e.a.y: loadLibrary(i), lifecycle observer, start rs0.g<br/>eak.a.n = true"]
```

Without the value `2`, either live or cached, `libi.so` is never loaded:
- no native thread runs;
- no integrity or signature check runs;
- the Java loop does not start;
- the inlined emulator detectors stay off, because they test `eak.a.n` and `save_data`.

The unstable toggles are applied only when `eak.a.n && save_data` (`sdg.g0`).

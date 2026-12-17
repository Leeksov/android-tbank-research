# 09 · T-Bank vs T-Invest vs T-Business

T-Bank and T-Invest ship the same SDK build: identical string tables and identical ids. T-Business ships an
older build without KernelSU support. All three apps share:
- the native check set and `CoreLoggerParams` flag constants;
- the 16-entry signature allow-list.

## Runtime configuration

| | T-Bank 8.9.1 | T-Invest 7.19.0 | T-Business 3.39 |
|---|---|---|---|
| Start | only if toggle `mband_197899` = 2 | `App.onCreate` → `x3y0.R0`, always | `RkoApp.onCreate`, always |
| `libi.so` loader | `qs0.a.<clinit>` | `y0p0.<clinit>` | `mh4.<clinit>` |
| Java loop | `rs0.g.run` | `x0p0.run` | `zg4.run` |
| `exec2` (vector B + Java 30/34/36/37/44/0) | toggle `mband_155413` | never called | never called |
| `exec5` (ART scanner) | toggle `mc_21971` | `exec5(false)` | `exec5(false)` |
| `exec7` (KernelSU) | toggle `mc_29002` | `exec7(false)` | not present |
| `exec6` (foreground) | lifecycle observer | lifecycle observer | lifecycle observer |
| Key Attestation | yes | no | no |
| Java loop checks | 27, 28, 38 (+ toggled checks) | Xposed modules / magisk / rwxp in maps, TWRP | same + inline `kill -9 <pid>` |
| ART scanner kill flags | (1,1) | (1,1) (disabled) | (1,0) (disabled) |

Active in all three: native vector A (Frida, rwx libc), the integrity thread (signature, dex CRC,
`XposedBridge.jar`, TracerPid), the signal handler and the Java `/proc/self/maps` / TWRP checks.

## Native address map

| Role | T-Bank | T-Invest | T-Business |
|---|---|---|---|
| String-table builder | `0x11BAD4` | `0x11F868` | `0x14D164` |
| `init_array` thread starter | `0x14F0F4` (4 threads) | `0x153900` (4) | `0x17CB9C` (3) |
| Vector registration | `0x17B9F8` | `0x17F6EC` | `0x1A3D50` |
| Vector A loop | `0x167A2C` | `0x16B934` | `0x195964` |
| A: rwx / threads / fd / maps | `0x14F7B0` / `0x152738` / `0x158E7C` / `0x15B02C` | `0x154150` / `0x157058` / `0x15D740` / `0x15FF10` | `0x17D01C` / `0x180014` / `0x18620C` / `0x188208` |
| Vector B loop | `0x16B89C` | `0x16F4DC` | `0x198F78` |
| B: fake camera / Camera2 / frida-server | `0x15D8C0` / `0x15EC40` / `0x161728` | `0x162490` / `0x163878` / `0x1660A4` | `0x18A3BC` / `0x18B860` / `0x18EA50` |
| ART scanner / ELF resolver | `0x16CFE0` / `0x170C54` | `0x1708EC` / `0x1740F4` | `0x19A708` / `0x19E1CC` |
| KernelSU thread | `0x176804` | `0x17A3F4` | — |
| Integrity thread | `0x185594` | `0x189208` | `0x1AA6FC` |
| Signature check | `0x192BAC` | `0x198308` | `0x1B8870` |
| Signal handler | `0x1851EC` | `0x188B8C` | `0x1AA1A8` |
| `NewObjectV` wrapper / `CallStatic` wrapper | `0x93250` / `0x93388` | `0x9403C` / `0x94174` | `0x939D0` / `0x93CF0` |
| `JNI_OnLoad` | `0x17BC58` | `0x17FC40` | `0x1A42B8` |

Functions were matched by exports, `init_array` order, decrypted-string sets and call graphs.

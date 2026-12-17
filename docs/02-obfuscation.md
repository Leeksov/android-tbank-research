# 02 · Obfuscation

`libi.so` is a regular ELF: no packer, exports visible (`JNI_OnLoad`, `Java_com_t_core_miaf_ndk_Executor_exec*`),
entropy about 6.6, with miniz and libc++ statically linked. The protection is compiler-level.

| Technique | Form in the binary | Removal |
|---|---|---|
| Bogus control flow | 674 globals `x.N` / `y.N` in one contiguous `.bss` block, exported in `.dynsym`, read through the GOT; predicates of the form `y < 10 \|\| x*(x-1) % 2 == 0` | `tools/ida/ida_miaf_deobf.py` moves the block into a read-only `.opaque` segment filled with zeros and types the globals `const int`; Hex-Rays then folds every predicate |
| Control-flow flattening | register-state dispatcher (state in `w8`/`w9`), binary search tree of `cmp`/`b.gt`/`b.eq` against 32-bit constants, some constants kept in callee-saved registers | `tools/ollvm_unflatten.py`, see [10](10-cff-unflattener.md) |
| Instruction substitution | MBA forms such as `~(a ^ (n-1)) & (n-1)`, `(x & 0xE0 \| ~x & 0x1F) ^ (k & 0xE0 \| ~k & 0x1F)` | mostly folded by Hex-Rays after BCF removal |
| String layer 1 (Java) | `std::unordered_map<u64 id, {u8 key; vector<u8> bytes}>` built in `init_array`; `Executor.exec(id)` returns `bytes ^ key` | `tools/miaf_strings.py` |
| String layer 2 (native) | 0x48-byte structs `{u8* enc; u64 len; u8 key; char* cache; pthread_mutex_t}` in `.data`, decrypted lazily on first use | `tools/miaf_native_strings.py` |
| Raw syscalls | 35 inline `svc #0` (`openat`, `read`, `close`) | — |
| Hidden symbol use | unexported ART functions resolved with `dl_iterate_phdr` + a hand-written ELF / GNU-hash resolver (`sub_170C54`) | — |

The BCF globals are exported, which is what makes the clean removal possible: their names and the exact
block boundaries come straight from `.dynsym`.

## String tables

```mermaid
flowchart LR
    subgraph L1["Layer 1 · Java strings"]
        A["init_array: sub_149F84<br/>builds unordered_map"] --> B["Executor.exec(long id)"]
        B --> C["bytes XOR key → NewStringUTF"]
    end
    subgraph L2["Layer 2 · native strings"]
        D["struct {enc, len, key, cache, mutex}"] --> E["first use: lock,<br/>malloc, XOR loop"]
        E --> F["cache reused"]
    end
```

| App | Layer-1 entries | Layer-2 strings (unique) |
|---|---|---|
| T-Bank 8.9.1 | 611 | 187 |
| T-Invest 7.19.0 | 611 (identical ids) | 188 (+ `/dev/urandom`) |
| T-Business 3.39 | 565 | 171 (no KernelSU strings) |

Dumps are in [`data/strings/`](../data/strings).

Layer 1 serves only Java. `dexdump` counts 8288 `Executor.exec(id)` call sites in T-Bank, 1898 in T-Invest
and 1891 in T-Business. Every id found in the decompiled sources resolves (6021 occurrences in T-Bank, 629 in
T-Invest). `tools/dex/jadx_inline_exec.py` rewrites jadx output so that each call is replaced by the
string literal.

Layer 2 also contains the C++ unit-test strings of the SDK (`testDetectFridaThreadsGmainFoundFails`,
`checks/anti-frida-checks.h`, mock `/proc/self/maps` lines). They name the checks directly.

## Unrelated native libraries

- `librooot.so`: part of the `ru.stcrypt.ckey` SDK. Its only logic is `checkForRoot(String[] paths)`,
  which calls `fopen` on each path. It is not MIAF.
- `libprotector.ydsb.so` and the `*.mp3` / `*.dat` assets: DexProtector around the Mir HCE SDK.

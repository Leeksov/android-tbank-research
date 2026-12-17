# 10 · CFF unflattener

`tools/ollvm_unflatten.py` removes the OLLVM-style register-state flattening from `libi.so` statically.
`tools/verify_unfl.py` checks every patched edge against the original by differential emulation.

## Dispatcher shape

```
head:  mov  w9, w8              ; state register w8 (sometimes w9)
       cmp  w8, w28             ; constants in callee-saved registers or mov/movk pairs
       b.le …                   ; binary search tree over 32-bit states
       …
       cmp  w9, #case           ; leaf
       b.eq case_block          ; or fall-through into the case
case:  …                        ; real code, with BCF predicates
       csel w8, wA, wB, cond    ; next state (cond often opaque, sometimes real data)
       b    head
```

Of the functions flagged by the scanner, 14 are flattened. The others only contain exception landing pads
and join blocks.

## Method

```mermaid
flowchart TD
    A["find head = target of most back-edges<br/>state reg = register copied at head"] --> B["emulate prologue to head<br/>snapshot dispatcher registers"]
    B --> C["resolve(state): emulate the BST from head<br/>until a non-dispatcher block (case)"]
    C --> D["for every site 'b head' / 'b.cond head' / fall-through"]
    D --> E["emulate block (and predecessor chains ≤ 3)<br/>in 7 environments: random / zero / ones / one<br/>registers, .data, .bss, stack"]
    E --> F{"state written by<br/>mov/movk constant?"}
    F -- yes --> G["patch: b case"]
    F -- "csel/cset" --> H["trampoline in .eh_frame:<br/>b.cond +8 · b caseB · b caseA"]
    F -- "differs per predecessor" --> I["clone block per predecessor<br/>(adrp/bl/b/cbz relocated)"]
    F -- "anything else" --> J["leave unresolved<br/>(dispatcher stays intact)"]
```

Rules that keep the output correct:
- **Unconditional edges** are accepted only when the state is written by a constant (`mov`/`movk`
  immediate, or a copy of a dispatcher constant register). Equal values across environments are not
  enough. Data-dependent `csel` conditions can look constant under sampling.
- **Every `csel` stays conditional.** Opaque BCF conditions are folded later by the `.opaque` segment in IDA.
- **State → case** is resolved both in the end-of-block register context and in the prologue context. If
  the two disagree, the site stays unresolved.
- **Flags** must not be overwritten between the `csel` and the branch along the real path.
- **Dispatcher bytes are never overwritten.** Unresolved edges keep working exactly as in the original.
- **Unicorn TB cache.** One persistent `UC_HOOK_CODE` dispatches to the current callback, because hooks
  added after translation do not fire on already translated blocks.

Trampolines live in the tail of `.eh_frame`. The patched file is for static analysis only: C++ unwinding is
broken in it.

## Verification

1. **Whole-function differential emulation** (`verify_unfl.py orig patched func`): both images run with
   identical registers, deterministic page fill and stubbed `bl`/`blr`/`svc`. The observable event stream is
   compared: calls with arguments, syscalls, every memory write and the return value. 8 environments per
   function.
2. **Per-site differential emulation** (`--local`): starts from every patched block and every phi-chain
   head in both images, with dispatcher registers from the snapshot and random everything else. This covers
   edges that are not reachable from the entry with stub inputs.
3. **Pseudocode comparison** (`cmp_dec.py`, `reach.py`): the set of called functions, strings, syscalls and
   globals must match the BCF-only decompilation of the original, for every function.

| Function | Role | Edges resolved | Pseudocode lines (BCF-only → unflattened) |
|---|---|---|---|
| `sub_90CC0` | native → Java batch reporter | 92/94 | 935 → 388 |
| `sub_9387C` | native → Java event reporter | 52/52 | 508 → 243 |
| `sub_E8840` | miniz `mz_zip_file_stat_internal` | 78/78 | 776 → 275 |
| `sub_11B5AC` | — | 15/15 | 174 → 49 |
| `sub_14EAE8` | — | 8/8 | 69 → 17 |
| `sub_14F7B0` | rwx libc check (22) | 126/126 | 1227 → 603 |
| `sub_157868` | — | 8/8 | 14 → 14 |
| `sub_158148` | `std::future::wait_for` helper | 39/39 | 292 → 95 |
| `sub_161728` | frida-server probe (14) | 225/225 | 2010 → 706 |
| `sub_16ACF8` | — | 10/10 | 72 → 21 |
| `sub_170C54` | ELF symbol resolver | 137/138 | 1195 → 467 |
| `JNI_OnLoad` | — | 21/21 | 222 → 84 |
| `sub_1A2114` | — | 8/8 | 75 → 23 |
| `sub_1E1FAC` | `ClassLoadersChecker` ctor | 11/11 | 118 → 41 |
| **total** | | **830/833** | |

The three remaining sites (`0x915CC`, `0x91C6C`, `0x171610`) are BST leaves of the dispatcher itself. No
case jumps there.

Verification result: 14/14 functions pass the whole-function check, the per-site check finds 0
differences in 5100 runs, and the pseudocode sets match. A deliberately misrouted edge is caught by the
per-site check.

One call in `sub_161728` (`0x166590`) is not statically reachable after unflattening. It belongs to state
`0xCB3D8DB9`, which no block ever writes, so it is most likely dead in the original too.

## Usage

```sh
LIBI=libi.so tools/run_unfl.sh libi_unfl.so unfl.log            # all 14 functions
LIBI=libi.so tools/run_unfl.sh libi_unfl.so unfl.log 17bc58:17c5d0   # one function
LIBI=libi.so tools/verify_all.sh libi_unfl.so verify/
CAVES=$(cat libi_unfl.so.caves) DEC_OUT=dec DEC_LIST=17bc58,161728 \
  idat -A -S tools/ida/ida_batch_dec.py libi_unfl.so
```

`ida_batch_dec.py` applies the BCF cleanup, marks the used `.eh_frame` tail as code, attaches trampolines
and cloned blocks to their functions and writes one pseudocode file per function.

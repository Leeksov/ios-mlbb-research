# The Navi Integrity VM in MLBB (`navi_pbc_1185` / `byteVMMain`)

MLBB's integrity/risk telemetry is driven by a **downloaded Navi bytecode module**, not by
native code alone. Navi is ByteDance's WASM-derived VM; MLBB ships a tiny loader in
`UnityFramework` and pulls the actual integrity logic as a server-delivered module. The
active 2.2.23 integrity module is **`navi_pbc_1185`**
(`navi_pbc_1185.e0.voice_plugin.plugin`); its entry `byteVMMain` produces the body that is
encrypted and POSTed to `gpsdk-sg.bytegsdk.com/risk_ctl/report`.

All VM behavior below was recovered by running the module inside a **sandboxed Python
interpreter** (flat `bytearray`, modeled libc, no native execution, no syscalls) — the module
file is never imported or run as code.

---

## 1. Delivery chain (how the bytecode arrives)

The integrity logic is not in the IPA; it is fetched at runtime and unwrapped through a
chain, then handed to the Navi loader:

```
GSDK manifest (GET /game/v1/send, signed)                 → list of modules + Sha1
   │
   ▼
<name>_<id>.ccf  (BytePlus TOS CDN, public GET)           e.g. navi_pbc_1185_<id>.ccf
   │   DEAD0CCF container → chained-XOR → protobuf → ZIP
   ▼
voice_plugin.plugin  (outer Navi plugin, magic 00 90 67 37)
   │   per-section XOR, pkg version 0x10000000, pool record 0x55, remapped section IDs
   ▼
inner Navi module (magic 00 67 F9 F5)  →  byteVMMain + data/pool sections
```

The CDN object is public (no signature needed); the signed manifest fetch
(`/game/v1/send`) only enumerates names + Sha1. Either path yields the `.ccf`, which unwraps
to the Navi module.

---

## 2. `byteVMMain` is a single-check state machine

The prologue reads one 32-bit word from the module's data section —
`config[304]` = `mem32[global[1] + 0x130]` — and dispatches on it. **Each value runs exactly
one check and emits one `testFun7` report record**, then recomputes the next state from the
same word and loops. The server-pushed risk policy sets this word; the static template ships
it as `0`, so only the summary check runs unless the server selects another.

| `config[304]` | record emitted (`testFun7 cat/chk`) | meaning |
|:---:|---|---|
| **0** | `cat=2001 chk=2501030` | summary / integrity accumulator |
| **1** | `cat=2002 chk=2501150` | non-system (injected) image list + per-image vectors |
| **2** | `cat=2003 chk=2501020` | mach-header integrity fields |
| **3** | *(no `testFun7`)* | bulk per-image integrity: 12 `testFun135` vectors |
| **4** | *(no `testFun7`)* | `vm_region_64` memory probe + per-image vector |
| 5–16 | *(none in this template)* | other check types / crypto-serialize paths |

`cat`/`chk` are hard-coded pool constants, not input-dependent. Record emission is gated
**solely** by `config[304]` — the return values of the native helpers (`testFun3/5/36/135/56`)
do **not** gate any record (verified by sweeping each over `{0,1,0x7fffffff,0xffffffff}`).

---

## 3. The three report records

`testFun7(category, checkid, ptr, len)` (module import 2, native handler `0x02fa16cc`) is the
report sink. All three write the same scratch buffer at frame offset `+5504`.

### Record A — summary / integrity accumulator (`2001 / 2501030`)
- `snprintf` format `"%s,%s,%x,%x"` → `(strA, strB, integrity_xor32, count)`.
- Template output `",,277cd757,0"`: the two `%s` are hex sub-digests filled by native handlers
  (empty when stubbed); `%x[0]` = the XOR-fold integrity value (§4); `%x[1]` = a counter.

### Record B — non-system (injected) image list (`2002 / 2501150`)
- Built by manual byte copy with `'|'` separators.
- Pipe-delimited identifiers of **non-system** loaded images; images under `/usr/lib` or
  `/System/Library` are filtered out (the literal `/System/Library` prefix lives at data `+0x0`).
- Example with a planted injected dylib: `"UnityFramework|libinject.dylib|"` (libSystem
  filtered). This is the injected-dylib / foreign-image check. The data section also carries the
  literal target `UnityFramework.framework/UnityFramework`.
- After the list, it re-enumerates and calls **`testFun135` once per non-system image** with a
  312-byte per-image integrity vector (§5).

### Record C — mach-header integrity fields (`2003 / 2501020`)
- `snprintf` format `"%d,%s,%s"`; `%d` = **`ncmds` of image 0's `mach_header_64`** (verified:
  header `ncmds` 1/5/9 → `"1,,"`/`"5,,"`/`"9,,"`). Reads only image-0 header bytes `[16,40)`
  (ncmds / sizeofcmds / flags / first load command).

---

## 4. The integrity hash — a seeded XOR-fold (reproduced byte-for-byte)

The `%x` in Record A is **not** a cryptographic hash. The accumulator loop (byteVMMain
ordinals 76–94) decodes to:

```python
acc = 0x9dc56789                       # fixed literal, pool[293]
# L5 = an 8192-byte heap buffer = 512 × 16-byte records,
# filled per enumerated image with that image's mach_header_64 + load commands:
for i in range(0, 8192, 4):
    acc ^= u32_le(L5[i:i+4])           # op 0x15 == XOR
integrity32 = acc                      # == 0x277cd757  (MATCHES the module's emitted %x)
```

i.e. **`integrity32 = 0x9dc56789 XOR (XOR of every little-endian uint32 across the 8 KB
mach_header+load-commands buffer)`**. Confirmed against a live 8 KB fold buffer (head dwords
`feedfacf 0100000c 00000000 <filetype> <ncmds> <sizeofcmds> <flags> … 0x19(LC_SEGMENT_64)
0x48 "__TEXT" …`) and reproduced in plain Python → `0x277cd757`, exact.

Properties:
- Image **body/segment payload bytes do not change the value** — only header + load-command
  bytes and the image count/set do. It is deliberately a seeded fold, so it matches **no**
  MurmurHash3 / CRC32 / plain sum (there are no such constants in the pool).
- The module *also* contains SHA-256 (pool IVs `6a09e667 bb67ae85 3c6ef372 a54ff53a`) and
  ChaCha20 (`"expand 32-byte k"`), but those sit on the later serialize/encrypt (wire) path,
  not on these plaintext integrity records.

This matches an independently-devirtualized version of the same algorithm.

---

## 5. Per-image integrity vector (`testFun135`)

In selectors 1/3/4 the per-image detail is not a `testFun7` record; it is handed to the native
sink **`testFun135`** (module import 15, native `0x02fa3524`) as a **312-byte = 39-slot
uint32 vector**, once per non-system image:

```
image "UnityFramework":  39 u32 slots, 13 nonzero  (slots 0-4,8,12,13,16,20,21,22,28)
image "libinject.dylib": 39 u32 slots, 13 nonzero  (same layout; slots 12,13,16,21,28 differ)
```

Slots are content-derived per image: structural slots match across images, while the slots
that differ track per-image differences (filetype, name, header layout). The summary
accumulator (§4) aggregates these. The vector is wrapped as an **IVNH** toy-RSA packet by the
module's `f26` (see [structures.md](structures.md#navi-ivnh-packet)).

---

## 6. Native host bridge

The VM reaches the report path through a fixed set of imported native handlers. Modeled for
recovery as:

| idx | import | role |
|:---:|---|---|
| 5 | `testFun53` → `_dyld_image_count` | image count |
| 4 | `testFun55` → `_dyld_get_image_name(i)` | image name ptr |
| 3 | `testFun54` → `_dyld_get_image_header(i)` | `mach_header_64` + LC ptr |
| 0 | `testFun56` → `vm_region_64` | writes base/len, returns 0 |
| 2 | `testFun7` | **report sink** `(cat, chk, bytes)` |
| 15 | `testFun135` | **per-image sink** (39-slot vector) |
| 6/7/8 | `testFun3` / `testFun36` / `testFun5` | device/context writers (200-byte buffers) |
| 1 | `testFun98` | small int used in helper arg lists |
| 9–19 | time / malloc / free / rand / srand / snprintf / calloc / exit / memset / memcpy | modeled libc |

The native side supplies **all** raw data (image enumeration, headers, memory regions); the
bytecode only enumerates, filters (`/usr/lib`, `/System/Library`), folds, formats, and emits.
This is the key architectural point: **the integrity policy is downloadable and server-gated**
(`config[304]`), while the data collection is native — so Moonton can change which integrity
check runs, server-side, without shipping an app update.

---

## 7. Relationship to the GSDK report

`byteVMMain`'s output is exactly what the native GSDK layer serializes into the
`/risk_ctl/report` body (device/anti-cheat fingerprint) and encrypts. The loaded-image list +
`vm_region_64` + integrity fold here correspond to the risk payload's loaded-image and
anti-tamper fields documented in [structures.md](structures.md#gsdk-report-schema).

# Reverse-engineered structures

Data layouts recovered across the MLBB stack. All device identifiers are **placeholders**
(`<…>`); only algorithm constants derived from public values (app id `6571`, sdk version) are
shown literally.

- [GSDK report schema](#gsdk-report-schema)
- [Report wire-crypto envelope](#report-wire-crypto-envelope)
- [X-Gorgon signing buffer](#x-gorgon-signing-buffer)
- [il2cpp registration structs (v29.1)](#il2cpp-registration-structs-v291)
- [il2cpp metadata header obfuscation](#il2cpp-metadata-header-obfuscation)
- [MLBB custom inline Il2CppType table](#mlbb-custom-inline-il2cpptype-table)
- [Navi IVNH packet](#navi-ivnh-packet)

---

## GSDK report schema

Two encrypted bodies are POSTed to `gpsdk-sg.bytegsdk.com` as `application/octet-stream`.
Decoded protobuf (field numbers as on the wire):

### `/risk_ctl/report` — device / anti-cheat fingerprint
```proto
message RiskReport {
  string scope        = 1;   // "set_deviceid"
  string sdk_version  = 2;   // "2.7.0"
  string report_uuid  = 3;
  string did          = 4;
  int64  unix_ts      = 6;

  message Hardware {         // f7
    string product  = 3;     // "iPhone"
    string board    = 5;     // e.g. "D84AP"
    string screen   = 6;     // "2796,1290"
    string model    = 8;     // "iPhone16,2"
    int64  ram      = 11;
    int64  disk_total = 12;
    int64  disk_free  = 13;
  }
  message Identifiers {      // f8  (vendor id, IDFV/install UUIDs, sandbox id, keychain hash)
    string vendor_id = 1; string idfv = 3; string install_uuid = 4; string uuid5 = 5;
    string sandbox   = 6;    // ".sb-<id>"
    string keychain  = 7;    // keychain hash
  }
  message App {              // f9
    string bundle = 4;       // "com.mobile.legends"
    string exe    = 5;       // "legends"
    int32  aid    = 6;       // 6571
    string ver    = 7;       // "2.2.23"
    string vendor = 8;       // "Apple"
    string region = 9;       // e.g. "SG"
    string build  = 10;      // OS build
    string os     = 11;      // "17.2.1"
    string bundle_path = 12;
    string team_id = 13;     // <TEAMID>
  }
  message ProcEnv {          // f10
    // f2 bundle file-times {a,m,c,b}; f4 uid; f17[] all process environment vars
    //   (HOME, TMPDIR, XPC_SERVICE_NAME=…[pid], PATH, USER, SHELL, MONO_*, …)
  }
  message Runtime {          // f11  tz, locale, "iOS", os ver, "ARM64E", UUID, dyld cache id, ts
  }
  message AntiTamper {       // f12.f4 (JSON string)
    // {"aslr":<KASLR slide>,"bootHash":"<hash>@/dev/disk1s1","MetaUUID1":…,"MetaUUID2":…,
    //  "PTPSerialNumber":…,"MCMetaTime":…}
    // plus the sub_D3D130 JSON: {"isInstallByTrollStore","frameworkCount","bundleCount",
    //  "imageCount","riskModsCount","csstatus"}
  }
  message Network {          // f13  f1{lan_ip,bcast,"wifi"} + VPN utun ifaces + accelerometer stream
  }
}
```
This is exactly what the Navi module `navi_pbc_1185` collects (dyld image enumeration +
`vm_region_64` + integrity fold), serialized and encrypted by GSDK.

### `/game/v1/report` — session telemetry (lighter)
```proto
message GameReport {
  message Identity { // f9: aid, open_id, did, server, role, sdk "2.7.0", install_uuid, event_idx }
  message Event    { // f10: device sub (os/model/sdk) + f2000 unix_ts + f2001 tz_offset }
}
```

---

## Report wire-crypto envelope

```
protobuf → zlib(compress2) → XTEA-CBC               → POST /game/v1/report   (hdr 0x02)
protobuf → zlib → XTEA-CBC → AES-128-CBC(PKCS7)      → POST /risk_ctl/report
```

**AES-128-CBC** (risk_ctl only, outermost — strip first):
- key = `SHA1("<app_id>")[:16]` = `SHA1("6571")[:16]` = `c2e97a2e92bc115500360ddbe2793cdd`
- IV  = `SHA1("<sdk_version>")[:16]` = `SHA1("2.7.0")[:16]` = `d5191657a84fc8d54327e42ccdc17707`
  - (2.1.61 used sdk `"2.5.0"` → IV `0456783a249ba3512f989caa6cb2764b`)

**XTEA-CBC package** `[hdr:1][ciphertext][iv0: LE32 at end]`:
```c
uint32 key[4] = { 0x0101BADF, 0x00DBADF0, 0x0D0101CC, 0x010101DD };  // big-endian words
uint32 delta  = 0x9E3779B9;
int    rounds = 32 + 8 * (iv0 % 5);
// CBC IV = iv0(LE32) ‖ CD AB 00 00 ;  hdr = 0x02 (game) / ct[0]^3 (risk)
```
**Inner plaintext** `[pad(low 3 bits = n)][(3-n)&3 junk bytes][data][crc16 hi,lo]`, zero-padded
to 8; CRC16-CCITT. `data` → zlib inflate → protobuf.

Keys/algorithm are **identical across 2.1.61 / 2.2.16 / 2.2.23** (XTEA core verified by
emulation: `v0=0x3B96EC18 v1=0x48DB3B7B` on input `00..07`). Decryptor:
[`tools/gsdk_decrypt.py`](../tools/gsdk_decrypt.py).

---

## X-Gorgon signing buffer

TTNet requests are signed with **X-Gorgon + X-Khronos + X-SS-STUB** (see
[request-signing-and-transport.md](request-signing-and-transport.md)). The signer builds a
64-byte buffer (4 × 16-byte parts), takes the first 4 bytes of each part + the big-endian
timestamp as a 20-byte input, runs a broken-swap RC4 + a per-byte finalize, and emits:

```c
struct XGorgon {              // 26 bytes → hex → 52-char header
  uint8  header[6];           // { 0x83, 0, 0, 0, flags_hi, flags_lo }   (flags observed = 0)
  uint8  transformed[20];     // nibble-swap ^ next ; then n ^ ~revbits(t)
};
// input20 = md5(query)[0:4] | stub[0:4] | md5(cookie)[0:4] | md5(session_id)[0:4] | khronos_BE
//   query   = absoluteString between '?' and '#'   (CC_MD5)
//   stub    = hex-decode of X-SS-STUB  ( = MD5(body).upper() for POST, else 16 zeros )
//   session = cookie "session_id=" value MD5, else zeros
// RC4 key = [0xD9, flags_hi, (r>>8), 0, (r>>16), (r>>24), flags_lo, 0]
//   r = self-code CRC (poly 0x04C11DB7 over first 28 bytes of own code); 0x0d4326d9 for 2.1.61
```
`X-Khronos` = `str((uint32)unix_ts)`. Reimpl: [`tools/xgorgon_reimpl.py`](../tools/xgorgon_reimpl.py).

---

## il2cpp registration structs (v29.1)

MLBB's il2cpp is **version 29.1**. The runtime registration stub (`sub_5DF2B04` in 2.2.23)
calls `il2cpp_codegen_register(&CodeRegistration, &MetadataRegistration, &CodeGenOptions)`.

```c
// Il2CppCodeRegistration (v29.1) — ulong fields (counts + pointers), in order:
struct Il2CppCodeRegistration {
  u64 reversePInvokeWrapperCount,    reversePInvokeWrappers;
  u64 genericMethodPointersCount,    genericMethodPointers;
  u64 /* 29.1 */                     genericAdjustorThunks;      // extra ptr, shares count above
  u64 invokerPointersCount,          invokerPointers;
  u64 unresolvedVirtualCallCount;    // 29.1: unresolvedIndirectCallCount
  u64 unresolvedVirtualCallPointers;
  u64 /* 29.1 */                     unresolvedInstanceCallPointers, unresolvedStaticCallPointers;
  u64 interopDataCount,              interopData;
  u64 windowsRuntimeFactoryCount,    windowsRuntimeFactoryTable;
  u64 codeGenModulesCount,           codeGenModules;             // count == number of assemblies
};
// Il2CppMetadataRegistration (v29) — the fieldOffsetsCount/typeDefinitionsSizesCount pair
// both equal typeDefinitionsCount and are the reliable signature for locating it:
struct Il2CppMetadataRegistration {
  i64 genericClassesCount;   u64 genericClasses;
  i64 genericInstsCount;     u64 genericInsts;
  i64 genericMethodTableCount; u64 genericMethodTable;
  i64 typesCount;            u64 types;              // ← see custom inline table below
  i64 methodSpecsCount;      u64 methodSpecs;
  i64 fieldOffsetsCount;     u64 fieldOffsets;       // == typeDefinitionsCount
  i64 typeDefinitionsSizesCount; u64 typeDefinitionsSizes;  // == typeDefinitionsCount
  u64 metadataUsagesCount;   u64 metadataUsages;     // unused for v29
};
// Il2CppType — 16 bytes on arm64:
struct Il2CppType {
  u64 data;          // pointer (class/generic), OR a small index for VAR/MVAR generic params
  u32 bits;          // attrs:16 | type:8 | num_mods:5 | byref:1 | pinned:1 ...
  u32 _pad;
};
```

---

## il2cpp metadata header obfuscation

`global-metadata.dat` is **not encrypted** (magic `0xFAB11BAF` valid, body plaintext). Two
lightweight tricks over stock **il2cpp v29**:

```
offset 0x00  u32 sanity   = 0xFAB11BAF
offset 0x04  u32 version  = 0x00000400 (1024)   ← SPOOFED (real = 29)
offset 0x08  u32 extra    = 1                    ← INSERTED junk dword
offset 0x0C  (offset,size)[30]                   ← 30 section pairs start here, not at 0x08
```
The 30 pairs chain contiguously to EOF; first offset `0xFC` = header size. This build omits
one tail section (`exportedTypeDefinitions`) vs stock v29's 31. **Transcode → standard v29:**
drop the extra dword, add +4 to every section offset, write version 29, append an empty 31st
section. (Published as a dumper module; details out of scope for this struct note.)

---

## MLBB custom inline Il2CppType table

The one non-standard twist that blocks a stock il2cpp dumper: `MetadataRegistration.types`
points **not** to an `Il2CppType**` pointer array (the il2cpp norm) but to an **inline array of
16-byte `Il2CppType` structs**. Read as 8-byte pointers it looks like
`[data_ptr, bits, data_ptr, bits, …]` — e.g. `0x07e72aa8, 0x00150000(GENERICINST),
0x00000185(generic-param data), 0x001c0000, …`. Correct handling is `types[i] = types_base +
i*sizeof(Il2CppType)`, i.e. read inline structs rather than dereference pointers.

---

## Navi IVNH packet

The per-image integrity vector (`testFun135`, 39 × u32 = 312 bytes; see
[navi-integrity-vm.md](navi-integrity-vm.md#5-per-image-integrity-vector-testfun135)) is wrapped
by the module's `f26` into an **IVNH** toy-RSA packet:

```c
struct IVNH {
  char   magic[4];     // "IVNH"
  u32    modulus_a;    // 0x1111cd7d
  u32    modulus_b;    // 0xd098ae0d
  u32    exponent;     // 0xc8f3f801
  // … RSA-wrapped 39-slot u32 integrity vector follows
};
```
The summary record's integrity value is the seeded XOR-fold
`0x9dc56789 XOR (XOR of all LE u32 over each image's 8 KB mach_header+load-commands buffer)`
(seed = pool[293]); reproduced exactly as `0x277cd757`.

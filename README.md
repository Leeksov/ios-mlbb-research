# iOS MLBB Research

Reverse-engineering notes on **Mobile Legends: Bang Bang** (`com.mobile.legends`, Moonton
/ ByteDance GSDK) on iOS — the anti-cheat / integrity stack, its embedded **Navi integrity
VM**, every game-side **detection check**, and the **reverse-engineered data structures**
behind them.

> **Scope & ethics.** Authorized security research on software the researcher owns a licensed
> copy of, for interoperability and defensive understanding. No cheats, bypass tooling, or
> attacks on live services are provided. Proprietary binaries, downloaded modules, and
> live device captures are **never** committed (see `.gitignore`); all device identifiers are
> redacted to placeholders. This repository is **MLBB-only** — the generic Navi VM toolkit and
> other ByteDance apps live in a separate `ios-navi-research` repo.

Primary subject: **MLBB 2.2.23** (`UnityFramework`, arm64). Earlier builds (2.1.61, 2.2.16)
are referenced where an algorithm was confirmed identical across versions.

---

## The anti-cheat stack at a glance

MLBB layers five independent integrity/detection systems, all funnelling into ByteDance GSDK
transport:

```
┌─────────────────────────────────────────────────────────────────────────┐
│  managed C# AC (il2cpp)   ACInterface · AntiCheatReporter · CheatAfkRep.  │  gameplay + integrity
│         │  verdict map Dictionary<uint,string>  →  SendGameData(31859 GFP) │
├─────────────────────────────────────────────────────────────────────────┤
│  native game AC (C++)     sub_D2xxx–D4xxx cluster · PluginHelper          │  jailbreak/debugger/
│         │  (OLLVM, encrypted strings, import-hiding)                       │  tamper/sandbox/env
├─────────────────────────────────────────────────────────────────────────┤
│  BDGP engine (Rust)       BDGPManager · probes P1–P6 · CgpaCheckSdkClient │  substrate/JB/debugger/
│         │                                                                  │  simulator/dyld
├─────────────────────────────────────────────────────────────────────────┤
│  Navi integrity VM        navi_pbc_1185 · byteVMMain (server-gated)       │  loaded-image integrity
│         │  XOR-fold hash + per-image vectors                               │  (downloaded bytecode)
├─────────────────────────────────────────────────────────────────────────┤
│  GSDK transport           protobuf → zlib → XTEA → (AES) → POST           │  /risk_ctl · /game/v1
│                           signed X-Gorgon / X-Khronos / X-SS-STUB          │
└─────────────────────────────────────────────────────────────────────────┘
```

Every layer's verdict ends up in one of two encrypted report bodies POSTed to
`gpsdk-sg.bytegsdk.com` (`/risk_ctl/report`, `/game/v1/report`) or the managed GFP channel
(`SendGameData(31859)`), plus the compliance endpoint
`compliance-vn.games.skystone.games/compliance/encrypt`.

---

## Contents

| Doc | What's in it |
|-----|--------------|
| [docs/navi-integrity-vm.md](docs/navi-integrity-vm.md) | **The VM** — `navi_pbc_1185` / `byteVMMain`: delivery chain, the `config[304]` state machine, the three report records, the XOR-fold integrity hash (reproduced), the per-image `testFun135` vector, and the native host bridge. |
| [docs/game-checks.md](docs/game-checks.md) | **All game checks** — a full detection matrix + reconstructed logic: native jailbreak/TrollStore/substrate/tamper/debugger/sandbox/simulator probes, the BDGP engine probes P1–P6, the hidden-syscall call-site map, the managed il2cpp AC (ACType taxonomy, battle reporters), and the confirmed **false positives**. |
| [docs/structures.md](docs/structures.md) | **Reverse-engineered structures** — GSDK report protobuf schema, the wire-crypto envelope, il2cpp `CodeRegistration`/`MetadataRegistration` (v29.1) + MLBB's custom inline `Il2CppType` table, the metadata header obfuscation, the Navi IVNH packet + integrity buffers, and the X-Gorgon signing buffer. |
| [docs/request-signing-and-transport.md](docs/request-signing-and-transport.md) | **Request signing + report transport** — X-Gorgon / X-Khronos / X-SS-STUB recipe and the two-/three-layer body crypto, with runnable reproductions. |

### Tools

| Script | Purpose |
|--------|---------|
| [tools/xgorgon_reimpl.py](tools/xgorgon_reimpl.py) | Offline reimplementation of the TTNet request signer (X-Gorgon / X-Khronos / X-SS-STUB), validated byte-for-byte against live traffic. |
| [tools/gsdk_decrypt.py](tools/gsdk_decrypt.py) | Decryptor for the GSDK report bodies (AES → XTEA → zlib → protobuf). |

---

## Status

| Area | State |
|------|-------|
| Request signing (X-Gorgon/Khronos/SS-STUB) | ✅ fully reversed, reproduced, prod-accepted |
| GSDK report body crypto + schema | ✅ decrypted end-to-end (CRC-verified) |
| Navi integrity VM (`navi_pbc_1185`) | ✅ checks enumerated, integrity hash reproduced |
| Native game-AC check inventory | ✅ ~20 native check functions mapped (2.2.23) |
| BDGP engine (P1–P6) + report sink | ✅ mapped; 2 false positives corrected |
| Managed il2cpp AC (ACType, GFP channel) | ⚠️ from an older dump — behavior/shapes solid, names version-approximate |
| il2cpp metadata obfuscation | ✅ reversed (version-spoof + header shift); dumper module published separately |

Version-anchored facts are tagged **2.2.23** (`UnityFramework` DB hash `1dceef414ba7`); treat
managed-layer class/method names as behavioral anchors, not literals (Moonton renumbers them
per build).

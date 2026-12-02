# MLBB Game Checks — full detection inventory (2.2.23)

Every integrity / environment / gameplay detection MLBB runs on iOS, reconstructed from
decompilation (`UnityFramework` DB hash `1dceef414ba7`) + a decrypted-string sweep + live
hook observation. Addresses are **2.2.23**. Results converge on three report channels:
the native `CgpaCheckSdkClient` sink → `/risk_ctl/report`, the one-shot
`-[BDGPManager reportRiskInfo:]`, and the managed GFP channel `SendGameData(31859)`, plus the
compliance endpoint `compliance-vn.games.skystone.games/compliance/encrypt`.

Detection lives in **four layers**:
1. **Native game-AC** — a heavily OLLVM-obfuscated C++ cluster `sub_D2xxx–D4xxx` + `PluginHelper`.
2. **BDGP engine (Rust)** — `BDGPManager` + probes P1–P6 → `CgpaCheckSdkClient`.
3. **Navi integrity VM** — `navi_pbc_1185` (loaded-image integrity; see
   [navi-integrity-vm.md](navi-integrity-vm.md)).
4. **Managed il2cpp AC (C#)** — `ACInterface` + battle reporters → GFP channel.

---

## Master detection matrix

| # | Check | Layer | Anchor (2.2.23) | Detects |
|---|-------|-------|-----------------|---------|
| 1 | Jailbreak file presence | native | `+[JailbreakDetection isJailbroken]` @0x9E3E0; `sub_D2F710`, `sub_D2DE40` | Cydia / MobileSubstrate / bash / sshd / apt / ssh / stash / Blackra1n / LaunchDaemons |
| 2 | TrollStore + anti-tamper fingerprint | native | `sub_D3D130`, `sub_D3D9F0` | TrollStore install, injected images, KASLR slide, rootfs remount, provisioning-plist UUIDs, code-sign status |
| 3 | MobileSubstrate tweak scan | native + BDGP (P1) | `sub_D2EE0C` (caller `sub_D39F98`) | a `.plist` under `DynamicLibraries/` whose Filter targets `com.apple.backboardd` |
| 4 | Debugger / tracer | native + BDGP (P5) | `sub_D2FDF8` (P_TRACED), `+[PluginHelper isDebugged]`, `getppid`@`sub_D39F98` | `sysctl KERN_PROC` `P_TRACED`; launch-via-debugger (parent pid) |
| 5 | Code-sign status | native | `sub_ACABB0` → `csops(getpid(),0,…)` (from `sub_D3D130`) | `CS_OPS_STATUS` / `CS_DEBUGGED` / code-sign flags |
| 6 | Sandbox integrity | native | `sub_D2C5F8`, `sub_D2C348` | `security.mac.sandbox.sentinel` / sandbox-profile integrity |
| 7 | Entitlement / resign | native | `sub_D2B214` | `application-identifier` / team-identifier mismatch |
| 8 | Executable-dir file tamper | native | `sub_D2E394` (`_NSGetExecutablePath`+`stat`) | modified files next to the main executable |
| 9 | Device / env fingerprint | native | `sub_D320AC` (HW_MODEL), `sub_D31508/D317F8/D31C08/D321F0/D46F78` (encrypted-name sysctlbyname) | device model + environment values |
| 10 | Dyld injected-image enumeration | native + BDGP (P4) | `sub_D3D130/D3D9F0`; dyld imports @0x89F9D38 | foreign/injected images, vmaddr-slide anomalies |
| 11 | Simulator | native + BDGP (P6) | `+[GULAppEnvironmentUtil isSimulator]` @0xDA6F94 | `deviceModel == "x86_64" \|\| "i386"` |
| 12 | BDGP Rust jailbreak probe | BDGP (P3) | `-[BDGPManager isJailBroken]` @0xA36E64 → `sub_AC9AFC` | OLLVM-dispatched JB verdict |
| 13 | Import self-repair / anti-hook | engine | `sub_806368` (`vm_protect`+`vm_read_overwrite`) | rebinds its own GOT/imports (defeats fishhook-style hooks) |
| 14 | Loaded-image integrity (Navi VM) | VM | `navi_pbc_1185` / `byteVMMain` | per-image mach-header XOR-fold + injected-image list |
| 15 | Managed-assembly integrity | managed | `ACType.CompleteDLLMD5=1` / `PartialDLLMD5=2` | Assembly-CSharp / il2cpp metadata MD5 (full + windowed) |
| 16 | Native SO / method-entry integrity | managed | `ACType.SOAbnormal=3` / `MDLib=8` / `MetEntry=9..12` | `.dylib` tamper, module-load + method-entry probes |
| 17 | C#/IL hook detection | managed | `ACType.CSHook=4`; `ACInterface.CheckHook()` | managed-layer method/IL hooking |
| 18 | Cheat-plugin installed / running | managed | `ACType.PlugInstalled=6` / `PlugRuntime=7` | cheat plugin by presence vs runtime execution |
| 19 | Signature / code-signing (managed) | managed | `ACType.Signature=5`; `GetSign*` | app signature check |
| 20 | Speed / time-hack | managed | `EstimateGetSystemTime` vs `EstimateGetTimeOfDay` | diverging clock sources |
| 21 | Asset tamper | managed | `GetHeroDefaultSkinMd5`, `EstimateResStatistic` | skin/asset MD5 + resource diff |
| 22 | VPN / network-interface | managed | `m_vpnConfigs`, `IsNetInterfInConfig`, `SystemData.IsVpn` | VPN + carrier/wifi fingerprint |
| 23 | Illegal skill-cast / aim | managed (battle) | `AntiCheatReporter` (12187) | skill-spam / illegal direction / aim-assist |
| 24 | AFK / bot movement | managed (battle) | `CheatAfkReporter` (12189) | duplicate quantized positions |

---

## Native game-AC layer (`sub_D2xxx–D4xxx` + PluginHelper)

Heavily OLLVM-obfuscated C++ with opaque-predicate control flow. All syscall names and
suspicious paths are XOR/rotate-decrypted at first use into `qword_878Dxxx` globals from
`byte_67Exxxx` key tables. The central collector **`sub_D39F98`** populates an environment
struct (`obj+0x80`) from the leaf checks below, then appends jailbreak/path string lists.

### Anti-tamper + TrollStore (`sub_D3D130` / `sub_D3D9F0`)
Two JSON builders. `sub_D3D130` walks all `_dyld_image_count()` images, classifies by
path/type, and emits:
```c
// {"isInstallByTrollStore":B,"frameworkCount":N,"bundleCount":N,
//  "imageCount":N,"riskModsCount":N,"csstatus":N}
for (i in 0..imageCount) {
    name = _dyld_get_image_name(i);
    if (name endswith ".framework/…") frameworkCount++;
    if (name contains ".bundle")       bundleCount++;
    if (is_suspicious_mod(name))        riskModsCount++;   // injected tweaks/dylibs
}
isInstallByTrollStore = detect_trollstore();
csstatus = csops(getpid(),0,&flags,4);                     // via sub_ACABB0
```
`sub_D3D9F0` emits the boot/anti-replay fingerprint:
```c
// {"aslr":A,"bootHash":"..","MetaUUID1":"..","MetaUUID2":"..",
//  "PTPSerialNumber":"..","MCMetaTime":".."}
aslr = _dyld_get_image_vmaddr_slide(0);                    // main-image KASLR slide
statfs("/", &sf); rootfs_tampered = strstr(sf.f_mntfromname, EXPECTED_ROOT) == NULL;
MetaUUID1/2 = container-metadata.plist → MCMMetadataUUID;  // geod / lsd.iconscache
MCMetaTime  = MCMeta.plist timestamp;  PTPSerialNumber = PTPDeviceInfoDataset.plist;
```
`detect_trollstore()` heuristics: a bundle with prefix `com.apple.os.update-` (TrollStore
persistence helper), own bundle path containing `_TrollStore`, or a container-metadata UUID
anomaly. The `strstr` root-mount needle and a stat'd path are LCG-decrypted at runtime.

### Substrate tweak scan (`sub_D2EE0C`)
```c
dir = opendir("/Library/MobileSubstrate/DynamicLibraries/");
for (f in dir) if (strcasestr(f.name, ".plist")) {         // needle1 (LCG-decrypted)
    read(f, buf, 4096);
    if (strcasestr(buf, "com.apple.backboardd"))            // needle2 (LCG-decrypted)
        return f.name;                                      // tweak hooking SpringBoard/backboardd
}
```

### Jailbreak file checks (`+[JailbreakDetection isJailbroken]` @0x9E3E0, plaintext)
`/Applications/Cydia.app`, `/Library/MobileSubstrate/MobileSubstrate.dylib`, `/bin/bash`,
`/usr/sbin/sshd`, `/etc/apt`, `/usr/bin/ssh`; `sub_D2F710` adds `/var/stash/…`,
`/Applications/Blackra1n.app`; `sub_D2DE40` adds `/Library/LaunchDaemons/`. Checked via
`stat`/`fopen`/`fileExistsAtPath`. (Confirmed live: `fopen` on Cydia/bash/sshd/apt/ssh.)

### Debugger / sandbox / simulator / device
- `sub_D2FDF8`: `sysctl {CTL_KERN,KERN_PROC,KERN_PROC_PID,getpid()}` → `p_flag & P_TRACED`.
- `getppid`/`getuid` recorded in `sub_D39F98` (+164/+168) — launch-via-debugger.
- `sub_D2C5F8`: `sysctlbyname("security.mac.sandbox.sentinel")` sandbox integrity;
  `sub_D2C348`: encrypted-name `sysctlnametomib`+`sysctl`.
- `sub_D320AC`: `{CTL_HW,HW_MODEL}` device model; `sub_D31508/D317F8/D31C08/D321F0/D46F78`:
  encrypted-name `sysctlbyname` device/env readers.
- simulator: `+[GULAppEnvironmentUtil isSimulator]` (`deviceModel == x86_64|i386`).

### Hidden-syscall note (import-hiding)
Most detection sites `BL` the normal libSystem stub directly (so stub-xref still works), but
**`ptrace`, `mach_vm_read`, `proc_pidpath`, `proc_pidinfo`, `csops_audittoken`** are
`dlsym`-resolved into a `__data` pointer table (base `off_7A7C000`, consumer ~`0xafd6f4`) by
`InitFunc_64` and called through base-register indexing with **no address xref**. These, plus
the table copy of `mach_vm_read_overwrite` (`0x7a7c0c0`), are static blind spots: recovering
their call-sites needs microcode def-use slicing of the table consumers. (`csops` plain and
`mach_vm_read_overwrite` do exist as normal imports; `sub_806368` uses the latter for GOT
self-repair / anti-hook.)

~20 distinct native game-AC check functions are identified; the central orchestrator is
`sub_D39F98` (feeds the `/risk_ctl` env struct).

---

## BDGP engine (Rust) — probes P1–P6

`-[BDGPManager startAntiCheat]` @0xAC5FE0 only inits a singleton, checks a one-time gate, and
sets an enable flag; the real engine is wired through **`-[BDGPManager setUpWithConfig:]`**
@0xA367C4 → `+[BDGPExternalManager sharedManager] installWithAid:Flavor:Region:` → Rust init
`sub_AC67E4`. (`off_756AFA8` is just a Rust `Box<dyn>` drop/clone vtable, not the probes.)

| Probe | Addr | Detects |
|-------|------|---------|
| **P1** substrate scan | `sub_D2EE0C` (caller `sub_D39F98`) | tweak `.plist` targeting `com.apple.backboardd` (needles LCG-encrypted) |
| **P2** JB file checks | `+[JailbreakDetection isJailbroken]` @0x9E3E0 | Cydia / MobileSubstrate / bash (plaintext) |
| **P3** Rust JB probe | `-[BDGPManager isJailBroken]` @0xA36E64 → `sub_AC9A0C→AC9A7C→AC9AFC` | OLLVM-dispatched JB verdict (runtime-computed fn ptr) |
| **P4** dyld enumeration | dyld imports @0x89F9D38 | loaded-image / injected-dylib scan + add-image callback |
| **P5** debugger / task | `_sysctl`, `_task_info`, `_task_threads`; Rust `sub_ACD6C4/D2C348/D2E150/…` | `P_TRACED`; task_info/threads memory & thread inspection |
| **P6** simulator | `+[GULAppEnvironmentUtil isSimulator]` @0xDA6F94 | `deviceModel == x86_64|i386` |

**Report sink:** one ObjC facade `qword_878B400` = `CgpaCheckSdkClient`. Rust→ObjC bridges
`objc_msgSend(qword_878B400, "reportCheckInfo…")`:

| bridge | selector |
|--------|----------|
| `sub_BAF3A8` | `reportCheckInfoVerInfo:withSdkVer:` |
| `sub_BAF42C` | `reportCheckInfoInitInfo:withRegion:` |
| `sub_BAF448` | `reportCheckInfoDeviceInfo:withIid:` |
| `sub_BAF488` | `reportCheckInfoUserInfo:withOpenId:withRoleId:withWorldId:` |
| `sub_BAF4AC` | `reportCheckInfoHostInfo:withUpdate:` |
| `sub_BAF464` | `reportCheckInfoDownloadInfo:withName:withCache:withSha1:` |
| `sub_BAF4C8` | `reportCheckInfoLogInfo:withText:` ← the generic detection-event log |

Delivery: `-[CgpaCheckSdkClient reportCheckInfoHeartbeatInfo]` @0xB7D6FC + `loopFlushReport`
@0xB7F87C (heartbeat + periodic flush). External one-shot: `-[BDGPManager reportRiskInfo:]`
@0xA36E68 → Rust sink `loc_AC75CC`.

**String decryption — ByteDance LCG (validated):** `state = 134775813*state + 1 (mod 2^32)`;
keystream = consecutive little-endian dwords, **pre-advance**, XOR'd against ciphertext.
Verified on the P1 needles: `byte_67E2E2B` → `.plist`; `byte_67E2E40` → `com.apple.backboardd`.
Two OLLVM variants exist for log tags: CBC-XOR chained (`ks[i]=enc[i-1]^K`) and a static-key
variant.

---

## Managed il2cpp AC layer (C#)

> Names below are from an **older il2cpp dump**; Moonton renumbers/obfuscates managed classes
> per build, so treat them as **behavioral anchors**, not literals to grep in 2.2.23.

**`ACInterface`** (the core managed→native bridge, all-static) runs integrity/env probes,
formats results, and ships verdicts. Its **`ACType` enum** is the detection taxonomy:

```
1  CompleteDLLMD5   full managed-DLL (Assembly-CSharp / metadata) MD5
2  PartialDLLMD5    windowed / partial DLL MD5
3  SOAbnormal       native .so/.dylib tamper
4  CSHook           C#/IL hook detection
5  Signature        app signature / code-sign
6  PlugInstalled    cheat plugin installed (by presence)
7  PlugRuntime      cheat plugin running (at runtime)
8  MDLib            native module-load integrity
9  MetEntry         native method-entry integrity
10-12 MetEntry1/2/3  method-entry variants
13 Max
```

Probe runners `Estimate*` (dispatched via `EstimateBySwith/ByIf/ByList/All`) include
`EstimateGetSystemTime` vs `EstimateGetTimeOfDay` (time-source cross-check / speed-hack),
`EstimateMemStatistic`, `EstimateResStatistic`, `EstimateGetABI`, `EstimateAppInstalled/Runtime`,
`EstimateMDLib`, `EstimateMetEntry[1-3]`. Native shims: `MDLib`, `MetEntry*`, `CheckLib`,
`GetSign*`, `ValidateMagic`, `shadowapp`, `auth`, `metins*`.

Two battle-driven reporters (pure managed, no native string footprint):
- **`AntiCheatReporter`** (12187) — records every skill cast with intended-vs-actual direction
  and self/enemy positions → detects illegal skill targeting / skill-spam / aim-assist.
  `ReportSkillInfo(StringBuilder)` → `ShowBattleControl.SetAntiCheatReport(string)`.
- **`CheatAfkReporter`** (12189) — hashes quantized positions and counts duplicates → AFK /
  scripted-bot detection.

**Report channel:** verdicts ship via **`SendGameData(31859)`** =
`Cmd_Act_SocialConfig_GetSocialGFPId_CS` (**GFP = Game Fair Play**; dedicated id
`Cmd_GFP_GetSocialGFPId_CS = 11502`). Payload carries `mGFPData : Dictionary<uint,string>` =
**{ key = probe cmd (ACType|value), value = base64 probe result }** — the managed→server
anti-cheat evidence envelope (matches `GetIdentityMap`/`GetMagicMapData`/`GetSignMapData` shapes).

---

## Confirmed false positives (NOT anti-cheat)

Several selectors/classes match naive grep terms but are **not** game-AC — important so they
are not mistaken for live checks:

| Item | What it really is |
|------|-------------------|
| `isTheApplicationTamperedWith` @0xDCAD2C | `+[NTESVCJailbreakCheck …]` — an 8-byte `return true;` NetEase SDK stub, not BDGP's integrity check |
| `stopTrace` @0x8DC7C | `-[LDNetTraceRoute stopTrace]` — NetEase network traceroute stop (`isrunning=NO`), not anti-debug |
| `MTML` / `FBSDKModelManager` | Facebook SDK on-device ML model manager, not a Moonton integrity check |
| `Cheat : SingletonMonoBehaviour` (14168) | a developer GM/debug console (`gm`, `udp`, `ping`…), not detection |
| `PerformanceDetection` / `PreformanceStrategy` | GPU/MD5/float **benchmarking** for graphics tiering; `TestMD5Performance` is a CPU benchmark, not integrity; `m_bEmulator` is a perf-tier hint |
| `accelerate_rate*` on `LogicFramePerformanceData` | frame-pacing / logic-thread catch-up telemetry, not speedhack |
| `GSDK*` recording/voice/login, `*BanChat`/`GMBan`, Wwise `AkBank*`, BCL `Debugger*`/`SecureString`, `ZawgyiDetector` | framework/engine/SDK features, unrelated to AC |

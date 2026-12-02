# Request signing & report transport

How MLBB authenticates its GSDK/TTNet traffic and ships the anti-cheat reports. The signer is
**native** (statically linked into `UnityFramework`, segment `__BD_TEXT`), not Navi bytecode.
Two builds were confirmed to use an **identical algorithm**: 2.1.61 (plaintext strings) and
2.2.16 / 2.2.23 (OLLVM + MBA + encrypted strings).

---

## The three headers

| Header | Value |
|--------|-------|
| `X-Khronos` | `str((uint32)unix_ts)` |
| `X-SS-STUB` | `MD5(request_body)` uppercase hex — **POST only**; absent on GET (→ 16 zero bytes) |
| `X-Gorgon` | 52-char hex of the 26-byte signature over `(url, cookie, stub, khronos)` |

`X-SS-STUB` is both a standalone header **and** an input to X-Gorgon (its first 4 bytes feed
the signing buffer). All three were validated byte-for-byte against live device traffic on
2.2.23 and accepted by the production server.

---

## X-Gorgon algorithm

Builder `sub_2DA75EC` (2.1.61) / `sub_D35124` (2.2.x) returns `{X-Gorgon, X-Khronos}` from
`(url, headers)`:

1. **Assemble 20-byte input** = `md5(query)[0:4] | stub[0:4] | md5(cookie)[0:4] |
   md5(session_id)[0:4] | khronos_BE`, where
   - `query` = `absoluteString` between `?` and `#`, `CC_MD5`'d;
   - `stub` = hex-decoded `X-SS-STUB` (or 16 zeros);
   - `session_id` = cookie `session_id=` value MD5 (or zeros).
2. **Core** `sub_2DA6C58` / `sub_D339E8` — an RC4-like keystream with a **broken swap** (KSA &
   PRGA do `S[i]=S[j]` but never write back `S[j]`, so stock RC4 does **not** match). Key:
   ```c
   key[8] = { 0xD9, flags_hi, (r>>8)&0xFF, 0, (r>>16)&0xFF, (r>>24)&0xFF, flags_lo, 0 };
   // r = self-code hash (CRC poly 0x04C11DB7 over first 28 bytes of own code); per-build.
   //     r = 0x0d4326d9 for 2.1.61.
   ```
3. **Per-byte finalize**: `nibble-swap(b) ^ next_byte`, then `n ^ ~reverse_bits(t)`.
4. **Output** = 6-byte header `{0x83,0,0,0,flags_hi,flags_lo}` + 20 transformed bytes = 26 →
   hex → 52 chars. `flags` observed = 0 on device.

Reproduction: [`tools/xgorgon_reimpl.py`](../tools/xgorgon_reimpl.py)
(`sign(url, cookie, x_ss_stub, khronos, flags=0, r=0x0d4326d9)`). No per-device secret is
involved, so a valid signature can be minted entirely offline — confirmed by self-minting a
fresh `X-Gorgon` that the production server accepted (returning the module manifest).

---

## Report body transport

Reports go to `gpsdk-sg.bytegsdk.com`:
- `/game/v1/report` — session telemetry — `protobuf → zlib → XTEA-CBC` (header byte `0x02`).
- `/risk_ctl/report` — device/anti-cheat fingerprint — same, then an outer
  `AES-128-CBC(PKCS7)` layer.

Full key material, the XTEA package layout, the inner padding/CRC16 framing, and the decoded
protobuf schemas are in [structures.md](structures.md#report-wire-crypto-envelope) and
[structures.md](structures.md#gsdk-report-schema). Decryptor:
[`tools/gsdk_decrypt.py`](../tools/gsdk_decrypt.py) (`python3 -I gsdk_decrypt.py <log with
BODYB64>`), CRC16-verified end-to-end.

Module manifests are fetched with `GET /game/v1/send` (signed as above); the modules
themselves are public objects on the BytePlus TOS CDN (`*.ccf`, no signature required).

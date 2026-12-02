#!/usr/bin/env python3
"""X-Gorgon / X-Khronos reimplementation (MLBB TTNet, builds 2.1.61 & 2.2.16).
Reconstructed from static RE of sub_2DA6C58 (core) and the 20-byte input builder.
Core verified vs IDA emulation on input 00..13 (26 bytes). flags=0 default.
"""
import hashlib, struct, time

R_2161 = 0x0d4326d9   # sub_2DA6A4C self-code hash constant (per-build; 2.2.16 differs)

def _swnib(x): return ((x >> 4) | (x << 4)) & 0xff
def _revbits(x): return int(f'{x & 0xff:08b}'[::-1], 2)

def gorgon_core(data, flags=0, r=R_2161):
    key = [0xD9, (flags >> 8) & 0xff, (r >> 8) & 0xff, 0,
           (r >> 16) & 0xff, (r >> 24) & 0xff, flags & 0xff, 0]
    S = list(range(256)); j = 0
    for i in range(256):                       # KSA with BROKEN swap (S[j] not written)
        j = (j + S[i] + key[i & 7]) & 0xff
        S[i] = S[j]
    d = bytearray(data); i = j = 0; n = len(d)
    for k in range(n):                         # PRGA with same broken swap
        i = (i + 1) & 0xff; j = (j + S[i]) & 0xff
        S[i] = S[j]
        d[k] ^= S[(S[i] + S[j]) & 0xff]
    # final transform: nibble-swap ^ next byte, then n ^ ~revbits
    t = _swnib(d[0]) ^ (d[1] if n >= 2 else 0)
    d[0] = (n ^ ~_revbits(t)) & 0xff; first = d[0]
    for k in range(n - 1):
        nxt = d[k + 2] if k + 2 < n else (first if k == n - 2 else 0)
        t = _swnib(d[k + 1]) ^ nxt
        d[k + 1] = (n ^ ~_revbits(t)) & 0xff
    hdr = bytes([0x83, 0x00, 0, 0, (flags >> 8) & 0xff, flags & 0xff])
    return hdr + bytes(d)

def _md5_4(b): return hashlib.md5(b).digest()[:4]

def ss_stub(body):
    """X-SS-STUB = MD5(request body), uppercase hex (verified on live POSTs)."""
    return hashlib.md5(body if isinstance(body, (bytes, bytearray)) else body.encode()).hexdigest().upper()


def build_input20(url, x_ss_stub, cookie, khronos):
    # query = substring of absoluteString between '?' and '#'
    q = ''
    if '?' in url:
        q = url.split('?', 1)[1].split('#', 1)[0]
    p_query = _md5_4(q.encode())
    # stub: hex-decode x-ss-stub (32 hex -> 16 bytes); take [0:4]; else zeros
    if x_ss_stub and len(x_ss_stub) == 32:
        try: p_stub = bytes.fromhex(x_ss_stub)[:4]
        except ValueError: p_stub = b'\0\0\0\0'
    else:
        p_stub = b'\0\0\0\0'
    p_cookie = _md5_4(cookie.encode()) if cookie else b'\0\0\0\0'
    sid = ''
    if cookie:
        for part in cookie.replace(' ', '').split(';'):
            if part.startswith('session_id='):
                sid = part[len('session_id='):]; break
    p_sid = _md5_4(sid.encode()) if sid else b'\0\0\0\0'
    kb = struct.pack('>I', khronos & 0xffffffff)
    return p_query + p_stub + p_cookie + p_sid + kb

def sign(url, cookie=None, x_ss_stub=None, body=None, khronos=None, flags=0, r=R_2161):
    if body is not None and x_ss_stub is None: x_ss_stub = ss_stub(body)
    if khronos is None: khronos = int(time.time())
    inp = build_input20(url, x_ss_stub, cookie, khronos)
    g = gorgon_core(inp, flags, r)
    out = {'X-Gorgon': g.hex(), 'X-Khronos': str(khronos), '_input20': inp.hex()}
    if x_ss_stub: out['X-SS-STUB'] = x_ss_stub
    return out

if __name__ == '__main__':
    tv = bytes(range(0x14))            # 00..13 test vector (20 bytes)
    out = gorgon_core(tv, 0)
    print('core(00..13, flags=0) =', out.hex(), f'({len(out)} bytes)')
    print('core(00..13, flags=0x61) =', gorgon_core(tv, 0x61).hex())
    print()
    print('full sign example:')
    import json
    print(json.dumps(sign(
        url='https://api.mobilelegends.com/sdk/api/1/user/login?aid=123&region=US',
        cookie='session_id=DEADBEEF1234; uid=42',
        x_ss_stub='00112233445566778899aabbccddeeff',
        khronos=1788342639, flags=0), indent=2))

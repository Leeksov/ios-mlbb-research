import sys,base64,re,struct,zlib,hashlib,subprocess
LOG=sys.argv[1]
AES_KEY=hashlib.sha1(b"6571").hexdigest()[:32]
AES_IV =hashlib.sha1(b"2.7.0").hexdigest()[:32]
XK=[0x0101BADF,0x00DBADF0,0x0D0101CC,0x010101DD]
M=0xffffffff
def xtea_dec(v0,v1,rounds):
    d=0x9E3779B9; s=(d*rounds)&M
    for _ in range(rounds):
        v1=(v1-((((v0<<4)&M ^ v0>>5)+v0 ^ (s+XK[(s>>11)&3]))&M))&M
        s=(s-d)&M
        v0=(v0-((((v1<<4)&M ^ v1>>5)+v1 ^ (s+XK[s&3]))&M))&M
    return v0,v1
def xtea_cbc_dec(ct, iv0):
    rounds=32+8*(iv0%5)
    iv=struct.pack('<I',iv0)+b'\xcd\xab\x00\x00'
    prev=iv; out=bytearray()
    for i in range(0,len(ct),8):
        blk=ct[i:i+8]
        v0,v1=struct.unpack('>II',blk)
        d0,d1=xtea_dec(v0,v1,rounds)
        pt=struct.pack('>II',d0,d1)
        out+=bytes(a^b for a,b in zip(pt,prev))
        prev=blk
    return bytes(out)
def aes_cbc_dec(data):
    r=subprocess.run(["openssl","enc","-d","-aes-128-cbc","-K",AES_KEY,"-iv",AES_IV,"-nopad"],
                     input=data,capture_output=True)
    return r.stdout
def unwrap_xtea_pkg(pkg):            # [hdr:1][ct][iv0 LE32]
    ct=pkg[1:-4]; iv0=struct.unpack('<I',pkg[-4:])[0]
    pt=xtea_cbc_dec(ct,iv0)
    # find zlib stream
    for off in range(0,min(len(pt),12)):
        if pt[off]==0x78 and pt[off+1] in (0x01,0x9c,0xda):
            try: return zlib.decompressobj().decompress(pt[off:]), off, iv0
            except Exception: pass
    return None, None, iv0
def read_varint(d,i):
    r=s=0
    while i<len(d):
        b=d[i]; i+=1; r|=(b&0x7f)<<s
        if not b&0x80: return r,i
        s+=7
    return None,i
def pb(d,depth=0):
    out=[]; i=0
    while i<len(d):
        t,i=read_varint(d,i)
        if t is None: break
        f=t>>3; wt=t&7
        if f==0 or wt in (3,4,6,7): break
        if wt==0: v,i=read_varint(d,i); out.append((f,'int',v))
        elif wt==2:
            ln,i=read_varint(d,i)
            if ln is None or i+ln>len(d): break
            sub=d[i:i+ln]; i+=ln
            if sub and all(32<=c<127 or c in (9,10,13) for c in sub): out.append((f,'str',sub.decode('latin1')))
            elif depth<4 and sub:
                n=pb(sub,depth+1); out.append((f,'msg',n) if n else (f,'bytes',sub.hex()[:40]))
            else: out.append((f,'bytes',sub.hex()[:40]))
        elif wt==5: out.append((f,'i32',struct.unpack('<I',d[i:i+4])[0])); i+=4
        elif wt==1: out.append((f,'i64',struct.unpack('<Q',d[i:i+8])[0])); i+=8
    return out
def show(n,ind=2):
    for f,t,v in n:
        if t=='msg': print(' '*ind+f"f{f} {{"); show(v,ind+2); print(' '*ind+'}')
        else: print(' '*ind+(f"f{f} {t}: {v!r}")[:200])

txt=open(LOG).read()
for b in txt.split("===== "):
    if 'BODYB64=' not in b: continue
    url=b.split('\n',1)[0]
    ep=url.split('?')[0].split('/',3)[-1]
    body=base64.b64decode(re.search(r'BODYB64=(\S+)',b).group(1))
    print("\n"+"#"*70); print("EP:",ep,"len",len(body))
    pkg=body
    if 'risk_ctl' in ep:
        aes_pt=aes_cbc_dec(body)
        # strip PKCS7
        if aes_pt and 1<=aes_pt[-1]<=16: aes_pt=aes_pt[:-aes_pt[-1]]
        print("  AES-CBC decrypted:",len(aes_pt),"bytes, head",aes_pt[:8].hex())
        pkg=aes_pt
    data,off,iv0=unwrap_xtea_pkg(pkg)
    print(f"  XTEA iv0={iv0:#x} rounds={32+8*(iv0%5)} zlib@+{off}")
    if data is None: print("  !! zlib not found"); continue
    print(f"  INFLATED protobuf: {len(data)} bytes")
    print("  --- strings ---")
    for m in re.finditer(rb'[\x20-\x7e]{3,}',data): print("   ",m.group().decode()[:120])
    print("  --- protobuf ---")
    show(pb(data))

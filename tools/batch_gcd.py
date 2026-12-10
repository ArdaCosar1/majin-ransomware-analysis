#!/usr/bin/env python3
"""Batch-GCD (Heninger ve ark.): birden çok RSA modülü arasında ortak asal çarpan arar.
Girdi: her satırda bir 'etiket<TAB>modül(hex)' ya da PEM açık/özel anahtar dosyaları.
Ortak çarpan bulunursa ilgili modül çarpanlarına ayrılır ve özel üs hesaplanabilir."""
import sys, math, glob
from cryptography.hazmat.primitives import serialization

def load(paths):
    out = []
    for p in paths:
        data = open(p, 'rb').read()
        if b'-----BEGIN' in data:
            import re
            for m in re.finditer(rb'-----BEGIN ([A-Z ]*)KEY-----.*?-----END \1KEY-----', data, re.S):
                blk = m.group()
                try: k = serialization.load_pem_private_key(blk, None).public_key()
                except Exception:
                    try: k = serialization.load_pem_public_key(blk)
                    except Exception: continue
                out.append((f"{p}@{m.start()}", k.public_numbers().n))
        else:
            for line in data.decode().splitlines():
                if '\t' in line:
                    lab, h = line.split('\t', 1); out.append((lab, int(h.strip(), 16)))
    return out

def batch_gcd(ns):
    # ürün ağacı
    tree = [ns]
    while len(tree[-1]) > 1:
        l = tree[-1]; tree.append([l[i] * l[i + 1] if i + 1 < len(l) else l[i] for i in range(0, len(l), 2)])
    rems = tree.pop()
    while tree:
        l = tree.pop(); rems = [rems[i // 2] % (l[i] ** 2) for i in range(len(l))]
    return [math.gcd(r // n, n) for r, n in zip(rems, ns)]

if __name__ == '__main__':
    items = load(sys.argv[1:])
    uniq = {}
    for lab, n in items: uniq.setdefault(n, []).append(lab)
    ns = list(uniq)
    print(f"{len(items)} anahtar, {len(ns)} benzersiz modül")
    if len(ns) < 2: print("Karşılaştırma için en az iki farklı modül gerekir."); sys.exit(0)
    found = False
    gs = batch_gcd(ns)
    for i, (n, g) in enumerate(zip(ns, gs)):
        if g == n:  # modül iki çarpanını da başkalarıyla paylaşıyor: ikili gcd ile ayır
            g = next((math.gcd(n, m) for j, m in enumerate(ns) if j != i and 1 < math.gcd(n, m) < n), n)
        if 1 < g < n:
            found = True; print(f"ORTAK ÇARPAN: {uniq[n]} → p = {g:x}"[:200])
    print("Ortak asal çarpan bulundu." if found else "Ortak asal çarpan yok (anahtarlar birbirinden bağımsız üretilmiş).")

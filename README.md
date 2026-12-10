# Majinahanashi (MAJIN) Fidye Yazılımı Analizi

![TLP:CLEAR](https://img.shields.io/badge/TLP-CLEAR-white?labelColor=1B1E23)
![Analiz](https://img.shields.io/badge/analiz-statik-informational?labelColor=1B1E23)
![Python](https://img.shields.io/badge/python-3.9%2B-blue?labelColor=1B1E23)

Majinahanashi (MAJIN) fidye yazılımının Windows şifreleyicisi üzerine statik analiz, anahtarlı çözme ve **anahtarsız kısmi kurtarma** aracı, YARA ve Sigma kuralları.

> **Öne çıkan bulgu:** MAJIN, 300 MB'tan büyük dosyaların tamamını değil, yalnızca birkaç şeridini şifreliyor. 1 GB üstü bir dosyanın varsayılan ayarda **%85'i**, hızlı kipte **%91 ile %99,9'u** şifresiz kalıyor ve anahtar olmadan kurtarılabiliyor.

![10 GB'lık bir dosyada şifrelenen şeritler](docs/serit_kipi.png)

*[English summary below](#english-summary)*

---

## İçerik

| Klasör | İçerik |
|---|---|
| [`report/`](report/) | Tam teknik rapor, ZYA-2026-12 (PDF, TLP:CLEAR) |
| [`tools/majin_decrypt.py`](tools/majin_decrypt.py) | Anahtarla çözme, şifreli bölge haritası, anahtarsız kısmi kurtarma |
| [`tools/batch_gcd.py`](tools/batch_gcd.py) | RSA modülleri arasında ortak asal çarpan taraması (batch-GCD) |
| [`rules/majin.yar`](rules/majin.yar) | 3 YARA kuralı: şifreleyici, şifreli dosya, EDR susturma modülü |
| [`rules/majin_sigma.yml`](rules/majin_sigma.yml) | 7 Sigma kuralı: servis, dosyalar, kurtarma engelleme, kayıt defteri, WFP, uzak servis |
| [`iocs/iocs.csv`](iocs/iocs.csv) | Göstergeler |
| [`tests/test_serit.py`](tests/test_serit.py) | Şerit kipi için sentetik uçtan uca test |

## Temel bulgular

**Kriptografi.** Her dosya `CryptGenRandom` ile üretilen rastgele bir AES-256-CTR anahtarı ve 8 baytlık nonce ile şifreleniyor. Anahtar, nonce ve şerit bilgisi 64 baytlık bir `SCT2` yapısında toplanıyor ve kurbana özel RSA-2048 anahtarıyla (PKCS#1 v1.5) sarılıyor. Dosyanın sonu şöyle:

```
[ AES-256-CTR içerik ][ 256 bayt RSA bloğu, CryptoAPI ters bayt sırası ][ "ENCRYPTEDAES256!" ]
```

Biçim, anonimleştirilmiş gerçek bir şifreli disk imajının saldırganın programı kullanılmadan çözülmesiyle doğrulandı. Doğrulama dört ayrı kontrolle yapıldı: VHD alt bilgisi, sağlama toplamı, MBR imzası ve kalan alanın boş olması.

**Şerit kipi.** 300 MB'tan (`0x12C00000`) büyük dosyalarda yalnızca şeritler şifreleniyor:

| Dosya boyutu | Şifresiz kalan (varsayılan, 5 şerit) | Şifresiz kalan (`--fast`, 3 şerit) |
|---|---|---|
| 0,5 GB | %70,7 | %82,4 |
| 1 GB | %85 | %91,2 |
| 10 GB | %85 | %97 |
| 100 GB | %85 | %99,1 |
| 1 TB | %85 | %99,9 |

Formül iki ayrı derlemede (Windows C ve Linux Go yapısı) birebir aynı çıktı.

**Anahtarsız tam çözme yok.** Rastgele sayı üreteci, RSA anahtar kalitesi (Fermat, Wiener, Pollard p−1, küçük çarpanlar), iki kurbanın modülleri arasında ortak asal çarpan (batch-GCD) ve anahtar akışı tekrarı test edildi; hepsi negatif.

**EDR'yi susturma.** Güvenlik ürünleri öldürülmüyor; Windows Filtering Platform'a `FWPM_FILTER_FLAG_PERSISTENT` bayrağıyla engelleme filtreleri ekleniyor ve WMI üzerinden saniyede 8 bitlik QoS kısıtlaması uygulanıyor. WFP filtreleri yeniden başlatmada silinmiyor, elle temizlenmeleri gerekiyor.

**Yayılma varsayılan olarak açık.** Şifreleyici yerel alt ağı tarıyor ve gizli yönetici paylaşımları (`C$`, `D$`) dahil tüm disk paylaşımlarını ilk makineden ağ üzerinden şifreliyor. Şifreleyicinin hiç çalışmadığı sunucularda da şifreli dosya bulunabilir. `--spread` bunun yerine kendini `ADMIN$` üzerinden kopyalayıp `majinSvc` servisi olarak başlatıyor.

**Hazırlık aşaması.** `vssadmin delete shadows`, `reagentc /disable`, `bcdedit` (recoveryenabled, bootstatuspolicy), `powercfg /hibernate off`, `wevtutil cl`, her sürücü için `fsutil usn deletejournal` ve `SystemRestore` kapatma. Bulgular herkese açık bir [Triage](https://tria.ge/261014-ll8srsbs4r) sandbox raporuyla karşılaştırıldı; komutlar birebir aynı sırada görülüyor.

Ayrıntılar, MITRE ATT&CK eşlemesi ve önlemler için [tam rapora](report/ZYA-2026-12_Majinahanashi.pdf) bakın.

## Kurulum

```bash
git clone https://github.com/ArdaCosar1/majin-ransomware-analysis.git
cd majin-ransomware-analysis
pip install -r tools/requirements.txt
```

## Kullanım

Araç orijinal dosyaya hiçbir zaman yazmaz; çıktıyı ayrı bir klasöre üretir. **Her zaman şifreli dosyaların bir kopyası üzerinde çalışın.**

**Anahtarsız: hangi bölgeler şifreli?**

```bash
python3 tools/majin_decrypt.py map dosya.vhdx.majin
```

Dosyayı tarayıp yüksek entropili bölgeleri bulur ve sonucu koddaki şerit formülüyle karşılaştırır. Eşleşme kesinse şerit sınırları bayt düzeyinde bilinir.

**Anahtarsız: şifresiz kısımları kurtar**

```bash
python3 tools/majin_decrypt.py salvage dosya.vhdx.majin -o kurtarilan/
```

Şifreli şeritleri sıfırlar, geri kalanı olduğu gibi yazar. Çıktı, dosya türüne uygun onarım araçlarıyla (disk imajı için dosya sistemi kurtarma, veritabanı için onarım araçları) işlenebilir.

**Anahtarla tam çözme**

```bash
python3 tools/majin_decrypt.py info    --key kurban.pem dosya.majin
python3 tools/majin_decrypt.py decrypt --key kurban.pem dosya.majin -o cozulen/
```

Özel anahtar PEM biçiminde verilir. Bu depoda hiçbir gerçek anahtar bulunmaz.

**Batch-GCD**

```bash
python3 tools/batch_gcd.py moduller.tsv     # her satır: etiket<TAB>modül(hex)
python3 tools/batch_gcd.py anahtarlar/*.pem
```

## Test

```bash
python3 tests/test_serit.py --mb 400 --profil varsayilan
python3 tests/test_serit.py --mb 400 --profil hizli
```

Test, şifreleyicinin şerit döngüsünü koddan bağımsız olarak yeniden yazan küçük bir emülatörle rastgele anahtarlı bir dosya üretir. Ardından anahtarla çözmenin orijinali bayt bayt geri verdiğini ve anahtarsız kurtarmada şifresiz bölgelerin birebir korunduğunu denetler. Gerçek fidye yazılımı kullanılmaz.

## Tespit kuralları

```bash
yara -r rules/majin.yar /taranacak/klasor
```

- **YARA:** Diğer fidye yazılımı aileleri ve sistem dosyaları dahil 1.943 dosyada yanlış alarm vermedi.
- **Sigma:** Yedi kuralın hepsi pySigma'da hatasız ayrıştırılıyor, ama bir SIEM'de denenmedi. WFP kuralının çalışması için "Filtering Platform Policy Change" denetimi açık olmalı.

## Yöntem ve sınırlar

- Hiçbir örnek tarafımızdan çalıştırılmadı. Analiz Ghidra decompile çıktısı, ikili dosyaların doğrudan incelenmesi ve gerçek bir şifreli dosya üzerinde yapıldı.
- Çalışma, kendi kurduğum yapay zekâ destekli bir analiz düzeniyle yürütüldü. Bulgular gerçek veri, sentetik testler ve herkese açık sandbox sonuçlarıyla doğrulandı.
- Şerit kipi oranları koddan hesaplandı ve sentetik dosyalarda doğrulandı; **gerçek büyük bir şifreli dosyada denenmedi.**
- İlk erişim ve dağıtım aşaması kapsam dışında. ESXi'ye özgü bir şifreleyici incelenmedi.
- Kurban bilgileri anonimleştirildi; kurbana özel hiçbir gösterge, anahtar ya da dosya bu depoda yer almıyor.

## Sorumluluk reddi

Bu depo yalnızca savunma, olay müdahale ve eğitim amaçlıdır. İçinde zararlı yazılım örneği yoktur. Araçlar veri kurtarma içindir ve garanti verilmeden sunulur. Gerçek bir olayda önce dosyaların kopyasını alın ve mümkünse bir olay müdahale ekibiyle çalışın.

## Lisans

Kod ve kurallar [MIT Lisansı](LICENSE) ile sunulur.

---

## English summary

Static analysis of the **Majinahanashi (MAJIN)** ransomware Windows encryptor, with a decryption and **keyless partial recovery** tool, plus YARA and Sigma rules. The full report is in Turkish.

- **Crypto:** per-file AES-256-CTR (key and nonce from `CryptGenRandom`), wrapped with a victim-specific RSA-2048 key (PKCS#1 v1.5, CryptoAPI byte order). The file ends with a 256-byte RSA block followed by the `ENCRYPTEDAES256!` marker. Verified by decrypting a real (anonymized) encrypted disk image without running the malware.
- **Stripe mode:** files larger than 300 MB are only partially encrypted. For files over 1 GB, **85%** stays unencrypted by default and **91–99.9%** with `--fast`. That data is recoverable without the key (`majin_decrypt.py map` / `salvage`).
- **No keyless full decryption:** RNG, RSA key quality and cross-victim shared factors (batch-GCD) were tested; all negative.
- **EDR silencing:** persistent WFP block filters and an 8 bit/s QoS throttle instead of killing agents. The WFP filters survive reboots.
- **Spreading is on by default:** the encryptor scans local subnets and encrypts every reachable disk share, including hidden admin shares, from the first host. `--spread` switches to remote service deployment via `ADMIN$`.
- Behaviour was cross-checked against a public Triage sandbox run.

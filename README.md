# Güvenli Haberleşme Projesi

Karadeniz Teknik Üniversitesi Of Teknoloji Fakültesi Yazılım Mühendisliği Bölümü Kriptoloji dersi (Dr. Hakan AYDIN) projesi.

Bir sunucu ve iki istemciden oluşan bir haberleşme uygulamasıdır. İstemciler birbirine doğrudan bağlanmaz: her mesaj önce sunucuya gider, sunucu onu diğer istemciye iletir. Kullanıcı klavyeden metin ya da bilgisayarındaki bir PDF dosyasını gönderebilir.

- **Güvensiz mod:** Metin ve dosya şifrelenmeden gider; Wireshark'ta içerik açıkça okunur.
- **Güvenli mod:** İstemci ile sunucu önce bir AES-128 anahtarı paylaşır, sonra metin ve dosya parçaları AES-128-CBC ile şifrelenerek gönderilir. Anahtar dört yöntemden biriyle paylaşılır: **RSA-2048, Diffie-Hellman 2048, ECC (ECDH P-256), Kyber (ML-KEM-768)**. Bu yöntemler veriyi değil, yalnızca AES anahtarını taşımak için kullanılır.
- AES hem kütüphaneyle hem de **kütüphanesiz (manuel)** olarak kodlanmıştır; iki uygulama birbirinin şifrelediğini çözebilir.

## 👥 Grup Üyeleri ve Görev Dağılımı

| Üye | Öğrenci No | Görev |
|---|---|---|
| **Tahir Buğrahan Gök (Lider)** | 449208 | Asimetrik kriptografi (RSA, DH, ECC, Kyber) ve el sıkışmaların entegrasyonu, performans ölçümleri (`olcum.py`), proje raporu |
| **Muhammed Safa Karaaslan** | 445883 | Ağ ve sunucu altyapısı, soket programlama, istemciler arası veri yönlendirme, sunucu mantığı |
| **Kadir Avcı** | 445875 | Kütüphanesiz AES (S-box, round yapısı vb.), kütüphaneli sürümle karşılaştırma, istemci arayüzü (GUI/CLI) |

## 💻 Platform ve Teknolojiler

- **Dil:** Python (3.10 veya üstü; geliştirme ve ölçümler Python 3.14 ile yapıldı)
- **Platform:** Masaüstü uygulaması (Windows 11 üzerinde test edildi)
- **Kütüphaneler:** `cryptography` 50.0.2 (RSA-OAEP, DH, ECDH, ML-KEM-768, HKDF, AES), `tkinter` (Python ile birlikte gelir)
- **Araçlar:** Wireshark 4.6 (paket analizi), `reportlab` (yalnızca raporu üretmek için)

## 📁 Dosya Yapısı

| Dosya / klasör | Açıklama |
|---|---|
| `server.py` | Sunucu. 65432 numaralı TCP portunu dinler, mesajları diğer istemciye iletir |
| `client_gui.py` | İstemcinin grafik arayüzü (tkinter) |
| `client.py` | İstemcinin terminal sürümü |
| `istemci_cekirdek.py` | İstemcinin ağ katmanı ve el sıkışmaları (arayüz ve terminal istemcisi ortak kullanır) |
| `protokol.py` | Sunucu ve istemcinin ortak mesaj çerçeveleme kuralları |
| `sifreleme.py` | Kütüphaneli AES-128-CBC |
| `aes_manual.py`, `sifreleme_manuel.py` | Kütüphanesiz (manuel) AES-128-CBC |
| `aes_compare.py`, `aes_farklar.py` | Manuel ve kütüphaneli AES karşılaştırması; mod, IV ve dolgu farkları |
| `olcum.py` | Dört anahtar dağıtım yönteminin performans ölçümü |
| `RSA.py`, `DH.py`, `ECC.py`, `Kyber.py` | Yöntemlerin ilk, ayrı ayrı ölçüm betikleri |
| `test_aes_manual.py`, `test_uctan_uca.py` | Birim ve uçtan uca testler |
| `wireshark_sunucu/`, `wireshark_istemci1/`, `wireshark_istemci2/` | Her mod için `.pcapng` kayıtları ve ekran görüntüleri |
| `rapor/` | Proje raporu (PDF) ve raporu üreten betik |

## ⚙️ Kurulum

Bu adımlar **sunucu ve istemci olarak kullanılacak her bilgisayarda** yapılır.

1. [Python](https://www.python.org/downloads/) kurun (3.10 veya üstü). Windows'ta kurulumda **"Add python.exe to PATH"** seçeneğini işaretleyin.
2. Projeyi indirin:
   ```
   git clone https://github.com/TahirGok/Kriptoloji.git
   cd Kriptoloji
   ```
3. Gerekli paketleri kurun:
   ```
   pip install -r requirements.txt
   ```
   Kyber (ML-KEM-768) için ek kütüphane gerekmez; `cryptography` 47 ve sonraki sürümlerde yerleşiktir. Eski bir `cryptography` sürümü kuruluysa Kyber seçeneği listede görünmez.
4. Paket kaydı alınacaksa [Wireshark](https://www.wireshark.org/download.html) kurun (kurulumda Npcap seçili kalsın).

## 🖥️ Hangi Bilgisayarda Ne Çalışır?

Sistem en az iki bilgisayarda çalıştırılır. Bütün bilgisayarlar **aynı ağa** (aynı Wi-Fi ya da telefon hotspot'u) bağlı olmalıdır. Projenin Wireshark kayıtları üç bilgisayarla alınmıştır:

| Bilgisayar | Çalıştırılan program | Kayıtlardaki IP |
|---|---|---|
| A – Sunucu | `python server.py` | 172.20.10.3 |
| B – İstemci 1 | `python client_gui.py` | 172.20.10.2 |
| C – İstemci 2 | `python client_gui.py` | 172.20.10.5 |

İki bilgisayar varsa: bir bilgisayarda sunucu, diğerinde iki istemci penceresi açılır.

> **Not:** İstemci, sunucuyla aynı bilgisayarda çalışırsa uygulama yine çalışır; ancak trafik Wi-Fi kartından değil bilgisayarın içinden (loopback) geçtiği için Wireshark'ın Wi-Fi arayüzünde görünmez. Kayıt alınacaksa istemcileri sunucudan farklı bilgisayarlarda çalıştırın.

## ▶️ Çalıştırma

### 1. Sunucu (Bilgisayar A)

```
python server.py
```

Sunucu açılınca istemcilerin gireceği adresi yazar:

```
Sunucu 0.0.0.0:65432 adresinde dinleniyor...
Aynı ağdaki diğer bilgisayarlar istemcide şu adresi girmeli: 172.20.10.3
```

DH parametreleri sunucu açılırken arka planda üretilir (birkaç saniye ile 20 saniye arası). Bu sırada diğer yöntemlerle bağlanılabilir; ilk DH bağlantısı parametreler hazır olana kadar bekler.

Sunucu bütün olayları zaman damgasıyla `sunucu_gunlugu.txt` dosyasına, aldığı PDF'leri `sunucu_dosyalari/` klasörüne kaydeder.

### 2. İstemciler (Bilgisayar B ve C)

```
python client_gui.py
```

1. **Sunucu IP** kutusuna sunucunun yazdığı adresi girin (port 65432 kalsın).
2. **Güvenli mod** ya da **Güvensiz mod** seçin.
3. Güvenli modda **anahtar yöntemini** (RSA-2048, ECC, DH-2048, Kyber) ve **AES uygulamasını** (Kütüphaneli / Manuel) seçin.
4. **Bağlan**'a basın. Mesajı alttaki kutuya yazıp **Gönder**'e, dosya için **PDF Gönder**'e basın.

Gelen PDF'ler `gelen_dosyalar/` klasörüne kaydedilir (**Gelen Dosyalar** butonu klasörü açar). Her istemci kendi anahtarıyla çalıştığı için iki istemci farklı yöntem ya da farklı AES uygulaması seçebilir.

**Terminal istemcisi:**

```
python client.py 172.20.10.3
```

Program modu, yöntemi ve AES uygulamasını sorar. Mesaj yazıp Enter'a basın; PDF için `/dosya <PDF yolu>`, çıkmak için `cikis` yazın.

### 🔧 Bağlanamıyorsanız (Windows)

İstemci "yanıt gelmedi (zaman aşımı)" hatası veriyorsa sunucu bilgisayarındaki güvenlik duvarı bağlantıyı engelliyordur. Telefon hotspot'u Windows'ta genellikle **Ortak** ağ sayılır.

1. Sunucu bilgisayarında **yönetici olarak** açılan komut isteminde:
   ```
   netsh advfirewall firewall add rule name="Kriptoloji 65432" dir=in action=allow protocol=TCP localport=65432
   ```
2. **"Uygulamaya Windows Güvenlik Duvarı üzerinden izin ver"** ekranında **Ayarları değiştir**'e basın ve bütün **Python** satırlarında **Özel** ve **Ortak** kutularını işaretleyin.
3. İstemcide girilen IP'nin sunucunun **Wi-Fi** bağdaştırıcısına ait olduğundan emin olun (`ipconfig` çıktısında sanal bağdaştırıcıların, ör. VirtualBox 192.168.56.x, adresleri de görünür).

## 📊 Ölçüm, Test ve Rapor

Proje klasöründe çalıştırılır (ağ gerekmez):

| Komut | Ne yapar? |
|---|---|
| `python olcum.py` | Dört yöntemin anahtar üretim süresi, anahtar değişim süresi ve paket boyutunu 10 ölçümün ortalamasıyla ölçer; `olcum_sonuclari.csv` ve `olcum_ham.csv` dosyalarını yazar (`-n 20` ile ölçüm sayısı değişir) |
| `python aes_compare.py` | Aynı girdi için manuel ve kütüphaneli AES çıktısını karşılaştırır (`--mode cbc`, `--hiz-testi 256` gibi seçenekleri vardır, `--help` ile görülür) |
| `python aes_farklar.py` | FIPS-197 test vektörü ile çalışma modu, IV ve dolgu farklarını gösterir |
| `python -m unittest test_aes_manual test_uctan_uca -v` | Bütün testleri çalıştırır (uçtan uca testler sunucuyu kendisi başlatır; 65432 portu boş olmalıdır) |
| `python rapor/rapor_olustur.py` | Raporu `olcum_sonuclari.csv` ve ekran görüntülerinden yeniden üretir (önce `pip install reportlab`) |

Rapor: [`rapor/Kriptoloji_Proje_Raporu.pdf`](rapor/Kriptoloji_Proje_Raporu.pdf)

## 🔍 Wireshark Kayıtları

Haberleşme **TCP 65432** portu üzerinden yapılır. Kayıtlar üç bilgisayarda aynı anda, Wi-Fi arayüzünde `tcp port 65432` yakalama filtresiyle alınmıştır. Her mod için ayrı bir oturum yapılmış, iki istemci karşılıklı mesaj göndermiş ve bir PDF aktarılmıştır.

| Mod | `wireshark_sunucu/` | `wireshark_istemci1/` | `wireshark_istemci2/` |
|---|---|---|---|
| Güvensiz | `guvensiz_mod_sunucu.pcapng` | `guvensiz_mod_istemci1.pcapng` | `guvensiz_mod_istemci2.pcapng` |
| RSA-2048 | `guvenli_rsa_sunucu.pcapng` | `guvenli_rsa_istemci1.pcapng` | `guvenli_rsa_istemci2.pcapng` |
| ECC (ECDH) | `guvenli_ecc_sunucu.pcapng` | `guvenli_ecc_istemci1.pcapng` | `guvenli_ecc_istemci2.pcapng` |
| DH-2048 | `guvenli_dh_sunucu.pcapng` | `guvenli_DH_istemci1.pcapng` | `guvenli_dh_istemci2.pcapng` |
| Kyber | `guvenli_kyber_sunucu.pcapng` | `guvenli_Kyber_istemci1.pcapng` | `guvenli_kyber_istemci2.pcapng` |

Ekran görüntüleri `wireshark_istemci2/ws_*.png` dosyalarındadır. Depo kökündeki `guvensiz_mod.pcapng`, projenin erken aşamasında tek bilgisayarda alınmış eski kayıttır.

**İnceleme:** Kaydı Wireshark'ta açın, görüntüleme filtresine `tcp.port == 65432` yazın, bir pakete sağ tıklayıp **Follow → TCP Stream** (Takip Et → TCP Akışı) seçin.

- **Güvensiz modda** mesajlar, PDF'in adı ve içeriği (`%PDF-`) açıkça okunur.
- **Güvenli modda** yalnızca açık anahtarlar görünür, sonrası okunamaz. El sıkışma boyutları ölçümlerle aynıdır: RSA 455 / 260 B, ECC 182 / 182 B, DH ~805 / ~805 B, Kyber 1188 / 1092 B (sunucu→istemci / istemci→sunucu).

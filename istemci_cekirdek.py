"""İstemcinin ağ katmanı. Hem terminal istemcisi (client.py) hem de arayüz (client_gui.py) bunu kullanır.

Kullanım:

    from istemci_cekirdek import IstemciBaglantisi, BaglantiHatasi

    def olay(tur, metin):          # tur: "sistem", "gelen" ya da "hata"
        print(tur, metin)          # ARAYÜZDE: self.after(0, self.mesaj_ekle, metin, tur)  (aşağıdaki nota bak)

    bag = IstemciBaglantisi(olay)
    bag.baglan("192.168.1.20", 65432, guvenli=True, yontem="2", aes_modulu="sifreleme")
    bag.metin_gonder("merhaba")
    bag.dosya_gonder("C:/belgeler/rapor.pdf")
    bag.kapat()

NOT (tkinter): olay() geri çağrısı, gelen mesajları dinleyen ayrı bir iş parçacığından çağrılır.
tkinter bileşenlerine başka iş parçacığından doğrudan dokunulmaz, bu yüzden arayüzde geri çağrıyı
self.after(0, ...) ile ana iş parçacığına aktarın. Uzun sürebilen dosya_gonder() da arayüzü
dondurmasın diye ayrı bir threading.Thread içinde çağrılmalıdır.
"""
import hashlib
import importlib
import json
import os
import socket
import threading
import warnings

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import dh
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
try:
    # ML-KEM (Kyber) cryptography 47+ sürümünde yerleşik gelir; ek kütüphane gerekmez.
    from cryptography.hazmat.primitives.asymmetric import mlkem
except ImportError:
    mlkem = None

from protokol import (
    TIP_METIN, TIP_DOSYA_BASLA, TIP_DOSYA_PARCA, TIP_DOSYA_BITIR,
    SECIM_GUVENSIZ, ONAY_TAMAM, ONAY_RED,
    MAX_DOSYA, DOSYA_PARCA_BOYUTU, PDF_IMZASI,
    mesaj_al, mesaj_gonder, guvenli_dosya_adi, benzersiz_yol,
    anahtar_gonder, anahtar_al,
)

# cryptography, Diffie-Hellman'ı "eski yöntem" diye işaretleyip her kullanımda uyarı verir.
# Proje dokümanı DH'yi istediği için kullanıyoruz; konsolu kirletmesin diye yalnızca bu uyarı gizlenir.
warnings.filterwarnings("ignore", message=r".*Diffie-Hellman.*")

VARSAYILAN_PORT = 65432
GELEN_KLASOR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "gelen_dosyalar")

# İstemcinin seçebileceği AES uygulamaları (ikisi de aynı paket biçimini kullanır: IV + şifreli veri)
AES_MODULLERI = {"sifreleme": "Kütüphaneli AES", "sifreleme_manuel": "Manuel AES"}


class BaglantiHatasi(Exception):
    """Bağlanılamadı, el sıkışma başarısız oldu ya da bağlantı koptu."""


# ---------------------------------------------------------------------------
# El sıkışma fonksiyonları (Tahir'in yazdığı kod, client.py'den buraya taşındı)
# ---------------------------------------------------------------------------
def client_rsa_handshake(sock):
    """Sunucudan gelen açık anahtarı alır, AES anahtarı üretip şifreleyerek geri yollar."""
    public_key_bytes = anahtar_al(sock)
    server_public_key = serialization.load_pem_public_key(public_key_bytes)

    aes_key = os.urandom(16)

    encrypted_aes_key = server_public_key.encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    anahtar_gonder(sock, encrypted_aes_key)
    return aes_key


def client_ecc_handshake(sock):
    """Sunucunun açık anahtarını alır, kendi ECC anahtarını gönderir ve ortak sırrı hesaplar."""
    # 1. Sunucunun açık anahtarını alır
    server_pub_bytes = anahtar_al(sock)
    server_public_key = serialization.load_pem_public_key(server_pub_bytes)

    # 2. İstemci ECC anahtar çiftini üretir
    private_key = ec.generate_private_key(ec.SECP256R1())
    public_key = private_key.public_key()

    # 3. Kendi açık anahtarını sunucuya gönderir
    public_key_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    anahtar_gonder(sock, public_key_bytes)

    # 4. Ortak sırrı hesaplar ve 16 byte AES anahtarı türetir
    shared_key = private_key.exchange(ec.ECDH(), server_public_key)
    aes_key = HKDF(
        algorithm=hashes.SHA256(),
        length=16,
        salt=None,
        info=b'handshake data',
    ).derive(shared_key)

    return aes_key


def client_dh_handshake(sock):
    """Sunucunun parametrelerini alır, kendi DH anahtarını gönderir ve ortak sırrı hesaplar."""
    # 1. Sunucunun açık anahtarını (ve parametrelerini) al
    server_pub_bytes = anahtar_al(sock)
    server_public_key = serialization.load_pem_public_key(server_pub_bytes)

    # 2. Sunucunun belirlediği DH parametrelerini kullanarak kendi anahtarını üret
    parameters = server_public_key.parameters()
    private_key = parameters.generate_private_key()
    public_key = private_key.public_key()

    # 3. Kendi açık anahtarını sunucuya yolla
    public_key_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    anahtar_gonder(sock, public_key_bytes)

    # 4. Ortak sırrı hesaplar ve 16 byte AES anahtarı türetir
    shared_key = private_key.exchange(server_public_key)
    aes_key = HKDF(
        algorithm=hashes.SHA256(),
        length=16,
        salt=None,
        info=b'handshake data',
    ).derive(shared_key)

    return aes_key


def client_kyber_handshake(sock):
    """Kyber (ML-KEM-768): sunucunun açık anahtarını alır, ortak sırrı kapsüller
    (encapsulate) ve ciphertext'i sunucuya gönderir."""
    # 1. Sunucunun açık anahtarını alır (1184 bayt)
    server_public_key = mlkem.MLKEM768PublicKey.from_public_bytes(anahtar_al(sock))

    # 2. Rastgele ortak sır üretip sunucunun açık anahtarıyla kapsüller
    shared_secret, ciphertext = server_public_key.encapsulate()

    # 3. Ciphertext'i sunucuya gönderir (1088 bayt); sunucu bunu açıp aynı sırra ulaşır
    anahtar_gonder(sock, ciphertext)

    # 4. Ortak sırdan 16 byte AES-128 anahtarı türetir (DH/ECC ile aynı yöntem)
    aes_key = HKDF(
        algorithm=hashes.SHA256(),
        length=16,
        salt=None,
        info=b'handshake data',
    ).derive(shared_secret)

    return aes_key


# Seçim tuşu -> (algoritma adı, el sıkışma fonksiyonu). Sunucudaki tuşlarla aynı olmalı.
# Fonksiyonu None olan yöntem sunucuya bildirilir, ama sunucu henüz desteklemiyorsa reddeder.
ANAHTAR_YONTEMLERI = {
    "1": ("RSA-2048", client_rsa_handshake),
    "2": ("ECC (ECDH)", client_ecc_handshake),
    "3": ("DH-2048", client_dh_handshake),
    # cryptography sürümü ML-KEM desteklemiyorsa None kalır ve arayüzde listelenmez
    "4": ("Kyber (ML-KEM-768)", client_kyber_handshake if mlkem is not None else None),
}


def pdf_dogrula(yol):
    """Dosya gönderilebilir bir PDF ise None, değilse hatanın açıklamasını döner."""
    if not os.path.isfile(yol):
        return "Dosya bulunamadı."
    boyut = os.path.getsize(yol)
    if boyut == 0:
        return "Dosya boş."
    if boyut > MAX_DOSYA:
        return f"Dosya çok büyük ({boyut / 1024 / 1024:.1f} MB). Sınır: {MAX_DOSYA // 1024 // 1024} MB."
    with open(yol, "rb") as dosya:
        if dosya.read(len(PDF_IMZASI)) != PDF_IMZASI:
            return "Dosya PDF değil (uzantısı .pdf olsa bile içeriği PDF imzasıyla başlamıyor)."
    return None


class IstemciBaglantisi:
    def __init__(self, olay, gelen_klasor=GELEN_KLASOR):
        """olay(tur, metin): tur "sistem", "gelen" ya da "hata". Dinleme iş parçacığından çağrılır."""
        self._olay = olay
        self._gelen_klasor = gelen_klasor
        self._sock = None
        self._bagli = False
        self._kapaniyor = False
        self._anahtar = None            # None: güvensiz mod
        self._sifrele = None
        self._coz = None
        self._gonderim_kilidi = threading.Lock()   # metin ve dosya çerçeveleri iç içe geçmesin
        self._alinan = None             # devam eden dosya alımı

    @property
    def bagli(self):
        return self._bagli

    # ---------------- Bağlanma ----------------
    def baglan(self, ip, port=VARSAYILAN_PORT, guvenli=True, yontem="1", aes_modulu="sifreleme"):
        """Sunucuya bağlanır ve (güvenli modda) el sıkışmayı tamamlar. Başarısızlıkta BaglantiHatasi fırlatır."""
        if self._bagli:
            raise BaglantiHatasi("Zaten bağlısınız.")
        if aes_modulu not in AES_MODULLERI:
            raise BaglantiHatasi(f"Bilinmeyen AES uygulaması: {aes_modulu!r}")
        if guvenli and yontem not in ANAHTAR_YONTEMLERI:
            raise BaglantiHatasi(f"Bilinmeyen anahtar yöntemi: {yontem!r}")
        modul = importlib.import_module(aes_modulu)

        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.settimeout(10)
            s.connect((ip, port))
            s.settimeout(120)   # sunucu DH parametrelerini ilk seferde üretiyorsa bekleme uzayabilir

            s.sendall((yontem if guvenli else SECIM_GUVENSIZ.decode()).encode())
            onay = s.recv(1)
            if onay == ONAY_RED:
                ad = ANAHTAR_YONTEMLERI[yontem][0] if guvenli else "güvensiz mod"
                raise BaglantiHatasi(f"Sunucu bu seçimi desteklemiyor: {ad}.")
            if onay != ONAY_TAMAM:
                raise BaglantiHatasi("Sunucu bağlantıyı kapattı ya da beklenmeyen bir yanıt verdi.")

            anahtar = None
            if guvenli:
                ad, el_sikisma = ANAHTAR_YONTEMLERI[yontem]
                anahtar = el_sikisma(s)
            s.settimeout(None)
        except BaglantiHatasi:
            s.close()
            raise
        except socket.timeout as e:
            s.close()
            raise BaglantiHatasi(f"{ip}:{port} adresinden yanıt gelmedi (zaman aşımı).") from e
        except OSError as e:
            s.close()
            raise BaglantiHatasi(f"{ip}:{port} adresine bağlanılamadı: {e}") from e
        except Exception as e:      # el sıkışma sırasında bozuk veri vb.
            s.close()
            raise BaglantiHatasi(f"El sıkışma başarısız: {e}") from e

        self._sock = s
        self._anahtar = anahtar
        self._sifrele, self._coz = modul.aes_sifrele, modul.aes_coz
        self._bagli = True
        self._kapaniyor = False

        if guvenli:
            self._olay("sistem", f"{ip}:{port} adresine bağlanıldı. Güvenli mod: {ANAHTAR_YONTEMLERI[yontem][0]}, "
                                 f"{AES_MODULLERI[aes_modulu]}. Ortak AES anahtarı: {anahtar.hex()}")
        else:
            self._olay("sistem", f"{ip}:{port} adresine bağlanıldı. GÜVENSİZ mod: mesajlar şifrelenmeden gider.")
        threading.Thread(target=self._dinle, daemon=True).start()

    def kapat(self):
        self._kapaniyor = True
        self._bagli = False
        if self._sock is not None:
            try:
                self._sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            self._sock.close()

    # ---------------- Gönderme ----------------
    def _paketle(self, veri):
        return veri if self._anahtar is None else self._sifrele(self._anahtar, veri)

    def _paketten_cikar(self, paket):
        return paket if self._anahtar is None else self._coz(self._anahtar, paket)

    def _gonder(self, tip, veri):
        try:
            mesaj_gonder(self._sock, tip, self._paketle(veri))
        except OSError as e:
            self._bagli = False
            raise BaglantiHatasi(f"Gönderilemedi, bağlantı kopmuş: {e}") from e

    def metin_gonder(self, metin):
        if not self._bagli:
            raise BaglantiHatasi("Sunucuya bağlı değilsiniz.")
        with self._gonderim_kilidi:
            self._gonder(TIP_METIN, metin.encode('utf-8'))

    def dosya_gonder(self, yol, ilerleme=None):
        """PDF'i parçalara bölüp gönderir. ilerleme(gonderilen_bayt, toplam_bayt) isteğe bağlıdır.
        Geçersiz dosyada ValueError, bağlantı sorununda BaglantiHatasi fırlatır."""
        if not self._bagli:
            raise BaglantiHatasi("Sunucuya bağlı değilsiniz.")
        hata = pdf_dogrula(yol)
        if hata:
            raise ValueError(hata)
        boyut = os.path.getsize(yol)
        baslik = json.dumps({"ad": os.path.basename(yol), "boyut": boyut}, ensure_ascii=False)
        ozet = hashlib.sha256()
        with self._gonderim_kilidi:
            self._gonder(TIP_DOSYA_BASLA, baslik.encode('utf-8'))
            gonderilen = 0
            with open(yol, "rb") as dosya:
                while True:
                    parca = dosya.read(DOSYA_PARCA_BOYUTU)
                    if not parca:
                        break
                    ozet.update(parca)
                    self._gonder(TIP_DOSYA_PARCA, parca)
                    gonderilen += len(parca)
                    if ilerleme:
                        ilerleme(gonderilen, boyut)
            self._gonder(TIP_DOSYA_BITIR, ozet.digest())

    # ---------------- Alma ----------------
    def _dinle(self):
        try:
            while True:
                cerceve = mesaj_al(self._sock)
                if cerceve is None:
                    break
                tip, paket = cerceve
                try:
                    self._isle(tip, self._paketten_cikar(paket))
                except ValueError as e:    # çözme / ayrıştırma hatası (UnicodeDecodeError, JSONDecodeError dahil)
                    self._olay("hata", f"Gelen bir mesaj işlenemedi, atlandı. ({e})")
        except (OSError, ValueError):
            pass
        finally:
            self._alim_iptal()
            self._bagli = False
            if not self._kapaniyor:
                self._olay("sistem", "Sunucu bağlantıyı kapattı.")

    def _isle(self, tip, veri):
        if tip == TIP_METIN:
            self._olay("gelen", veri.decode('utf-8'))

        elif tip == TIP_DOSYA_BASLA:
            self._alim_iptal()
            bilgi = json.loads(veri.decode('utf-8'))
            ad = guvenli_dosya_adi(bilgi["ad"])
            boyut = int(bilgi["boyut"])
            gonderen = str(bilgi.get("gonderen", "Sunucu"))
            if not 0 < boyut <= MAX_DOSYA:
                raise ValueError("geçersiz dosya boyutu")
            yol = benzersiz_yol(self._gelen_klasor, ad)
            self._alinan = {"yol": yol, "ad": ad, "boyut": boyut, "gonderen": gonderen,
                            "alinan": 0, "ozet": hashlib.sha256(), "dosya": open(yol, "wb")}
            self._olay("sistem", f"{gonderen} bir dosya gönderiyor: {ad} ({boyut / 1024:.1f} KB)...")

        elif tip == TIP_DOSYA_PARCA:
            a = self._alinan
            if a is None:
                return
            a["alinan"] += len(veri)
            if a["alinan"] > a["boyut"]:
                self._alim_iptal()
                raise ValueError("dosya beklenenden büyük geldi, alım iptal edildi")
            a["dosya"].write(veri)
            a["ozet"].update(veri)

        elif tip == TIP_DOSYA_BITIR:
            a = self._alinan
            if a is None:
                return
            self._alinan = None
            a["dosya"].close()
            if a["alinan"] == a["boyut"] and a["ozet"].digest() == veri:
                self._olay("gelen", f"[Dosya] {a['gonderen']}: {a['ad']} alındı ({a['boyut'] / 1024:.1f} KB), "
                                    f"SHA-256 doğrulandı -> {a['yol']}")
            else:
                os.remove(a["yol"])
                self._olay("hata", f"{a['ad']} bozuk geldi (boyut ya da SHA-256 uyuşmuyor), silindi.")

    def _alim_iptal(self):
        a, self._alinan = self._alinan, None
        if a is not None:
            try:
                a["dosya"].close()
                os.remove(a["yol"])
            except OSError:
                pass

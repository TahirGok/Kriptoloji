import hashlib
import json
import os
import queue
import socket
import threading
import warnings
from datetime import datetime
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.asymmetric import dh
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
from sifreleme import aes_sifrele, aes_coz

# cryptography, Diffie-Hellman'ı "eski yöntem" diye işaretleyip her kullanımda uyarı verir.
# Proje dokümanı DH'yi istediği için kullanıyoruz; konsolu kirletmesin diye yalnızca bu uyarı gizlenir.
warnings.filterwarnings("ignore", message=r".*Diffie-Hellman.*")

GUNLUK_DOSYASI = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sunucu_gunlugu.txt")
_gunluk_kilit = threading.Lock()


def gunluk(metin=""):
    """Konsola eskisi gibi yazar, aynı satırı zaman damgasıyla sunucu_gunlugu.txt dosyasına da ekler.

    Zaman damgası, Wireshark kaydındaki paketlerle ve rapordaki olaylarla eşleştirme içindir.
    Dosyaya yazılamasa bile sunucu çalışmaya devam eder.
    """
    print(metin, flush=True)
    damga = datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
    try:
        with _gunluk_kilit, open(GUNLUK_DOSYASI, "a", encoding="utf-8") as f:
            for satir in str(metin).strip("\n").split("\n"):
                f.write(f"[{damga}] {satir}\n")
    except OSError:
        pass


# 0.0.0.0: sunucu aynı ağdaki diğer bilgisayarlardan da bağlantı kabul eder.
# (127.0.0.1 yazılırsa yalnızca bu bilgisayardan bağlanılabilir.)
HOST = '0.0.0.0'
PORT = 65432
DOSYA_KLASORU = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sunucu_dosyalari")

clients = {}
clients_lock = threading.Lock()

# El sıkışmasını tamamlamış istemciler: {conn: aes_key}. Güvensiz modda değer None'dır.
anahtarlar = {}

# El sıkışmasını tamamlamış istemcilerin gönderim kuyrukları: {conn: Gonderici}
gondericiler = {}

# Bir istemci için kuyrukta bekleyebilecek en çok veri. Alıcı bunun üstünde geride kalırsa kopartılır.
MAX_BEKLEYEN = 64 * 1024 * 1024


class Gonderici:
    """Bir istemciye giden çerçeveler için o istemciye ait kuyruk ve ayrı bir yazıcı thread'i.

    Sunucu mesajı iletirken doğrudan sokete yazsaydı, çok yavaş okuyan bir alıcı yüzünden
    sendall() takılır ve diğer bütün istemcilerin mesajları da beklerdi. Burada ekle() hiç
    beklemez: çerçeveyi kuyruğa koyar, asıl yazmayı bu istemciye ait thread yapar.
    """
    def __init__(self, conn, etiket):
        self.conn = conn
        self.etiket = etiket
        self._kuyruk = queue.Queue()
        self._bekleyen = 0           # kuyrukta bekleyen toplam bayt
        self._kilit = threading.Lock()
        self._acik = True
        threading.Thread(target=self._yaz, daemon=True).start()

    def ekle(self, tip, paket):
        """Çerçeveyi kuyruğa koyar (beklemez). Alıcı sınırı aşacak kadar geride kalırsa bağlantısı kesilir."""
        boyut = len(paket) + 5       # 4 bayt uzunluk + 1 bayt tür + veri
        with self._kilit:
            if not self._acik:
                return False
            asiri = self._bekleyen + boyut > MAX_BEKLEYEN
            if not asiri:
                self._bekleyen += boyut
        if asiri:
            gunluk(f"[SUNUCU] {self.etiket} çok yavaş okuyor (kuyruktaki veri {MAX_BEKLEYEN // 1024 // 1024} MB'ı "
                  f"aştı), diğer istemciler beklemesin diye bağlantısı kesildi.")
            self._baglantiyi_kes()
            return False
        self._kuyruk.put((tip, paket, boyut))
        return True

    def _yaz(self):
        while True:
            oge = self._kuyruk.get()
            if oge is None:
                return
            tip, paket, boyut = oge
            try:
                mesaj_gonder(self.conn, tip, paket)
            except OSError:
                self._baglantiyi_kes()
                return
            finally:
                with self._kilit:
                    self._bekleyen -= boyut

    def _baglantiyi_kes(self):
        """Soketi kapatır: bu istemcinin okuma thread'i hata alıp temizliğini kendisi yapar."""
        with self._kilit:
            self._acik = False
        try:
            self.conn.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    def kapat(self):
        self._baglantiyi_kes()
        self._kuyruk.put(None)

# DH parametreleri pahalı olduğu için bir kez üretilip tüm bağlantılarda kullanılır
_dh_parametreleri = None
_dh_lock = threading.Lock()


def dh_parametrelerini_al():
    """DH-2048 parametrelerini ilk istekte üretir, sonrakilerde aynısını verir."""
    global _dh_parametreleri
    with _dh_lock:
        if _dh_parametreleri is None:
            gunluk("[SUNUCU] DH-2048 parametreleri üretiliyor (Bu işlem birkaç saniye sürebilir)...")
            _dh_parametreleri = dh.generate_parameters(generator=2, key_size=2048)
        return _dh_parametreleri

def yeni_istemci_no():
    """Kullanılmayan en küçük istemci numarasını verir (1, 2, 3...)."""
    no = 1
    while no in clients.values():
        no += 1
    return no

def server_rsa_handshake(conn):
    """Bu bağlantıya özel anahtar çifti üretir ve istemciden gelen şifreli AES anahtarını çözer."""
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()

    public_key_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    anahtar_gonder(conn, public_key_bytes)

    encrypted_aes_key = anahtar_al(conn)

    aes_key = private_key.decrypt(
        encrypted_aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    return aes_key

def server_ecc_handshake(conn):
    """Sunucu için ECC anahtar çifti üretir, açık anahtarı gönderir ve ortak sırrı hesaplar."""
    # 1. Sunucu ECC anahtar çiftini üretir
    private_key = ec.generate_private_key(ec.SECP256R1())
    public_key = private_key.public_key()

    # 2. Açık anahtarı istemciye gönderir
    public_key_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    anahtar_gonder(conn, public_key_bytes)

    # 3. İstemcinin açık anahtarını alır
    client_pub_bytes = anahtar_al(conn)
    client_public_key = serialization.load_pem_public_key(client_pub_bytes)

    # 4. Ortak sırrı hesaplar ve 16 byte AES anahtarı türetir
    shared_key = private_key.exchange(ec.ECDH(), client_public_key)
    aes_key = HKDF(
        algorithm=hashes.SHA256(),
        length=16,
        salt=None,
        info=b'handshake data',
    ).derive(shared_key)

    return aes_key

def server_dh_handshake(conn):
    """Sunucu için DH-2048 anahtar çifti üretir, açık anahtarı gönderir ve ortak sırrı hesaplar."""
    # 1. DH Parametreleri (bir kez üretilir) ve bu bağlantıya özel anahtar üretimi
    parameters = dh_parametrelerini_al()
    private_key = parameters.generate_private_key()
    public_key = private_key.public_key()

    # 2. Açık anahtarı (ve içindeki parametreleri) istemciye gönder
    public_key_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    anahtar_gonder(conn, public_key_bytes)

    # 3. İstemcinin açık anahtarını al
    client_pub_bytes = anahtar_al(conn)
    client_public_key = serialization.load_pem_public_key(client_pub_bytes)

    # 4. Ortak sırrı hesaplar ve 16 byte AES anahtarı türetir
    shared_key = private_key.exchange(client_public_key)
    aes_key = HKDF(
        algorithm=hashes.SHA256(),
        length=16,
        salt=None,
        info=b'handshake data',
    ).derive(shared_key)

    return aes_key

def server_kyber_handshake(conn):
    """Kyber (ML-KEM-768): sunucu açık anahtarını gönderir, istemcinin kapsüllediği
    ciphertext'i kendi gizli anahtarıyla açar (decapsulate) ve ortak sırrı elde eder."""
    # 1. Sunucu bu bağlantıya özel ML-KEM-768 anahtar çiftini üretir
    private_key = mlkem.MLKEM768PrivateKey.generate()
    public_key_bytes = private_key.public_key().public_bytes_raw()   # 1184 bayt

    # 2. Açık anahtarı istemciye gönderir
    anahtar_gonder(conn, public_key_bytes)

    # 3. İstemcinin kapsüllediği ciphertext'i alır (1088 bayt)
    ciphertext = anahtar_al(conn)

    # 4. Kapsülü açar: istemcinin ürettiği 32 baytlık ortak sırra ulaşır
    shared_secret = private_key.decapsulate(ciphertext)

    # 5. Ortak sırdan 16 byte AES-128 anahtarı türetir (DH/ECC ile aynı yöntem)
    aes_key = HKDF(
        algorithm=hashes.SHA256(),
        length=16,
        salt=None,
        info=b'handshake data',
    ).derive(shared_secret)

    return aes_key

# İstemcinin gönderdiği seçim baytı -> (algoritma adı, el sıkışma fonksiyonu)
EL_SIKISMALAR = {
    b'1': ("RSA-2048", server_rsa_handshake),
    b'2': ("ECC (ECDH)", server_ecc_handshake),
    b'3': ("DH-2048", server_dh_handshake),
}
if mlkem is not None:
    EL_SIKISMALAR[b'4'] = ("Kyber (ML-KEM-768)", server_kyber_handshake)
else:
    gunluk("[SUNUCU] Uyarı: kurulu cryptography sürümü ML-KEM desteklemiyor, Kyber devre dışı. "
          "Çözüm: pip install -r requirements.txt")


def paketle(anahtar, veri):
    """Güvenli istemci için şifreler, güvensiz (anahtar=None) istemci için veriyi olduğu gibi bırakır."""
    return veri if anahtar is None else aes_sifrele(anahtar, veri)


def paketten_cikar(anahtar, paket):
    return paket if anahtar is None else aes_coz(anahtar, paket)


def yonlendir(gonderen_conn, tip, duz_veri):
    """Düz (çözülmüş) veriyi, her alıcının KENDİ AES anahtarıyla yeniden şifreleyip iletir.

    Güvensiz moddaki alıcıya şifresiz gider. Henüz el sıkışması süren bir istemciye mesaj
    gönderilmez, aksi halde el sıkışma baytlarıyla karışırdı. Çerçeveler her alıcının kendi
    kuyruğuna konur (beklemeden), sokete yazma işini o alıcının yazıcı thread'i yapar.
    """
    with clients_lock:
        for conn, alici_anahtari in list(anahtarlar.items()):
            if conn is gonderen_conn:
                continue
            gondericiler[conn].ekle(tip, paketle(alici_anahtari, duz_veri))


def gondericiye_bildir(conn, metin):
    """Yalnızca tek bir istemciye sunucudan bilgi mesajı gönderir."""
    with clients_lock:
        if conn in anahtarlar:
            gondericiler[conn].ekle(TIP_METIN, paketle(anahtarlar[conn], metin.encode('utf-8')))


def dosya_yonlendir(gonderen_conn, gonderen_etiketi, ad, icerik, ozet):
    """Alınıp doğrulanan dosyayı her alıcının kendi anahtarıyla yeniden şifreleyip parça parça iletir.
    Kaç istemciye iletildiğini döner. Bir dosyanın bütün çerçeveleri kilit altında, kesintisiz kuyruğa
    konur, böylece aynı alıcıya giden iki dosya iç içe geçmez."""
    baslik = json.dumps({"ad": ad, "boyut": len(icerik), "gonderen": gonderen_etiketi},
                        ensure_ascii=False).encode('utf-8')
    iletilen = 0
    with clients_lock:
        for conn, alici_anahtari in list(anahtarlar.items()):
            if conn is gonderen_conn:
                continue
            g = gondericiler[conn]
            tamam = g.ekle(TIP_DOSYA_BASLA, paketle(alici_anahtari, baslik))
            for i in range(0, len(icerik), DOSYA_PARCA_BOYUTU):
                if not tamam:
                    break
                tamam = g.ekle(TIP_DOSYA_PARCA, paketle(alici_anahtari, icerik[i:i + DOSYA_PARCA_BOYUTU]))
            tamam = tamam and g.ekle(TIP_DOSYA_BITIR, paketle(alici_anahtari, ozet))
            if tamam:
                iletilen += 1
    return iletilen


class DosyaAlimi:
    """Bir istemciden gelmekte olan PDF'in durumu. Dosya tamamen gelip doğrulanmadan kimseye iletilmez."""
    def __init__(self, ad, boyut):
        self.ad = ad
        self.boyut = boyut
        self.parcalar = []
        self.alinan = 0
        self.ozet = hashlib.sha256()
        self.red_nedeni = None     # doluysa dosya reddedildi, gelen parçalar atılır


def istemci_yonet(conn, addr, no):
    """Her istemci için ayrı thread'de çalışır."""
    gunluk(f"Bağlantı sağlandı: İstemci {no} {addr}")
    etiket = f"İstemci {no}"
    try:
        # --- Seçim: istemci ilk olarak 1 bayt gönderir ('0' = güvensiz mod, '1'..'4' = algoritma) ---
        secim = conn.recv(1)
        if secim == SECIM_GUVENSIZ:
            conn.sendall(ONAY_TAMAM)
            aes_anahtari = None
            gunluk(f"[SUNUCU] {etiket} GÜVENSİZ modda bağlandı (şifreleme yok).")
        elif secim in EL_SIKISMALAR:
            algo_adi, el_sikisma = EL_SIKISMALAR[secim]
            conn.sendall(ONAY_TAMAM)
            # --- Seçilen algoritmayla el sıkışma ---
            aes_anahtari = el_sikisma(conn)
            gunluk(f"[SUNUCU] {etiket} ile {algo_adi} el sıkışması tamamlandı. Ortak AES (Hex): {aes_anahtari.hex()}")
        else:
            conn.sendall(ONAY_RED)
            gunluk(f"[SUNUCU] {etiket} desteklenmeyen seçim gönderdi: {secim!r}, bağlantı kapatılıyor.")
            return
        with clients_lock:
            anahtarlar[conn] = aes_anahtari
            gondericiler[conn] = Gonderici(conn, etiket)
        gizlilik = "şifresiz" if aes_anahtari is None else "şifreli"

        aktarim = None   # devam eden dosya alımı

        def reddet(alim, neden):
            alim.red_nedeni = neden
            gunluk(f"[SUNUCU] {etiket}: '{alim.ad}' reddedildi: {neden}")
            gondericiye_bildir(conn, f"[SUNUCU] '{alim.ad}' reddedildi: {neden}")

        while True:
            cerceve = mesaj_al(conn)
            if cerceve is None:
                break
            tip, paket = cerceve
            try:
                veri = paketten_cikar(aes_anahtari, paket)
            except ValueError:
                gunluk(f"[SUNUCU] {etiket}: paket çözülemedi (bozuk veri ya da yanlış anahtar), atlandı.")
                continue

            if tip == TIP_METIN:
                try:
                    mesaj = veri.decode('utf-8')
                except UnicodeDecodeError:
                    gunluk(f"[SUNUCU] {etiket}: metin çözülemedi, atlandı.")
                    continue
                gunluk(f"{etiket} -> diğerlerine: {mesaj}  (gelen {gizlilik} paket: {len(paket)} bayt)")
                yonlendir(conn, TIP_METIN, f"[{etiket}] {mesaj}".encode('utf-8'))

            elif tip == TIP_DOSYA_BASLA:
                try:
                    bilgi = json.loads(veri.decode('utf-8'))
                    aktarim = DosyaAlimi(guvenli_dosya_adi(bilgi["ad"]), int(bilgi["boyut"]))
                except (ValueError, KeyError, TypeError):
                    aktarim = DosyaAlimi("?", 0)
                    reddet(aktarim, "dosya başlığı geçersiz")
                    continue
                if not 0 < aktarim.boyut <= MAX_DOSYA:
                    reddet(aktarim, f"boyut geçersiz ya da sınırı aşıyor (en çok {MAX_DOSYA // 1024 // 1024} MB)")
                else:
                    gunluk(f"[SUNUCU] {etiket} dosya gönderiyor: {aktarim.ad} ({aktarim.boyut / 1024:.1f} KB)")

            elif tip == TIP_DOSYA_PARCA:
                if aktarim is None or aktarim.red_nedeni:
                    continue
                if aktarim.alinan == 0 and not veri.startswith(PDF_IMZASI):
                    reddet(aktarim, "dosya PDF değil (içeriği %PDF- ile başlamıyor)")
                    continue
                aktarim.alinan += len(veri)
                if aktarim.alinan > aktarim.boyut:
                    reddet(aktarim, "dosya bildirilen boyuttan büyük")
                    continue
                aktarim.parcalar.append(veri)
                aktarim.ozet.update(veri)

            elif tip == TIP_DOSYA_BITIR:
                if aktarim is None:
                    continue
                bitti, aktarim = aktarim, None
                if bitti.red_nedeni:
                    continue
                if bitti.alinan != bitti.boyut or bitti.ozet.digest() != veri:
                    reddet(bitti, "boyut ya da SHA-256 doğrulaması başarısız (dosya bozuk gelmiş)")
                    continue
                icerik = b"".join(bitti.parcalar)
                yol = benzersiz_yol(DOSYA_KLASORU, f"istemci{no}_{bitti.ad}")
                with open(yol, "wb") as f:
                    f.write(icerik)
                gunluk(f"[SUNUCU] {etiket}: {bitti.ad} alındı ({len(icerik) / 1024:.1f} KB), SHA-256 doğrulandı, "
                      f"kaydedildi: {yol}")
                iletilen = dosya_yonlendir(conn, etiket, bitti.ad, icerik, veri)
                sonuc = (f"{iletilen} istemciye iletildi" if iletilen
                         else "şu an bağlı başka istemci yok, yalnızca sunucuya kaydedildi")
                gondericiye_bildir(conn, f"[SUNUCU] '{bitti.ad}' alındı, doğrulandı, {sonuc}.")

            else:
                gunluk(f"[SUNUCU] {etiket} bilinmeyen mesaj türü gönderdi: {tip!r}")
    except ConnectionError:
        pass
    except Exception as e:
        gunluk(f"[SUNUCU] {etiket} ile hata: {e}")
    finally:
        with clients_lock:
            clients.pop(conn, None)
            anahtarlar.pop(conn, None)
            gonderici = gondericiler.pop(conn, None)
        if gonderici is not None:
            gonderici.kapat()
        conn.close()
        gunluk(f"İstemci {no} ayrıldı.")


def yerel_ip():
    """Bu bilgisayarın yerel ağdaki adresini bulur (hiçbir veri gönderilmez)."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as t:
            t.connect(("10.255.255.255", 1))
            return t.getsockname()[0]
    except OSError:
        return None


with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((HOST, PORT))
    s.listen()
    gunluk(f"Sunucu {HOST}:{PORT} adresinde dinleniyor...")
    ip = yerel_ip()
    if ip:
        gunluk(f"Aynı ağdaki diğer bilgisayarlar istemcide şu adresi girmeli: {ip}")
    gunluk(f"Alınan PDF'ler şu klasöre kaydedilir: {DOSYA_KLASORU}")
    # DH parametreleri sunucu açılırken arka planda hazırlanır, ilk DH istemcisi uzun beklemesin
    threading.Thread(target=dh_parametrelerini_al, daemon=True).start()

    try:
        while True:
            conn, addr = s.accept()
            with clients_lock:
                no = yeni_istemci_no()
                clients[conn] = no
            threading.Thread(
                target=istemci_yonet, args=(conn, addr, no), daemon=True
            ).start()
    except KeyboardInterrupt:
        gunluk("\nSunucu kapatılıyor...")

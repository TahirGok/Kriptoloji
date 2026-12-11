"""Sunucu ve istemcinin ortak kullandığı mesaj çerçeveleme (framing) yardımcıları.

TCP bir bayt akışıdır: iki send() tek recv()'de birleşebilir, tek bir send() de
birkaç recv()'e bölünebilir. Bu yüzden el sıkışma bittikten sonra her mesaj şu
çerçeveyle gönderilir:

    +----------------+---------+----------------------+
    | uzunluk (4 B)  | tür (1 B)| veri (uzunluk kadar) |
    +----------------+---------+----------------------+

uzunluk: "veri" kısmının bayt sayısı (tür baytı dahil değil), big-endian.

Bağlantı kurulumu (çerçeveleme başlamadan önce):
    istemci -> sunucu : 1 bayt seçim  ('0' = güvensiz mod, '1'..'4' = anahtar yöntemi)
    sunucu  -> istemci: 1 bayt onay   (ONAY_TAMAM ya da ONAY_RED)
    sonra güvenli modda seçilen algoritmanın el sıkışması yapılır.

El sıkışma verileri (açık anahtar, RSA ile şifreli AES anahtarı, Kyber ciphertext'i)
anahtar_gonder / anahtar_al ile 4 baytlık uzunluk önekiyle gönderilir:

    +----------------+----------------------+
    | uzunluk (4 B)  | veri (uzunluk kadar) |
    +----------------+----------------------+

Böylece TCP veriyi birkaç parçaya bölse de alıcı eksiksiz okur (örneğin Kyber açık
anahtarı 1184 B, ciphertext'i 1088 B; tek bir recv() ile gelmeyebilir).

Dosya aktarımı (PDF) üç çerçeveyle yapılır:
    TIP_DOSYA_BASLA : JSON {"ad": ..., "boyut": ...}
    TIP_DOSYA_PARCA : dosyanın DOSYA_PARCA_BOYUTU baytlık parçaları (tekrarlanır)
    TIP_DOSYA_BITIR : tüm dosyanın SHA-256 özeti (32 bayt), alıcı bütünlüğü bununla doğrular
Güvenli modda her çerçevenin veri kısmı AES ile şifrelidir, güvensiz modda düz gider.
"""
import os
import re
import struct

# --- Bağlantı kurulumu ---
SECIM_GUVENSIZ = b'0'
ONAY_TAMAM = b'K'
ONAY_RED = b'R'

# --- Mesaj türleri (çerçevedeki tür baytı) ---
TIP_METIN = b'T'
TIP_DOSYA_BASLA = b'B'   # sunucu iletirken JSON'a "gonderen" alanını da ekler
TIP_DOSYA_PARCA = b'P'
TIP_DOSYA_BITIR = b'E'

BASLIK = struct.Struct('>I')       # 4 baytlık işaretsiz tamsayı
MAX_VERI = 16 * 1024 * 1024        # Bozuk/kötü niyetli uzunluklara karşı sınır (16 MB)
MAX_EL_SIKISMA = 64 * 1024         # El sıkışma verisi için sınır (en büyüğü DH PEM'i, ~1 KB)
MAX_DOSYA = MAX_VERI - 64          # Gönderilebilecek en büyük PDF (client_gui.py de aynı sınırı kullanıyor)
DOSYA_PARCA_BOYUTU = 16 * 1024     # Dosya bu boyutta parçalara bölünerek gönderilir
PDF_IMZASI = b"%PDF-"              # Her geçerli PDF dosyası bu 5 baytla başlar


def guvenli_dosya_adi(ad):
    """Karşı taraftan gelen dosya adını güvenli hale getirir (klasör geçişi, garip karakter yok)."""
    ad = os.path.basename(str(ad).replace("\\", "/"))
    ad = re.sub(r"[^\w.\- ()\[\]]", "_", ad).strip(" .")[:100]
    if not ad.lower().endswith(".pdf"):
        ad = (ad or "dosya") + ".pdf"
    return ad


def benzersiz_yol(klasor, ad):
    """klasor/ad zaten varsa ad_1, ad_2... diyerek var olan bir dosyanın üstüne yazmayan yol döner."""
    os.makedirs(klasor, exist_ok=True)
    taban, uzanti = os.path.splitext(ad)
    yol = os.path.join(klasor, ad)
    n = 1
    while os.path.exists(yol):
        yol = os.path.join(klasor, f"{taban}_{n}{uzanti}")
        n += 1
    return yol


def _tam_oku(sock, n):
    """Soketten tam olarak n bayt okur. Bağlantı baştan kapanmışsa None döner."""
    parcalar = []
    kalan = n
    while kalan > 0:
        parca = sock.recv(kalan)
        if not parca:
            if kalan == n:
                return None                      # hiç veri gelmeden kapandı
            raise ConnectionError("Bağlantı mesajın ortasında koptu.")
        parcalar.append(parca)
        kalan -= len(parca)
    return b''.join(parcalar)


def anahtar_gonder(sock, veri):
    """El sıkışma verisini (açık anahtar, ciphertext...) 4 baytlık uzunluk önekiyle gönderir."""
    if len(veri) > MAX_EL_SIKISMA:
        raise ValueError("El sıkışma verisi çok büyük.")
    sock.sendall(BASLIK.pack(len(veri)) + veri)


def anahtar_al(sock):
    """anahtar_gonder ile gönderilen el sıkışma verisini eksiksiz okur."""
    baslik = _tam_oku(sock, BASLIK.size)
    if baslik is None:
        raise ConnectionError("El sıkışma sırasında bağlantı kapandı.")
    (uzunluk,) = BASLIK.unpack(baslik)
    if uzunluk == 0 or uzunluk > MAX_EL_SIKISMA:
        raise ValueError(f"Geçersiz el sıkışma uzunluğu: {uzunluk}")
    veri = _tam_oku(sock, uzunluk)
    if veri is None:
        raise ConnectionError("El sıkışma sırasında bağlantı kapandı.")
    return veri


def mesaj_gonder(sock, tip, veri):
    """(tür, veri) çiftini çerçeveleyip gönderir."""
    if len(tip) != 1:
        raise ValueError("Tür tek bayt olmalıdır.")
    if len(veri) > MAX_VERI:
        raise ValueError("Mesaj çok büyük.")
    sock.sendall(BASLIK.pack(len(veri)) + tip + veri)


def mesaj_al(sock):
    """Bir çerçeve okur ve (tür, veri) döner. Bağlantı temiz kapandıysa None döner."""
    baslik = _tam_oku(sock, BASLIK.size)
    if baslik is None:
        return None
    (uzunluk,) = BASLIK.unpack(baslik)
    if uzunluk > MAX_VERI:
        raise ValueError(f"Geçersiz mesaj uzunluğu: {uzunluk}")
    tip = _tam_oku(sock, 1)
    if tip is None:
        raise ConnectionError("Bağlantı mesajın ortasında koptu.")
    if uzunluk == 0:
        return tip, b''
    veri = _tam_oku(sock, uzunluk)
    if veri is None:
        raise ConnectionError("Bağlantı mesajın ortasında koptu.")
    return tip, veri
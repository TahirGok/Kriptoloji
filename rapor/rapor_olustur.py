"""rapor_olustur.py - Proje raporunu (PDF) üretir.

Performans tablosu ve grafikler elle yazılmaz: proje kökündeki olcum_sonuclari.csv
dosyasından (olcum.py çıktısı) okunur. Ölçüm yenilenirse rapor bu betikle yeniden üretilir:

    python olcum.py                  # ölçümleri yenile (isteğe bağlı)
    python rapor/rapor_olustur.py    # rapor/Kriptoloji_Proje_Raporu.pdf

Gereksinim (yalnızca rapor için, uygulama için gerekmez):  pip install reportlab
Yazı tipi: Türkçe karakterler için Windows'taki Arial ve Consolas kullanılır; bulunamazsa
DejaVu yazı tipleri aranır.
"""
import csv
import os
import sys
from datetime import date

from reportlab.graphics.shapes import Drawing, Line, Rect, String
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_JUSTIFY
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import cm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (KeepTogether, PageBreak, Paragraph, Preformatted,
                                SimpleDocTemplate, Spacer, Table, TableStyle)

KLASOR = os.path.dirname(os.path.abspath(__file__))
KOK = os.path.dirname(KLASOR)
CIKTI = os.path.join(KLASOR, "Kriptoloji_Proje_Raporu.pdf")
OLCUM_CSV = os.path.join(KOK, "olcum_sonuclari.csv")

# ---------------------------------------------------------------------------
# Yazı tipleri
# ---------------------------------------------------------------------------
FONT_ADAYLARI = {
    "Govde": ["C:/Windows/Fonts/arial.ttf", "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"],
    "Govde-Kalin": ["C:/Windows/Fonts/arialbd.ttf", "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"],
    "Govde-Italik": ["C:/Windows/Fonts/ariali.ttf", "/usr/share/fonts/truetype/dejavu/DejaVuSans-Oblique.ttf"],
    "Kod": ["C:/Windows/Fonts/consola.ttf", "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"],
}


def fontlari_yukle():
    for ad, yollar in FONT_ADAYLARI.items():
        yol = next((y for y in yollar if os.path.exists(y)), None)
        if yol is None:
            sys.exit(f"Yazı tipi bulunamadı: {ad} ({yollar})")
        pdfmetrics.registerFont(TTFont(ad, yol))
    pdfmetrics.registerFontFamily("Govde", normal="Govde", bold="Govde-Kalin",
                                  italic="Govde-Italik", boldItalic="Govde-Kalin")


# ---------------------------------------------------------------------------
# Biçimler
# ---------------------------------------------------------------------------
LACIVERT = colors.HexColor("#1F3A5F")
GRI_KOYU = colors.HexColor("#444444")
GRI_ACIK = colors.HexColor("#EEF1F5")
CIZGI = colors.HexColor("#B8C2CF")
VURGU = colors.HexColor("#2E6DB4")


def bicimler():
    b = {}
    b["govde"] = ParagraphStyle("govde", fontName="Govde", fontSize=10.5, leading=15,
                                alignment=TA_JUSTIFY, spaceAfter=6)
    b["madde"] = ParagraphStyle("madde", parent=b["govde"], leftIndent=14, bulletIndent=4,
                                spaceAfter=3)
    b["h1"] = ParagraphStyle("h1", fontName="Govde-Kalin", fontSize=15, leading=19,
                             textColor=LACIVERT, spaceBefore=14, spaceAfter=8)
    b["h2"] = ParagraphStyle("h2", fontName="Govde-Kalin", fontSize=12, leading=16,
                             textColor=LACIVERT, spaceBefore=10, spaceAfter=5)
    b["kucuk"] = ParagraphStyle("kucuk", fontName="Govde", fontSize=8.5, leading=11,
                                textColor=GRI_KOYU, spaceAfter=8)
    b["tablo"] = ParagraphStyle("tablo", fontName="Govde", fontSize=8.5, leading=11)
    b["tablo_b"] = ParagraphStyle("tablo_b", parent=b["tablo"], fontName="Govde-Kalin",
                                  textColor=colors.white)
    b["kod"] = ParagraphStyle("kod", fontName="Kod", fontSize=8.3, leading=10.5,
                              backColor=GRI_ACIK, borderPadding=6, leftIndent=6,
                              rightIndent=6, spaceBefore=4, spaceAfter=10)
    b["kapak_baslik"] = ParagraphStyle("kb", fontName="Govde-Kalin", fontSize=24, leading=30,
                                       alignment=TA_CENTER, textColor=LACIVERT)
    b["kapak_alt"] = ParagraphStyle("ka", fontName="Govde", fontSize=13, leading=18,
                                    alignment=TA_CENTER, textColor=GRI_KOYU)
    b["kapak"] = ParagraphStyle("kp", fontName="Govde", fontSize=11, leading=16,
                                alignment=TA_CENTER)
    return b


B = None  # main() içinde doldurulur


def p(metin, stil="govde"):
    return Paragraph(metin, B[stil])


def maddeler(liste):
    return [Paragraph(m, B["madde"], bulletText="•") for m in liste]


def tablo(satirlar, genislikler, baslik_satiri=True, hizala_sag_sutunlar=()):
    veri = []
    for i, satir in enumerate(satirlar):
        stil = "tablo_b" if (baslik_satiri and i == 0) else "tablo"
        veri.append([Paragraph(str(h), B[stil]) for h in satir])
    t = Table(veri, colWidths=genislikler, repeatRows=1 if baslik_satiri else 0)
    komutlar = [
        ("GRID", (0, 0), (-1, -1), 0.5, CIZGI),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
    ]
    if baslik_satiri:
        komutlar.append(("BACKGROUND", (0, 0), (-1, 0), LACIVERT))
        for i in range(2, len(satirlar), 2):
            komutlar.append(("BACKGROUND", (0, i), (-1, i), GRI_ACIK))
    t.setStyle(TableStyle(komutlar))
    return t


def kod(metin):
    return KeepTogether([Preformatted(metin, B["kod"])])


# ---------------------------------------------------------------------------
# Ölçüm verisi
# ---------------------------------------------------------------------------
def olcumleri_oku():
    if not os.path.exists(OLCUM_CSV):
        sys.exit(f"{OLCUM_CSV} yok. Önce proje kökünde 'python olcum.py' çalıştırın.")
    yontemler, ek = [], {}
    with open(OLCUM_CSV, encoding="utf-8-sig", newline="") as f:
        okuyucu = csv.reader(f, delimiter=";")
        baslik = next(okuyucu)
        for satir in okuyucu:
            if not satir:
                continue
            if len(satir) == len(baslik):
                yontemler.append(dict(zip(baslik, satir)))
            elif len(satir) >= 2:
                ek[satir[0]] = satir[1]
    if not yontemler:
        sys.exit("olcum_sonuclari.csv içinde ölçüm satırı yok.")
    return yontemler, ek


def f(deger, basamak=3):
    return f"{float(deger):.{basamak}f}".replace(".", ",")


def ort_ss(ort, ss):
    """1 ms'nin altındaki değerlerde 3, diğerlerinde 2 basamak (± 0,00 görünmesin diye)."""
    basamak = 3 if float(ort) < 1 else 2
    return f"{f(ort, basamak)} ± {f(ss, basamak)}"


# ---------------------------------------------------------------------------
# Grafik: yatay çubuk grafik (isteğe bağlı logaritmik ölçek)
# ---------------------------------------------------------------------------
def cubuk_grafik(baslik, etiketler, degerler, birim, logaritmik=False, genislik=16 * cm, basamak=2):
    import math
    satir_h, ust, sol, sag_bosluk = 22, 26, 135, 70
    yukseklik = ust + satir_h * len(degerler) + 22
    d = Drawing(genislik, yukseklik)
    d.add(String(0, yukseklik - 14, baslik, fontName="Govde-Kalin", fontSize=10,
                 fillColor=LACIVERT))
    alan = genislik - sol - sag_bosluk

    if logaritmik:
        alt = math.floor(math.log10(min(degerler)))
        ust_us = math.ceil(math.log10(max(degerler)))
        olcek = lambda v: (math.log10(v) - alt) / (ust_us - alt) * alan  # noqa: E731
        izler = [10 ** k for k in range(alt, ust_us + 1)]
    else:
        tavan = max(degerler) * 1.05
        olcek = lambda v: v / tavan * alan  # noqa: E731
        adim = 10 ** math.floor(math.log10(tavan))
        if tavan / adim < 4:
            adim /= 2
        izler = [i * adim for i in range(0, int(tavan / adim) + 1)]

    taban_y = 18
    for iz in izler:
        x = sol + olcek(iz)
        d.add(Line(x, taban_y, x, yukseklik - ust + 4, strokeColor=CIZGI, strokeWidth=0.4))
        etiket = (f"{iz:g}" if logaritmik else f"{iz:,.0f}".replace(",", "."))
        d.add(String(x, taban_y - 11, etiket, fontName="Govde", fontSize=7,
                     fillColor=GRI_KOYU, textAnchor="middle"))

    for i, (etiket, deger) in enumerate(zip(etiketler, degerler)):
        y = yukseklik - ust - (i + 1) * satir_h + 5
        d.add(String(sol - 6, y + 4, etiket, fontName="Govde", fontSize=8.5,
                     textAnchor="end"))
        w = max(olcek(deger), 1)
        d.add(Rect(sol, y, w, satir_h - 9, fillColor=VURGU, strokeColor=None))
        metin = f"{deger:,.{basamak}f}".replace(",", "X").replace(".", ",").replace("X", ".")
        d.add(String(sol + w + 4, y + 4, f"{metin} {birim}", fontName="Govde", fontSize=8,
                     fillColor=GRI_KOYU))
    if logaritmik:
        d.add(String(genislik - 2, 2, "logaritmik ölçek", fontName="Govde-Italik",
                     fontSize=7, fillColor=GRI_KOYU, textAnchor="end"))
    return d


# ---------------------------------------------------------------------------
# Sayfa üst/alt bilgisi
# ---------------------------------------------------------------------------
def sayfa_suslemesi(canvas, doc):
    if doc.page == 1:
        return
    canvas.saveState()
    canvas.setFont("Govde", 8)
    canvas.setFillColor(GRI_KOYU)
    canvas.drawString(2 * cm, A4[1] - 1.3 * cm, "Kriptoloji Dersi – Güvenli Haberleşme Projesi")
    canvas.drawRightString(A4[0] - 2 * cm, 1.2 * cm, f"Sayfa {doc.page}")
    canvas.setStrokeColor(CIZGI)
    canvas.line(2 * cm, A4[1] - 1.45 * cm, A4[0] - 2 * cm, A4[1] - 1.45 * cm)
    canvas.restoreState()


# ---------------------------------------------------------------------------
# Rapor içeriği
# ---------------------------------------------------------------------------
def kapak(hikaye):
    hikaye += [
        Spacer(1, 3.2 * cm),
        p("Karadeniz Teknik Üniversitesi<br/>Of Teknoloji Fakültesi<br/>Yazılım Mühendisliği Bölümü",
          "kapak_alt"),
        Spacer(1, 1.6 * cm),
        p("Güvenli Haberleşme Uygulaması", "kapak_baslik"),
        Spacer(1, 0.4 * cm),
        p("RSA, Diffie-Hellman, ECC ve Kyber ile anahtar dağıtımı,<br/>"
          "AES-128 ile şifreli metin ve PDF aktarımı", "kapak_alt"),
        Spacer(1, 0.8 * cm),
        p("Kriptoloji Dersi Proje Raporu", "kapak_alt"),
        Spacer(1, 2.4 * cm),
        p("<b>Ders Sorumlusu:</b> Dr. Hakan AYDIN", "kapak"),
        Spacer(1, 0.6 * cm),
        p("<b>Grup Üyeleri</b><br/>Tahir Buğrahan Gök (Grup Lideri)<br/>"
          "Muhammed Safa Karaaslan<br/>Kadir Avcı", "kapak"),
        Spacer(1, 2.2 * cm),
        p(f"{['Ocak', 'Şubat', 'Mart', 'Nisan', 'Mayıs', 'Haziran', 'Temmuz', 'Ağustos', 'Eylül', 'Ekim', 'Kasım', 'Aralık'][date.today().month - 1]} {date.today().year}",
          "kapak"),
        PageBreak(),
    ]


def bolum1(h):
    h.append(p("1. Giriş ve Amaç", "h1"))
    h.append(p(
        "Bu projede, bir sunucu ve ona bağlanan birden fazla istemci arasında mesaj ve PDF "
        "dosyası alışverişi yapan bir haberleşme uygulaması geliştirilmiştir. Uygulamanın "
        "amacı, simetrik şifrelemenin (AES-128) güvenli olabilmesi için gereken ortak "
        "anahtarın ağ üzerinden nasıl dağıtılabileceğini dört farklı yöntemle göstermek ve "
        "bu yöntemleri aynı koşullarda karşılaştırmaktır."))
    h.append(p("Proje kapsamında gerçekleştirilenler:"))
    h += maddeler([
        "TCP soketleri üzerinde çok istemcili sunucu ve iki bilgisayar arasında çalışan istemci "
        "(terminal ve grafik arayüz).",
        "Dört anahtar dağıtım yöntemi: <b>RSA-2048</b> (OAEP ile anahtar taşıma), "
        "<b>Diffie-Hellman 2048</b>, <b>ECC (ECDH, P-256)</b> ve kuantum sonrası "
        "<b>Kyber (ML-KEM-768)</b>.",
        "Kütüphaneli ve <b>kütüphanesiz (manuel)</b> AES-128-CBC; ikisi aynı paket biçimini "
        "kullandığı için birbirinin şifrelediğini çözebilir.",
        "Şifresiz <b>güvensiz mod</b>: Wireshark ile şifreli ve şifresiz trafiğin farkını "
        "göstermek için.",
        "Dört yöntem için ortak performans ölçümü (anahtar üretimi, anahtar değişimi, paket "
        "boyutu) ve AES hız karşılaştırması.",
        "Birim ve uçtan uca testler (FIPS-197 ve NIST SP 800-38A test vektörleri dahil).",
    ])


def bolum2(h):
    h.append(p("2. Sistem Mimarisi", "h1"))
    h.append(p("2.1 Genel yapı", "h2"))
    h.append(p(
        "Sunucu (<font name='Kod'>server.py</font>) 65432 numaralı TCP portunu "
        "<font name='Kod'>0.0.0.0</font> üzerinden dinler; böylece aynı yerel ağdaki başka "
        "bir bilgisayardan da bağlanılabilir. Her istemci ayrı bir iş parçacığında (thread) "
        "yönetilir. İstemcinin ağ katmanı (<font name='Kod'>istemci_cekirdek.py</font>) hem "
        "terminal istemcisi hem de tkinter tabanlı arayüz (<font name='Kod'>client_gui.py</font>) "
        "tarafından ortak kullanılır."))
    h.append(p(
        "Her istemci sunucuyla <b>kendi</b> el sıkışmasını yapar ve kendine ait bir AES "
        "anahtarı elde eder. Bir istemciden gelen mesaj sunucuda o istemcinin anahtarıyla "
        "çözülür, ardından her alıcıya <b>alıcının kendi anahtarıyla</b> yeniden şifrelenerek "
        "iletilir. Bu sayede farklı yöntem seçmiş (ör. biri RSA, diğeri Kyber) ve hatta biri "
        "güvensiz modda bağlı istemciler aynı sohbete katılabilir."))
    h.append(p("2.2 Bağlantı kurulumu ve mesaj çerçeveleme", "h2"))
    h.append(p(
        "TCP bir bayt akışıdır; iki gönderim tek okumada birleşebilir ya da tek gönderim "
        "parçalanabilir. Bu nedenle ortak bir protokol (<font name='Kod'>protokol.py</font>) "
        "tanımlanmıştır:"))
    h.append(kod(
        "Kurulum:  istemci -> sunucu : 1 bayt seçim ('0' güvensiz, '1' RSA, '2' ECC, '3' DH, '4' Kyber)\n"
        "          sunucu  -> istemci: 1 bayt onay  ('K' tamam / 'R' red)\n"
        "El sıkışma verisi:  | uzunluk (4 B) | veri |\n"
        "Uygulama mesajı:    | uzunluk (4 B) | tür (1 B) | veri (güvenli modda IV + AES-CBC) |\n"
        "Türler: T = metin, B = dosya başlığı (JSON), P = dosya parçası (16 KB), E = SHA-256 özeti"))
    h.append(p("2.3 PDF aktarımı", "h2"))
    h.append(p(
        "PDF dosyası bir başlık çerçevesi (ad ve boyut), 16 KB'lık parça çerçeveleri ve dosyanın "
        "SHA-256 özetini taşıyan bitiş çerçevesiyle gönderilir. Sunucu dosyayı tamamen alıp "
        "boyutunu, <font name='Kod'>%PDF-</font> imzasını ve SHA-256 özetini doğrulamadan "
        "kimseye iletmez; dosya adı klasör geçişine karşı temizlenir ve en büyük boyut "
        "sınırlandırılır."))
    h.append(p("2.4 Sağlamlık", "h2"))
    h += maddeler([
        "<b>İstemci başına gönderim kuyruğu:</b> Sunucu mesajı doğrudan sokete yazmaz, alıcının "
        "kuyruğuna koyar. Yavaş okuyan bir alıcı diğer istemcileri bekletmez; kuyruğu 64 MB'ı "
        "aşan alıcının bağlantısı kesilir.",
        "<b>Sunucu günlüğü:</b> Bütün olaylar milisaniyelik zaman damgasıyla "
        "<font name='Kod'>sunucu_gunlugu.txt</font> dosyasına yazılır. Bu, Wireshark kayıtlarındaki "
        "paketleri sunucu olaylarıyla eşleştirmek için kullanılır.",
        "Uzunluk alanlarına üst sınır konmuştur (el sıkışma 64 KB, mesaj 16 MB); bozuk ya da "
        "kötü niyetli uzunluk değerleri belleği tüketemez.",
    ])


def bolum3(h):
    h.append(p("3. Anahtar Dağıtım Yöntemleri", "h1"))
    h.append(p(
        "Dört yöntemin hepsi Python <font name='Kod'>cryptography</font> kütüphanesiyle "
        "gerçeklenmiştir ve sonunda iki tarafın da aynı 16 baytlık AES-128 anahtarına "
        "ulaşmasını sağlar. RSA dışındaki yöntemlerde ortak sır doğrudan anahtar olarak "
        "kullanılmaz; <b>HKDF-SHA256</b> (RFC 5869) ile 16 bayta indirgenir. Her bağlantı için "
        "yeni anahtar çifti üretildiğinden, bir bağlantının anahtarı ele geçse bile diğer "
        "bağlantılar etkilenmez."))
    h.append(tablo([
        ["Yöntem", "Tür", "Akış", "Sonuç"],
        ["RSA-2048", "Anahtar taşıma",
         "Sunucu açık anahtarını gönderir; istemci rastgele 16 B AES anahtarını RSA-OAEP "
         "(SHA-256) ile şifreleyip yollar; sunucu çözer.", "AES anahtarını istemci seçer"],
        ["Diffie-Hellman 2048", "Anahtar anlaşması",
         "Sunucu p, g parametrelerini ve açık değerini gönderir; istemci aynı parametrelerle "
         "anahtar üretip açık değerini yollar; iki taraf g<super>ab</super> mod p hesaplar.",
         "Ortak sır → HKDF"],
        ["ECC (ECDH P-256)", "Anahtar anlaşması",
         "İki taraf P-256 eğrisinde anahtar üretip açık noktalarını değiştirir; ortak nokta "
         "hesaplanır.", "Ortak sır → HKDF"],
        ["Kyber (ML-KEM-768)", "Anahtar kapsülleme (KEM)",
         "Sunucu 1184 B açık anahtarını gönderir; istemci encapsulate ile 32 B sır ve 1088 B "
         "kapsül üretir; sunucu decapsulate ile aynı sırra ulaşır.", "Ortak sır → HKDF"],
    ], [3.0 * cm, 2.6 * cm, 8.0 * cm, 3.4 * cm]))
    h.append(Spacer(1, 6))
    h.append(p("3.1 Yöntemlere dair notlar", "h2"))
    h += maddeler([
        "<b>RSA:</b> AES anahtarını tek taraf (istemci) belirler. Sunucunun gizli anahtarı "
        "ileride ele geçirilirse kayıtlı trafik çözülebilir; projede her bağlantıya yeni RSA "
        "anahtarı üretilerek bu risk azaltılmıştır.",
        "<b>Diffie-Hellman:</b> 2048 bitlik parametre üretimi pahalı olduğundan (bu ölçümde "
        "yaklaşık 3,2 saniye) sunucu açılıştan sonraki ilk DH isteğinde bir kez üretir ve "
        "sonraki bağlantılarda yeniden kullanır. Parametreler açık bilgidir, yeniden kullanılmaları "
        "güvenliği azaltmaz; her bağlantıda yeni gizli anahtar üretilir.",
        "<b>ECC:</b> 256 bitlik eğri, yaklaşık 3072 bitlik RSA/DH ile aynı güvenlik düzeyini "
        "çok daha küçük anahtarlarla sağlar.",
        "<b>Kyber (ML-KEM-768):</b> NIST'in FIPS 203 ile standartlaştırdığı, kafes (lattice) "
        "tabanlı, kuantum bilgisayarlara karşı dayanıklı kabul edilen yöntemdir. "
        "<font name='Kod'>cryptography</font> 47 ve sonrası sürümlerde yerleşik geldiği için ek "
        "kütüphane gerekmemiştir.",
    ])
    h.append(p("3.2 Diffie-Hellman kullanımdan kaldırma uyarısı", "h2"))
    h.append(p(
        "DH kullanıldığında konsolda aşağıdaki uyarı görülür. Uyarıyı projenin kendi kodu değil, "
        "<font name='Kod'>cryptography</font> kütüphanesi (kullanılan sürüm 50.0.2) "
        "<font name='Kod'>hazmat/primitives/asymmetric/dh.py</font> modülünden "
        "<font name='Kod'>CryptographyDeprecationWarning</font> türünde verir:"))
    h.append(kod("CryptographyDeprecationWarning: Diffie-Hellman over finite fields (FFDH) is\n"
                 "deprecated and support will be removed in a future release. Use a more modern\n"
                 "key exchange algorithm."))
    h.append(p(
        "Kütüphane, sonlu cisim üzerindeki klasik DH'yi (FFDH) eski bir yöntem saydığı için "
        "ileride desteği kaldıracağını bildirmektedir. Gerekçesi; aynı güvenlik için ECDH'den "
        "çok daha büyük anahtar ve çok daha fazla hesaplama gerektirmesi (bkz. Bölüm 4) ve "
        "parametre seçiminde hata yapılmaya açık olmasıdır. Proje dokümanı DH'yi istediği için "
        "yöntem korunmuş, uyarı yalnızca konsolu kirletmemesi için gizlenmiştir: "
        "<font name='Kod'>server.py</font> ve <font name='Kod'>istemci_cekirdek.py</font> "
        "dosyalarında yalnızca metninde \"Diffie-Hellman\" geçen uyarılar, "
        "<font name='Kod'>olcum.py</font> ve <font name='Kod'>DH.py</font> dosyalarında ise "
        "<font name='Kod'>CryptographyDeprecationWarning</font> türü filtrelenir. Uyarının "
        "gizlenmesi DH'nin güvenliğini değiştirmez; bu yöntemin modern karşılıkları olan ECDH ve "
        "Kyber de projede ayrıca uygulanmıştır."))


def bolum4(h, yontemler, ek):
    h.append(p("4. Performans Ölçümleri", "h1"))
    h.append(p("4.1 Yöntem", "h2"))
    h.append(p(
        "Ölçümler <font name='Kod'>olcum.py</font> betiğiyle, dört yöntem için aynı kurallarla "
        f"yapılmıştır. Her yöntem için 1 ısınma turundan sonra {yontemler[0]['Ölçüm sayısı']} "
        "ölçüm alınmış; ortalama ve standart sapma verilmiştir. Süreler "
        "<font name='Kod'>time.perf_counter()</font> ile milisaniye cinsinden ölçülmüştür."))
    h += maddeler([
        "<b>Anahtar üretimi:</b> El sıkışmada üretilen tüm anahtar çiftlerinin üretimi ve açık "
        "anahtarın ağa gidecek biçime çevrilmesi. RSA ve Kyber'de yalnızca sunucu, DH ve ECC'de "
        "iki taraf da anahtar üretir (toplamı alınmıştır). DH parametre üretimi dahil değildir.",
        "<b>Anahtar değişimi:</b> Açık anahtarın alınmasından iki tarafın da aynı AES anahtarına "
        "ulaşmasına kadar geçen hesaplama süresi (ağ gecikmesi hariç).",
        "<b>Paket boyutu:</b> El sıkışmada iki yönde giden uygulama verisi (4 baytlık uzunluk "
        "öneki dahil, TCP/IP başlıkları hariç).",
        "<b>El sıkışma (soket):</b> Aynı el sıkışmanın projenin gerçek istemci fonksiyonlarıyla, "
        "bir soket çifti üzerinden uçtan uca süresi.",
    ])
    if "Ortam" in ek:
        h.append(p(f"Ölçüm ortamı: {ek['Ortam']}.", "kucuk"))

    h.append(p("4.2 Sonuçlar", "h2"))
    satirlar = [["Yöntem", "Anahtar üretimi (ms)", "Anahtar değişimi (ms)",
                 "S→İ (B)", "İ→S (B)", "Toplam (B)", "El sıkışma, soket (ms)"]]
    for y in yontemler:
        satirlar.append([
            f"<b>{y['Yöntem']}</b>",
            ort_ss(y['Anahtar üretimi ort (ms)'], y['Anahtar üretimi ss (ms)']),
            ort_ss(y['Anahtar değişimi ort (ms)'], y['Anahtar değişimi ss (ms)']),
            y["Sunucu->İstemci (B)"], y["İstemci->Sunucu (B)"], y["Toplam paket (B)"],
            ort_ss(y['El sıkışma soket ort (ms)'], y['El sıkışma soket ss (ms)']),
        ])
    h.append(tablo(satirlar, [3.6 * cm, 2.8 * cm, 2.8 * cm, 1.4 * cm, 1.4 * cm, 1.6 * cm, 3.4 * cm]))
    h.append(p(f"Tablo 1. Dört yöntemin {yontemler[0]['Ölçüm sayısı']} ölçümlük ortalaması ± "
               "standart sapma. S→İ: sunucudan istemciye, İ→S: istemciden sunucuya giden "
               "el sıkışma verisi. Ham değerler: olcum_ham.csv.", "kucuk"))
    param = ek.get("DH-2048 parametre üretimi (bir kerelik, ms)")
    if param:
        h.append(p(f"DH-2048 parametre üretimi (bir kerelik, tabloya dahil değil): "
                   f"{f(param, 1)} ms.", "kucuk"))

    adlar = [y["Yöntem"] for y in yontemler]
    h.append(KeepTogether([cubuk_grafik(
        "Şekil 1. Uçtan uca el sıkışma süresi (soket üzerinden)", adlar,
        [float(y["El sıkışma soket ort (ms)"]) for y in yontemler], "ms", logaritmik=True)]))
    h.append(Spacer(1, 10))
    h.append(KeepTogether([cubuk_grafik(
        "Şekil 2. El sıkışmada iki yönde giden toplam veri", adlar,
        [float(y["Toplam paket (B)"]) for y in yontemler], "B", basamak=0)]))
    h.append(Spacer(1, 6))

    h.append(p("4.3 Değerlendirme", "h2"))
    s = {y["Yöntem"].split()[0]: y for y in yontemler}

    def deger(k, alan):
        return float(s[k][alan]) if k in s else None

    yorumlar = []
    if "ECC" in s and "Kyber" in s:
        yorumlar.append(
            f"<b>En hızlı yöntemler Kyber ve ECC'dir.</b> Uçtan uca el sıkışma Kyber'de "
            f"{f(deger('Kyber', 'El sıkışma soket ort (ms)'))} ms, ECC'de "
            f"{f(deger('ECC', 'El sıkışma soket ort (ms)'))} ms sürmüştür. "
            + ("Kyber'in kuantum sonrası bir yöntem olmasına rağmen en az ECDH kadar hızlı "
               "olması dikkat çekicidir."
               if deger('Kyber', 'El sıkışma soket ort (ms)') <= deger('ECC', 'El sıkışma soket ort (ms)')
               else f"Kyber ECDH'den yaklaşık {f(deger('Kyber', 'El sıkışma soket ort (ms)') / deger('ECC', 'El sıkışma soket ort (ms)'), 1)} "
                    "kat yavaş kalsa da ikisi de milisaniye düzeyindedir; RSA ve DH'nin onlarca ve "
                    "yüzlerce milisaniyelik sürelerinin yanında bu fark pratikte önemsizdir."))
    if "Kyber" in s and "ECC" in s:
        oran = deger("Kyber", "Toplam paket (B)") / deger("ECC", "Toplam paket (B)")
        yorumlar.append(
            f"<b>Kyber'in bedeli boyuttur.</b> El sıkışmada toplam "
            f"{int(deger('Kyber', 'Toplam paket (B)'))} B veri gider; bu ECC'nin "
            f"({int(deger('ECC', 'Toplam paket (B)'))} B) yaklaşık {f(oran, 1)} katıdır. Kafes "
            "tabanlı şemalarda açık anahtar ve kapsül, eliptik eğri noktalarından çok daha büyüktür.")
    if "RSA-2048" in s:
        yorumlar.append(
            "<b>RSA'da maliyet anahtar üretimindedir.</b> 2048 bitlik iki asal sayının aranması "
            f"ortalama {f(deger('RSA-2048', 'Anahtar üretimi ort (ms)'))} ms sürmüş ve standart "
            f"sapması da büyüktür ({f(deger('RSA-2048', 'Anahtar üretimi ss (ms)'))} ms), çünkü "
            "asal aramasının kaç denemede biteceği rastgeledir. Anahtar değişimi (OAEP şifreleme "
            f"ve çözme) ise yalnızca {f(deger('RSA-2048', 'Anahtar değişimi ort (ms)'))} ms'dir.")
    if "Diffie-Hellman" in s:
        yorumlar.append(
            "<b>DH en yavaş yöntemdir.</b> Anahtar değişimi ortalama "
            f"{f(deger('Diffie-Hellman', 'Anahtar değişimi ort (ms)'))} ms sürmüştür. Bu sürenin "
            "büyük kısmı ortak sır hesabı (yaklaşık 1–2 ms) değil, PEM içinde gelen 2048 bitlik "
            "p parametresinin yüklenirken kütüphane tarafından doğrulanmasıdır ve iki tarafta da "
            "yapılır. Ayrıca parametreler her açık anahtarla birlikte gönderildiği için el sıkışma "
            f"verisi ({int(deger('Diffie-Hellman', 'Toplam paket (B)'))} B) ECC'nin yaklaşık "
            f"{f(deger('Diffie-Hellman', 'Toplam paket (B)') / deger('ECC', 'Toplam paket (B)'), 1)} katıdır.")
    yorumlar.append(
        "<b>Sonuç olarak</b> hız ve boyut birlikte düşünüldüğünde günümüz için en dengeli yöntem "
        "ECDH'dir; kuantum bilgisayar tehdidine karşı hazırlık gerekiyorsa Kyber, biraz daha "
        "büyük paketler karşılığında ECDH'ye çok yakın bir hız sunmaktadır. Gerçek sistemlerde (ör. TLS 1.3) bu "
        "yüzden ikisini birlikte kullanan karma (hibrit) el sıkışmalar tercih edilmeye başlanmıştır.")
    h += maddeler(yorumlar)


def bolum5(h):
    h.append(p("5. AES-128 Uygulaması", "h1"))
    h.append(p(
        "Mesajlar ve dosya parçaları AES-128-CBC ile şifrelenir. Her mesaj için "
        "<font name='Kod'>os.urandom</font> ile yeni bir 16 baytlık IV üretilir ve şifreli verinin "
        "başına eklenir; veri PKCS#7 ile 16 baytın katına tamamlanır. Projede iki uygulama vardır:"))
    h += maddeler([
        "<b>Kütüphaneli AES</b> (<font name='Kod'>sifreleme.py</font>): "
        "<font name='Kod'>cryptography</font> kütüphanesi.",
        "<b>Manuel AES</b> (<font name='Kod'>aes_manual.py</font>, "
        "<font name='Kod'>sifreleme_manuel.py</font>): S-kutusu, anahtar genişletme, SubBytes, "
        "ShiftRows, MixColumns ve AddRoundKey kütüphane kullanılmadan yazılmıştır. MixColumns'taki "
        "GF(2<super>8</super>) çarpımları, modül yüklenirken bir kez hesaplanan çarpım tablolarından "
        "okunarak hızlandırılmıştır.",
    ])
    h.append(p(
        "İki uygulama aynı paket biçimini (IV + şifreli veri) ürettiği için istemciler farklı "
        "uygulamaları seçse bile birbirini anlar. Manuel AES'in doğruluğu FIPS-197 Ek C.1 "
        "test vektörüyle (beklenen ve elde edilen şifreli metin: "
        "<font name='Kod'>69c4e0d86a7b0430d8cdb78070b4c55a</font>) ve NIST SP 800-38A CBC test "
        "vektörleriyle doğrulanmıştır."))
    h.append(p("5.1 Hız karşılaştırması", "h2"))
    h.append(tablo([
        ["Veri", "İşlem", "Manuel AES", "Kütüphaneli AES", "Oran"],
        ["16 KB", "Şifreleme", "24,6 ms (0,64 MB/s)", "0,013 ms (1228 MB/s)", "≈ 1900×"],
        ["16 KB", "Çözme", "26,9 ms (0,58 MB/s)", "0,006 ms (2457 MB/s)", "≈ 4200×"],
        ["256 KB", "Şifreleme", "394,9 ms (0,63 MB/s)", "0,375 ms (667 MB/s)", "≈ 1050×"],
        ["256 KB", "Çözme", "427,5 ms (0,58 MB/s)", "0,197 ms (1271 MB/s)", "≈ 2200×"],
    ], [2.0 * cm, 2.4 * cm, 4.4 * cm, 4.4 * cm, 2.4 * cm]))
    h.append(p("Tablo 2. AES-128-CBC hız testi (python aes_compare.py --hiz-testi 256; "
               "Windows 11, Python 3.14, cryptography 50.0.2). Oran, manuel AES'in kaç kat yavaş "
               "olduğunu gösterir.", "kucuk"))
    h.append(p(
        "Kütüphane, AES'i C dilinde ve işlemcinin AES-NI donanım komutlarıyla çalıştırdığı için "
        "saf Python'daki manuel uygulamadan üç dört basamak daha hızlıdır. Manuel AES kısa metin "
        "mesajları için fark edilmeyecek kadar hızlıdır (16 KB'lık bir PDF parçası ~25 ms), ancak "
        "büyük PDF'lerde belirgin gecikme yaratır."))
    h.append(p("5.2 Çalışma modu, IV ve dolgu", "h2"))
    h += maddeler([
        "<b>ECB ve CBC:</b> Aynı iki 16 baytlık blok ECB'de aynı şifreli bloklara dönüşür ve "
        "desen sızar. CBC'de her blok bir öncekiyle XOR'landığı için aynı bloklar farklı şifrelenir "
        "(<font name='Kod'>aes_farklar.py</font>).",
        "<b>IV:</b> Aynı metin ve anahtar, farklı IV ile tamamen farklı şifreli metin verir; bu "
        "yüzden her mesajda yeni IV üretilir.",
        "<b>PKCS#7:</b> Tam 16 baytlık metne bile 16 baytlık bir dolgu bloğu eklenir; çözen taraf "
        "dolguyu doğrular ve hatalı dolguyu reddeder.",
    ])


def bolum6(h):
    h.append(p("6. Wireshark ile Trafik İncelemesi", "h1"))
    h.append(p(
        "Haberleşme 65432 numaralı TCP portundan yapılır; Wireshark'ta "
        "<font name='Kod'>tcp.port == 65432</font> filtresiyle yalnızca uygulamanın trafiği "
        "görüntülenir ve ilgili pakete sağ tıklanıp <i>Follow → TCP Stream</i> seçilerek "
        "akışın içeriği okunur."))
    h.append(p("6.1 Mevcut kayıt", "h2"))
    h.append(p(
        "Depodaki <font name='Kod'>guvensiz_mod.pcapng</font> kaydı projenin erken aşamasında, "
        "tek bilgisayarda (127.0.0.1 geri döngü arayüzü) ve mesaj çerçeveleme eklenmeden önceki "
        "protokolle alınmıştır. Kayıtta istemcinin gönderdiği "
        "<i>\"Merhaba Sunucu! Ben 1. İstemci.\"</i> mesajı paket içeriğinde açık metin olarak "
        "okunabilmektedir. Bu, şifreleme olmadan ağı dinleyen herkesin mesajları görebileceğini "
        "göstermektedir."))
    h.append(p("6.2 Güncel protokolle alınacak kayıtlar", "h2"))
    h.append(p(
        "Hocamızın geri bildirimi doğrultusunda, güncel protokolle ve <b>iki ayrı bilgisayar</b> "
        "arasında (sunucu bir bilgisayarda, istemci diğerinde) her mod için ayrı kayıt alınacaktır:"))
    h.append(tablo([
        ["Kayıt dosyası", "Mod", "Kayıtta beklenen"],
        ["guvensiz_mod.pcapng", "Güvensiz ('0')", "Metin mesajı ve PDF içeriği (%PDF- imzası) açık okunur."],
        ["guvenli_rsa.pcapng", "RSA-2048 ('1')", "S→İ 455 B PEM açık anahtar, İ→S 260 B şifreli AES anahtarı; sonrası okunamaz."],
        ["guvenli_ecc.pcapng", "ECDH P-256 ('2')", "İki yönde ~182 B PEM açık anahtar; sonrası okunamaz."],
        ["guvenli_dh.pcapng", "DH-2048 ('3')", "İki yönde ~805 B (p, g dahil) PEM; sonrası okunamaz."],
        ["guvenli_kyber.pcapng", "ML-KEM-768 ('4')", "S→İ 1188 B açık anahtar, İ→S 1092 B kapsül; sonrası okunamaz."],
    ], [4.0 * cm, 3.2 * cm, 9.8 * cm]))
    h.append(p("Tablo 3. Alınacak kayıtlar ve Tablo 1'deki paket boyutlarıyla beklenen eşleşme "
               "(Wireshark'ta TCP/IP başlıkları da eklenir). Bu bölüm kayıtlar alındıktan sonra "
               "ekran görüntüleriyle güncellenecektir.", "kucuk"))
    h.append(p(
        "Güvenli modda el sıkışmadan sonraki her çerçeve <i>uzunluk + tür + IV + şifreli veri</i> "
        "biçimindedir; aynı mesaj iki kez gönderilse bile rastgele IV nedeniyle paket içerikleri "
        "farklıdır. Sunucu günlüğündeki zaman damgaları, kayıttaki paketlerin hangi olaya ait "
        "olduğunu eşleştirmek için kullanılacaktır."))


def bolum7(h):
    h.append(p("7. Güvenlik Değerlendirmesi ve Sınırlamalar", "h1"))
    h.append(p("Uygulama pasif dinlemeye karşı gizlilik sağlar. Bununla birlikte, bir ders "
               "projesi olarak bilinçli olarak kapsam dışında bırakılan noktalar şunlardır:"))
    h += maddeler([
        "<b>Kimlik doğrulama yoktur:</b> Sunucunun açık anahtarı bir sertifika ya da imzayla "
        "doğrulanmaz. Araya giren aktif bir saldırgan (ortadaki adam) iki tarafla ayrı ayrı el "
        "sıkışma yapabilir. Gerçek sistemlerde bu, sertifikalar (TLS) ya da önceden paylaşılmış "
        "anahtar parmak izleriyle çözülür.",
        "<b>CBC bütünlük sağlamaz:</b> Proje AES-128-CBC istediği için mesaj doğrulama kodu "
        "(HMAC) ya da GCM gibi kimlik doğrulamalı mod eklenmemiştir. PDF'lerde SHA-256 özeti "
        "bozulmayı tespit eder, metin mesajlarında böyle bir kontrol yoktur.",
        "<b>Uçtan uca değil, sunucu üzerinden şifreleme:</b> Sunucu mesajları çözüp alıcının "
        "anahtarıyla yeniden şifrelediği için içeriği görebilir; sunucuya güvenilmesi gerekir.",
        "<b>Manuel AES</b> tablo erişimleri üzerinden zamanlama yan kanallarına karşı korumalı "
        "değildir; eğitim amaçlıdır, gerçek kullanımda kütüphane tercih edilmelidir.",
        "<b>Sonlu cisim DH</b> kütüphane tarafından kullanımdan kaldırılma sürecindedir (Bölüm 3.2).",
    ])


def bolum8(h):
    h.append(p("8. Testler", "h1"))
    h.append(p("Proje kökünde <font name='Kod'>python -m unittest test_aes_manual test_uctan_uca</font> "
               "komutuyla çalışan 23 test bulunmaktadır ve hepsi başarılıdır:"))
    h += maddeler([
        "<b>test_aes_manual.py:</b> Anahtar genişletme (FIPS-197 Ek A.1), tek blok şifreleme ve "
        "çözme (FIPS-197 Ek C.1), PKCS#7 dolgu ve hatalı dolgunun reddi, CBC (NIST SP 800-38A "
        "F.2.1), rastgele girdilerle kütüphaneyle çapraz doğrulama.",
        "<b>test_uctan_uca.py:</b> Gerçek sunucu ve istemcilerle; dört yöntemin her biri ve iki "
        "AES uygulamasıyla metin mesajlaşma, manuel ve kütüphaneli AES'in birbirini anlaması, "
        "güvensiz mod, güvenli ve güvensiz istemcilerin bir arada çalışması, bilinmeyen yöntemin "
        "reddi, PDF aktarımı ve geçersiz PDF'in gönderilmemesi.",
    ])


def bolum9(h):
    h.append(KeepTogether([p("9. Görev Dağılımı", "h1"), tablo([
        ["Üye", "Sorumluluk", "Başlıca katkılar"],
        ["Tahir Buğrahan Gök (Lider)", "Asimetrik kriptografi, performans ölçümü, proje analizi",
         "RSA, DH, ECC ve Kyber algoritmaları; RSA, ECC ve DH el sıkışmalarının soket "
         "altyapısına entegrasyonu; Kyber (ML-KEM-768) el sıkışması ve el sıkışma verisinin "
         "uzunluk önekiyle gönderilmesi; dört yöntem için ortak ölçüm betiği (olcum.py); proje raporu."],
        ["Muhammed Safa Karaaslan", "Ağ ve sunucu altyapısı",
         "TCP sunucu/istemci iskeleti, çok istemci desteği, algoritma seçimi ve istemci başına "
         "anahtar, mesaj çerçeveleme, AES-CBC mesajlaşma, güvensiz mod ve Wireshark kaydı, PDF "
         "aktarımı, iki bilgisayar desteği, gönderim kuyruğu, sunucu günlüğü."],
        ["Kadir Avcı", "Manuel AES ve istemci arayüzü",
         "Kütüphanesiz AES-128, kütüphaneyle karşılaştırma ve hız testi, FIPS-197 / SP 800-38A "
         "testleri, mod/IV/dolgu gösterimi, tkinter arayüzü, arayüzden PDF gönderme, uçtan uca testler."],
    ], [3.6 * cm, 3.8 * cm, 9.6 * cm])]))


def bolum10(h):
    h.append(p("10. Sonuç", "h1"))
    h.append(p(
        "Proje kapsamında dört anahtar dağıtım yöntemiyle AES-128 anahtarı paylaşan, metin ve PDF "
        "aktarabilen, iki bilgisayar arasında çalışan bir haberleşme uygulaması geliştirilmiştir. "
        "Ölçümler; ECDH'nin hız ve boyut açısından en dengeli yöntem olduğunu, Kyber'in kuantum "
        "sonrası güvenliği ECDH'ye yakın bir hızla ama yaklaşık altı kat daha büyük el sıkışma "
        "verisiyle sağladığını, sonlu cisim DH'nin ise hem en yavaş hem de kütüphane tarafından "
        "kullanımdan kaldırılmakta olan yöntem olduğunu göstermiştir. Kütüphanesiz AES uygulaması "
        "resmi test vektörleriyle doğrulanmış, ancak kütüphaneden yaklaşık üç basamak yavaş "
        "olduğu görülmüştür."))
    h.append(p("Kaynaklar", "h1"))
    kaynaklar = [
        "NIST FIPS 197, <i>Advanced Encryption Standard (AES)</i>, 2001 (güncelleme 2023).",
        "NIST SP 800-38A, <i>Recommendation for Block Cipher Modes of Operation</i>, 2001.",
        "NIST FIPS 203, <i>Module-Lattice-Based Key-Encapsulation Mechanism Standard</i>, 2024.",
        "RFC 8017, <i>PKCS #1: RSA Cryptography Specifications Version 2.2</i> (RSA-OAEP), 2016.",
        "RFC 5869, <i>HMAC-based Extract-and-Expand Key Derivation Function (HKDF)</i>, 2010.",
        "NIST SP 800-56A Rev. 3, <i>Pair-Wise Key-Establishment Schemes Using Discrete Logarithm "
        "Cryptography</i>, 2018.",
        "pyca/cryptography belgeleri, https://cryptography.io",
    ]
    h += [Paragraph(k, B["madde"], bulletText=f"[{i}]") for i, k in enumerate(kaynaklar, 1)]


def main():
    global B
    fontlari_yukle()
    B = bicimler()
    yontemler, ek = olcumleri_oku()

    belge = SimpleDocTemplate(
        CIKTI, pagesize=A4, leftMargin=2 * cm, rightMargin=2 * cm,
        topMargin=2 * cm, bottomMargin=2 * cm,
        title="Güvenli Haberleşme Uygulaması – Proje Raporu",
        author="Tahir Buğrahan Gök, Muhammed Safa Karaaslan, Kadir Avcı",
        subject="Kriptoloji Dersi Proje Raporu")
    h = []
    kapak(h)
    bolum1(h)
    bolum2(h)
    bolum3(h)
    bolum4(h, yontemler, ek)
    bolum5(h)
    bolum6(h)
    bolum7(h)
    bolum8(h)
    bolum9(h)
    bolum10(h)
    belge.build(h, onFirstPage=sayfa_suslemesi, onLaterPages=sayfa_suslemesi)
    print(f"Kaydedildi: {CIKTI}")


if __name__ == "__main__":
    main()

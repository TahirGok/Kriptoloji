"""rapor_olustur.py - Proje raporunu (PDF) üretir.

Rapor, hocanın proje dokümanındaki (Bölüm 8, Rapor Şablonu) başlık sırasını izler:
Kapak, 1 Giriş, 2 Sistem Mimarisi, 3 Güvenli Mod Akışı, 4 Anahtar Dağıtım Yöntemleri,
5 Manuel AES, 6 Wireshark Analizi, 7 Karşılaşılan Sorunlar ve Çözümler, 8 Sonuç,
9 Görev Dağılımı, Ekler.

Performans tablosu ve grafikler elle yazılmaz: proje kökündeki olcum_sonuclari.csv
dosyasından (olcum.py çıktısı) okunur. Wireshark ekran görüntüleri
wireshark_istemci2/ws_*.png dosyalarından alınır. Ölçüm ya da görüntüler yenilenirse rapor
bu betikle yeniden üretilir:

    python olcum.py                  # ölçümleri yenile (isteğe bağlı)
    python rapor/rapor_olustur.py    # rapor/Kriptoloji_Proje_Raporu.pdf

Gereksinim (yalnızca rapor için, uygulama için gerekmez):  pip install reportlab
Yazı tipi: Türkçe karakterler için Windows'taki Arial ve Consolas kullanılır; bulunamazsa
Liberation Sans (Arial ile aynı ölçüler) ya da DejaVu yazı tipleri aranır.
"""
import csv
import os
import subprocess
import sys
from datetime import date

import reportlab
from reportlab.graphics.shapes import Drawing, Line, Polygon, Rect, String
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_JUSTIFY
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import cm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (Image, KeepTogether, PageBreak, Paragraph, Preformatted,
                                SimpleDocTemplate, Spacer, Table, TableStyle)

KLASOR = os.path.dirname(os.path.abspath(__file__))
KOK = os.path.dirname(KLASOR)
CIKTI = os.path.join(KLASOR, "Kriptoloji_Proje_Raporu.pdf")
OLCUM_CSV = os.path.join(KOK, "olcum_sonuclari.csv")
GORUNTU_KLASORU = os.path.join(KOK, "wireshark_istemci2")

GITHUB = "https://github.com/TahirGok/Kriptoloji"

# Kapakta gösterilecek grup üyeleri ve öğrenci numaraları (numara boşsa kapakta boşluk bırakılır).
UYELER = [
    ("Tahir Buğrahan Gök", "449208", "Grup Lideri"),
    ("Muhammed Safa Karaaslan", "445883", ""),
    ("Kadir Avcı", "445875", ""),
]

# Wireshark kayıtlarının alındığı ağ (telefon hotspot'u). Kayıtlardaki IP adresleri.
SUNUCU_IP = "172.20.10.3"
ISTEMCI1_IP = "172.20.10.2"
ISTEMCI2_IP = "172.20.10.5"

AYLAR = ["Ocak", "Şubat", "Mart", "Nisan", "Mayıs", "Haziran", "Temmuz", "Ağustos", "Eylül",
         "Ekim", "Kasım", "Aralık"]

# ---------------------------------------------------------------------------
# Yazı tipleri
# ---------------------------------------------------------------------------
_LIB = "/usr/share/fonts/truetype/liberation/"  # Arial ile aynı ölçülerde (Linux)
FONT_ADAYLARI = {
    "Govde": ["C:/Windows/Fonts/arial.ttf", _LIB + "LiberationSans-Regular.ttf",
              "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"],
    "Govde-Kalin": ["C:/Windows/Fonts/arialbd.ttf", _LIB + "LiberationSans-Bold.ttf",
                    "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"],
    "Govde-Italik": ["C:/Windows/Fonts/ariali.ttf", _LIB + "LiberationSans-Italic.ttf",
                     "/usr/share/fonts/truetype/dejavu/DejaVuSans-Oblique.ttf"],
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
TURUNCU = colors.HexColor("#C0662B")
YESIL = colors.HexColor("#2F7D4F")


def bicimler():
    b = {}
    b["govde"] = ParagraphStyle("govde", fontName="Govde", fontSize=10.5, leading=14.5,
                                alignment=TA_JUSTIFY, spaceAfter=5)
    b["madde"] = ParagraphStyle("madde", parent=b["govde"], leftIndent=14, bulletIndent=4,
                                spaceAfter=2.5)
    b["h1"] = ParagraphStyle("h1", fontName="Govde-Kalin", fontSize=15, leading=19,
                             textColor=LACIVERT, spaceBefore=12, spaceAfter=7)
    b["h2"] = ParagraphStyle("h2", fontName="Govde-Kalin", fontSize=12, leading=16,
                             textColor=LACIVERT, spaceBefore=8, spaceAfter=4)
    b["kucuk"] = ParagraphStyle("kucuk", fontName="Govde", fontSize=8.5, leading=11,
                                textColor=GRI_KOYU, spaceAfter=7)
    b["tablo"] = ParagraphStyle("tablo", fontName="Govde", fontSize=8.5, leading=11)
    b["tablo_kod"] = ParagraphStyle("tablo_kod", fontName="Kod", fontSize=7.6, leading=9.5)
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
    b["altyazi"] = ParagraphStyle("altyazi", fontName="Govde", fontSize=8.3, leading=10.5,
                                  textColor=GRI_KOYU, alignment=TA_CENTER)
    return b


B = None  # main() içinde doldurulur


def p(metin, stil="govde"):
    return Paragraph(metin, B[stil])


def maddeler(liste):
    return [Paragraph(m, B["madde"], bulletText="•") for m in liste]


def numarali(liste):
    return [Paragraph(m, B["madde"], bulletText=f"{i}.") for i, m in enumerate(liste, 1)]


def kodf(metin):
    return f"<font name='Kod'>{metin}</font>"


def tablo(satirlar, genislikler, baslik_satiri=True, kod_sutunlari=()):
    veri = []
    for i, satir in enumerate(satirlar):
        satir_verisi = []
        for j, h in enumerate(satir):
            if baslik_satiri and i == 0:
                stil = "tablo_b"
            elif j in kod_sutunlari:
                stil = "tablo_kod"
            else:
                stil = "tablo"
            satir_verisi.append(Paragraph(str(h), B[stil]))
        veri.append(satir_verisi)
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


def dh_param_metni(ek):
    """CSV'deki DH parametre üretim süresini 'yaklaşık 17,3 saniye' biçiminde verir."""
    deger = ek.get("DH-2048 parametre üretimi (bir kerelik, ms)")
    if not deger:
        return None
    return f"{f(float(deger) / 1000, 1)} saniye"


# ---------------------------------------------------------------------------
# GitHub commit özeti
# ---------------------------------------------------------------------------
YAZAR_ADLARI = {
    "Tahir": "Tahir Buğrahan Gök", "Tahir Gök": "Tahir Buğrahan Gök",
    "KaraaslanSafa": "Muhammed Safa Karaaslan", "KadirA38": "Kadir Avcı",
}


def commit_ozeti():
    """git log'dan üye başına commit sayısı ile ilk/son commit tarihini çıkarır.
    git bulunamazsa None döner (rapor yine üretilir, tablo yazılmaz)."""
    adaylar = ["git", r"C:\Program Files\Git\cmd\git.exe"]
    for git in adaylar:
        try:
            cikti = subprocess.run(
                [git, "log", "--no-merges", "--format=%an|%ad", "--date=short"],
                cwd=KOK, capture_output=True, text=True, encoding="utf-8", timeout=20)
        except (OSError, subprocess.SubprocessError):
            continue
        if cikti.returncode != 0 or not cikti.stdout.strip():
            continue
        ozet = {}
        for satir in cikti.stdout.strip().splitlines():
            yazar, tarih = satir.rsplit("|", 1)
            ad = YAZAR_ADLARI.get(yazar, yazar)
            k = ozet.setdefault(ad, {"sayi": 0, "ilk": tarih, "son": tarih})
            k["sayi"] += 1
            k["ilk"] = min(k["ilk"], tarih)
            k["son"] = max(k["son"], tarih)
        return ozet
    return None


def tarih_tr(iso):
    y, a, g = iso.split("-")
    return f"{int(g)} {AYLAR[int(a) - 1]} {y}"


# ---------------------------------------------------------------------------
# Çizim yardımcıları
# ---------------------------------------------------------------------------
def ok(d, x1, y1, x2, y2, renk=GRI_KOYU, kalinlik=0.9, cift=False, kesikli=False):
    """(x1,y1)'den (x2,y2)'ye ok çizer."""
    import math
    cizgi = Line(x1, y1, x2, y2, strokeColor=renk, strokeWidth=kalinlik)
    if kesikli:
        cizgi.strokeDashArray = [3, 2]
    d.add(cizgi)

    def bas(xa, ya, xb, yb):
        aci = math.atan2(yb - ya, xb - xa)
        u, g = 6, 2.6
        d.add(Polygon([xb, yb,
                       xb - u * math.cos(aci) + g * math.sin(aci), yb - u * math.sin(aci) - g * math.cos(aci),
                       xb - u * math.cos(aci) - g * math.sin(aci), yb - u * math.sin(aci) + g * math.cos(aci)],
                      fillColor=renk, strokeColor=renk, strokeWidth=0.3))
    bas(x1, y1, x2, y2)
    if cift:
        bas(x2, y2, x1, y1)


def kutu(d, x, y, w, h, satirlar, dolgu=GRI_ACIK, kenar=LACIVERT, ilk_kalin=True):
    d.add(Rect(x, y, w, h, fillColor=dolgu, strokeColor=kenar, strokeWidth=0.8, rx=4, ry=4))
    satir_h = 10.5
    bas_y = y + h / 2 + (len(satirlar) - 1) * satir_h / 2 - 3
    for i, metin in enumerate(satirlar):
        d.add(String(x + w / 2, bas_y - i * satir_h, metin,
                     fontName="Govde-Kalin" if (i == 0 and ilk_kalin) else "Govde",
                     fontSize=8.6 if i == 0 else 7.8, fillColor=LACIVERT if i == 0 else GRI_KOYU,
                     textAnchor="middle"))


def topoloji_cizimi():
    G, H = 17 * cm, 5.6 * cm
    d = Drawing(G, H)
    # Hotspot
    hx, hy, hw, hh = G / 2 - 2.6 * cm, H - 1.55 * cm, 5.2 * cm, 1.3 * cm
    kutu(d, hx, hy, hw, hh, ["Telefon hotspot'u (Wi-Fi)", "Ağ: 172.20.10.x"], dolgu=colors.white)
    # Bilgisayarlar
    bw, bh, by = 5.0 * cm, 2.35 * cm, 0.35 * cm
    xler = [0.15 * cm, G / 2 - bw / 2, G - bw - 0.15 * cm]
    bilgiler = [
        ["Bilgisayar B – İstemci 1", f"IP: {ISTEMCI1_IP}", "client_gui.py",
         "Wireshark: wireshark_istemci1/"],
        ["Bilgisayar A – Sunucu", f"IP: {SUNUCU_IP}", "server.py (TCP 65432)",
         "Wireshark: wireshark_sunucu/"],
        ["Bilgisayar C – İstemci 2", f"IP: {ISTEMCI2_IP}", "client_gui.py",
         "Wireshark: wireshark_istemci2/"],
    ]
    for x, bilgi in zip(xler, bilgiler):
        dolgu = colors.HexColor("#E3ECF7") if "Sunucu" in bilgi[0] else GRI_ACIK
        kutu(d, x, by, bw, bh, bilgi, dolgu=dolgu)
        d.add(Line(x + bw / 2, by + bh, hx + hw / 2, hy, strokeColor=CIZGI, strokeWidth=1.2))
    # Mantıksal bağlantılar (istemci -> sunucu)
    oy = by + bh * 0.42
    ok(d, xler[0] + bw, oy, xler[1], oy, renk=VURGU, kesikli=True, cift=True)
    ok(d, xler[2], oy, xler[1] + bw, oy, renk=VURGU, kesikli=True, cift=True)
    d.add(String((xler[0] + bw + xler[1]) / 2, oy + 4, "TCP 65432", fontName="Govde",
                 fontSize=7, fillColor=VURGU, textAnchor="middle"))
    d.add(String((xler[2] + xler[1] + bw) / 2, oy + 4, "TCP 65432", fontName="Govde",
                 fontSize=7, fillColor=VURGU, textAnchor="middle"))
    return d


def akis_cizimi():
    """İstemci 1 -> Sunucu -> İstemci 2 güvenli mod akışı (sıralama diyagramı)."""
    G = 17 * cm
    adimlar = [
        # (kimden, kime, etiket, tür)  tür: ok / cift / not
        ("I1", "S", "TCP bağlantısı (port 65432)", "ok"),
        ("I1", "S", "Seçim: '1' RSA, '2' ECC, '3' DH, '4' Kyber", "ok"),
        ("S", "I1", "Onay: 'K' (desteklenmezse 'R')", "ok"),
        ("I1", "S", "El sıkışma (Bölüm 4) → ortak anahtar K1", "cift"),
        ("S", "S", "İstemci 2 de aynı adımlarla bağlanır → K2", "not"),
        ("I1", "S", "[uzunluk | T | IV + AES-CBC_K1(mesaj)]", "ok"),
        ("S", "S", "K1 ile çöz → günlüğe yaz → \"[İstemci 1] mesaj\"", "not"),
        ("S", "I2", "[uzunluk | T | IV' + AES-CBC_K2(...)]", "ok"),
        ("I1", "S", "PDF: B (ad, boyut), P × n, E (SHA-256)", "ok"),
        ("S", "S", "Boyut, %PDF- imzası ve SHA-256 doğrula → kaydet", "not"),
        ("S", "I2", "B, P × n, E — K2 ile yeniden şifreli", "ok"),
        ("S", "I1", "ACK: \"alındı, doğrulandı, iletildi\" (K1)", "ok"),
    ]
    satir_h = 0.72 * cm
    ust = 1.25 * cm
    H = ust + satir_h * len(adimlar) + 0.3 * cm
    d = Drawing(G, H)
    x = {"I1": 1.7 * cm, "S": G / 2, "I2": G - 1.7 * cm}
    basliklar = {"I1": ("İstemci 1", ISTEMCI1_IP), "S": ("Sunucu", SUNUCU_IP),
                 "I2": ("İstemci 2", ISTEMCI2_IP)}
    for k, xx in x.items():
        d.add(Rect(xx - 1.6 * cm, H - 0.85 * cm, 3.2 * cm, 0.78 * cm,
                   fillColor=LACIVERT, strokeColor=None, rx=3, ry=3))
        d.add(String(xx, H - 0.42 * cm, basliklar[k][0], fontName="Govde-Kalin", fontSize=7.6,
                     fillColor=colors.white, textAnchor="middle"))
        d.add(String(xx, H - 0.72 * cm, basliklar[k][1], fontName="Govde", fontSize=6.8,
                     fillColor=colors.white, textAnchor="middle"))
        cz = Line(xx, H - 0.85 * cm, xx, 0.15 * cm, strokeColor=CIZGI, strokeWidth=0.8)
        cz.strokeDashArray = [2, 2]
        d.add(cz)
    for i, (a, b, etiket, tur) in enumerate(adimlar):
        y = H - ust - i * satir_h - 0.25 * cm
        if tur == "not":
            w = 7.6 * cm
            d.add(Rect(x["S"] - w / 2, y - 5, w, 13, fillColor=colors.HexColor("#FFF4E5"),
                       strokeColor=TURUNCU, strokeWidth=0.6, rx=2, ry=2))
            d.add(String(x["S"], y - 1, etiket, fontName="Govde-Italik", fontSize=7.2,
                         fillColor=GRI_KOYU, textAnchor="middle"))
            continue
        renk = YESIL if "ACK" in etiket else (TURUNCU if b == "I2" else VURGU)
        ok(d, x[a], y - 4, x[b], y - 4, renk=renk, cift=(tur == "cift"))
        orta = (x[a] + x[b]) / 2
        d.add(String(orta, y, etiket, fontName="Govde", fontSize=7, fillColor=GRI_KOYU,
                     textAnchor="middle"))
    return d


def cubuk_grafik(baslik, etiketler, degerler, birim, logaritmik=False, genislik=16 * cm, basamak=2):
    import math
    satir_h, ust, sol, sag_bosluk = 20, 24, 135, 70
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
        xx = sol + olcek(iz)
        d.add(Line(xx, taban_y, xx, yukseklik - ust + 4, strokeColor=CIZGI, strokeWidth=0.4))
        etiket = (f"{iz:g}" if logaritmik else f"{iz:,.0f}".replace(",", "."))
        d.add(String(xx, taban_y - 11, etiket, fontName="Govde", fontSize=7,
                     fillColor=GRI_KOYU, textAnchor="middle"))

    for i, (etiket, deger) in enumerate(zip(etiketler, degerler)):
        y = yukseklik - ust - (i + 1) * satir_h + 5
        d.add(String(sol - 6, y + 4, etiket, fontName="Govde", fontSize=8.5,
                     textAnchor="end"))
        w = max(olcek(deger), 1)
        d.add(Rect(sol, y, w, satir_h - 8, fillColor=VURGU, strokeColor=None))
        metin = f"{deger:,.{basamak}f}".replace(",", "X").replace(".", ",").replace("X", ".")
        d.add(String(sol + w + 4, y + 3, f"{metin} {birim}", fontName="Govde", fontSize=8,
                     fillColor=GRI_KOYU))
    if logaritmik:
        d.add(String(genislik - 2, 2, "logaritmik ölçek", fontName="Govde-Italik",
                     fontSize=7, fillColor=GRI_KOYU, textAnchor="end"))
    return d


def goruntu(dosya, genislik):
    yol = os.path.join(GORUNTU_KLASORU, dosya)
    if not os.path.exists(yol):
        return p(f"[{dosya} bulunamadı]", "kucuk")
    from reportlab.lib.utils import ImageReader
    w, h = ImageReader(yol).getSize()
    return Image(yol, width=genislik, height=genislik * h / w)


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
def kapak(h):
    bugun = date.today()
    uye_satirlari = []
    for ad, no, rol in UYELER:
        ek = f" ({rol})" if rol else ""
        numara = no if no else "...................."
        uye_satirlari.append(f"{ad}{ek} – Öğrenci No: {numara}")
    h += [
        Spacer(1, 2.6 * cm),
        p("Karadeniz Teknik Üniversitesi<br/>Of Teknoloji Fakültesi<br/>Yazılım Mühendisliği Bölümü",
          "kapak_alt"),
        Spacer(1, 1.3 * cm),
        p("Kriptoloji Dersi", "kapak_alt"),
        Spacer(1, 0.3 * cm),
        p("Güvenli Haberleşme Projesi", "kapak_baslik"),
        Spacer(1, 0.4 * cm),
        p("RSA, Diffie-Hellman, ECC ve Kyber ile anahtar dağıtımı,<br/>"
          "AES-128 ile şifreli metin ve PDF aktarımı", "kapak_alt"),
        Spacer(1, 2.0 * cm),
        p("<b>Ders Sorumlusu:</b> Dr. Hakan AYDIN", "kapak"),
        Spacer(1, 0.6 * cm),
        p("<b>Grup Üyeleri</b><br/>" + "<br/>".join(uye_satirlari), "kapak"),
        Spacer(1, 0.6 * cm),
        p(f"<b>GitHub deposu:</b> <link href='{GITHUB}' color='#2E6DB4'>{GITHUB}</link>", "kapak"),
        Spacer(1, 1.6 * cm),
        p(f"{bugun.day} {AYLAR[bugun.month - 1]} {bugun.year}", "kapak"),
        PageBreak(),
    ]


def bolum1(h, ek):
    h.append(p("1. Giriş", "h1"))
    h.append(p(
        "Bu projede bir sunucu ve ona bağlanan iki istemci arasında metin ve PDF dosyası "
        "alışverişi yapan bir haberleşme uygulaması geliştirilmiştir. İstemciler birbirine "
        "doğrudan bağlanmaz; her mesaj önce sunucuya gider, sunucu onu diğer istemciye iletir. "
        "Projenin amacı, verinin şifrelendiği AES-128 anahtarının ağ üzerinden iki tarafa "
        "güvenli şekilde nasıl ulaştırılabileceğini dört yöntemle (RSA-2048, Diffie-Hellman 2048, "
        "ECC/ECDH ve Kyber/ML-KEM-768) göstermek, bu yöntemleri aynı koşullarda ölçmek ve "
        "şifreli ile şifresiz trafiğin farkını Wireshark ile ortaya koymaktır. RSA, DH, ECC ve "
        "Kyber veriyi şifrelemek için değil, yalnızca AES anahtarını paylaşmak için kullanılır."))
    ortam = ek.get("Ortam", "")
    h.append(p(
        "<b>Platform ve dil:</b> Masaüstü uygulaması, Python. Sunucu ve istemciler Windows 11 "
        "bilgisayarlarda çalıştırılmıştır. İstemcinin tkinter tabanlı grafik arayüzü "
        f"({kodf('client_gui.py')}) ve terminal sürümü ({kodf('client.py')}) aynı ağ katmanını "
        f"({kodf('istemci_cekirdek.py')}) kullanır."))
    python_surumu = ortam.split(",")[0] if ortam else "Python 3"
    h.append(tablo([
        ["Bileşen", "Sürüm", "Kullanım amacı"],
        ["Python", python_surumu.replace("Python ", ""), "Sunucu, istemciler, ölçüm ve test betikleri"],
        ["cryptography", "50.0.2", "RSA-OAEP, DH, ECDH (P-256), ML-KEM-768, HKDF, kütüphaneli AES"],
        ["cffi / pycparser", "2.1.1 / 3.12", "cryptography bağımlılıkları (requirements.txt)"],
        ["tkinter", "Python ile birlikte", "İstemci grafik arayüzü"],
        ["reportlab", reportlab.Version, "Bu raporun üretilmesi (yalnızca rapor için)"],
        ["Wireshark", "4.6.9", "Paket yakalama ve analiz"],
    ], [3.2 * cm, 3.0 * cm, 10.8 * cm]))
    h.append(p("Tablo 1. Kullanılan kütüphaneler ve araçlar. AES ayrıca kütüphanesiz olarak "
               "da kodlanmıştır (Bölüm 5).", "kucuk"))


def bolum2(h):
    h.append(p("2. Sistem Mimarisi", "h1"))
    h.append(p(
        "Sistem, aynı telefon hotspot'una (Wi-Fi) bağlı <b>üç bilgisayarda</b> çalıştırılmıştır: "
        "A bilgisayarında sunucu, B ve C bilgisayarlarında birer istemci. Wireshark üç "
        "bilgisayarda da aynı anda çalıştırılarak hem sunucu tarafının hem de istemci "
        "taraflarının kayıtları alınmıştır (Bölüm 6)."))
    h.append(KeepTogether([topoloji_cizimi(),
                           p("Şekil 1. Ağ topolojisi. Kesikli oklar mantıksal TCP bağlantılarıdır; "
                             "istemciler birbirine değil yalnızca sunucuya bağlanır.", "altyazi")]))
    h.append(Spacer(1, 4))
    h += maddeler([
        f"<b>Sunucu</b> ({kodf('server.py')}) 65432 numaralı TCP portunu {kodf('0.0.0.0')} "
        "üzerinden dinler, böylece ağdaki diğer bilgisayarlar bağlanabilir. Her istemci ayrı bir "
        "iş parçacığında yönetilir ve sunucuyla <b>kendi</b> el sıkışmasını yaparak kendine ait "
        "bir AES anahtarı elde eder.",
        f"<b>Ortak protokol</b> ({kodf('protokol.py')}): TCP bir bayt akışı olduğu için el "
        "sıkışma verisi 4 baytlık uzunluk önekiyle, uygulama mesajları "
        "<i>uzunluk (4 B) + tür (1 B) + veri</i> çerçevesiyle gönderilir. Türler: T metin, "
        "B dosya başlığı (JSON), P 16 KB'lık dosya parçası, E dosyanın SHA-256 özeti.",
        "<b>Sağlamlık:</b> Sunucu her alıcı için ayrı bir gönderim kuyruğu tutar, böylece yavaş "
        "okuyan bir alıcı diğerlerini bekletmez. Uzunluk alanlarına üst sınır konmuştur (el "
        "sıkışma 64 KB, mesaj 16 MB). Bütün olaylar milisaniyelik zaman damgasıyla "
        f"{kodf('sunucu_gunlugu.txt')} dosyasına yazılır.",
    ])


def bolum3(h):
    h.append(p("3. Güvenli Mod Akışı", "h1"))
    h.append(p(
        "Şekil 2, İstemci 1'in bir mesaj ve bir PDF gönderdiği güvenli mod oturumunu anahtar "
        "paylaşımından sunucunun onayına (ACK) kadar adım adım gösterir. K1 ve K2, iki "
        "istemcinin sunucuyla ayrı ayrı paylaştığı AES-128 anahtarlarıdır."))
    h.append(KeepTogether([akis_cizimi(),
                           p("Şekil 2. Güvenli mod akışı. Mavi: istemciden sunucuya, turuncu: "
                             "sunucudan diğer istemciye iletim, yeşil: gönderene onay.", "altyazi")]))
    h.append(Spacer(1, 4))
    h.append(p("<b>Sunucunun mesajı yönlendirmesi.</b> Sunucu gelen çerçeveyi gönderenin "
               "anahtarıyla (K1) çözer, içeriği ekrana ve günlüğe yazar, metnin başına gönderenin "
               "etiketini ekler ve gönderen dışındaki <b>her alıcı için o alıcının kendi "
               "anahtarıyla</b> (K2) yeni bir IV kullanarak yeniden şifreleyip alıcının kuyruğuna "
               "koyar. PDF'te sunucu önce dosyanın tamamını alır; boyutu, "
               f"{kodf('%PDF-')} imzasını ve SHA-256 özetini doğrulamadan kimseye iletmez, "
               f"dosyayı {kodf('sunucu_dosyalari/')} klasörüne kaydeder ve gönderene kaç "
               "istemciye iletildiğini bildiren bir onay döner. Her istemci kendi anahtarıyla "
               "çalıştığı için farklı yöntem seçmiş istemciler (ör. biri RSA, diğeri Kyber) ve "
               "güvensiz modda bağlı bir istemci de aynı sohbete katılabilir."))
    h.append(p("Bu akış, gerçek sunucu ve istemcilerle çalışan uçtan uca testlerle "
               f"({kodf('test_uctan_uca.py')}) dört yöntemin her biri ve iki AES uygulaması "
               "için doğrulanmıştır.", "kucuk"))


def bolum4(h, yontemler, ek):
    h.append(p("4. Anahtar Dağıtım Yöntemleri", "h1"))
    h.append(p(
        "Dört yöntemin hepsi sonunda iki tarafın aynı 16 baytlık AES-128 anahtarına ulaşmasını "
        "sağlar. RSA dışındaki yöntemlerde ortak sır doğrudan anahtar olarak kullanılmaz, "
        "<b>HKDF-SHA256</b> (RFC 5869) ile 16 bayta indirgenir. Her bağlantı için yeni anahtar "
        "çifti üretilir; bir bağlantının anahtarı ele geçse bile diğerleri etkilenmez."))
    h.append(tablo([
        ["Yöntem", "Tür", "Anahtar nasıl paylaşılır?"],
        ["RSA-2048", "Anahtar taşıma",
         "Sunucu açık anahtarını gönderir; istemci rastgele 16 B AES anahtarını RSA-OAEP "
         "(SHA-256) ile şifreleyip yollar; sunucu gizli anahtarıyla çözer."],
        ["Diffie-Hellman 2048", "Anahtar anlaşması",
         "Sunucu p, g parametrelerini ve açık değerini gönderir; istemci aynı parametrelerle "
         "anahtar üretip açık değerini yollar; iki taraf g<super>ab</super> mod p'yi kendisi hesaplar."],
        ["ECC (ECDH P-256)", "Anahtar anlaşması",
         "DH ile aynı fikir, P-256 eliptik eğrisi üzerinde: iki taraf açık noktalarını değiştirip "
         "ortak noktayı hesaplar."],
        ["Kyber (ML-KEM-768)", "Anahtar kapsülleme",
         "Sunucu 1184 B açık anahtar gönderir; istemci 32 B sırrı kapsüller (encapsulate) ve "
         "1088 B kapsülü yollar; sunucu kapsülü açar (decapsulate)."],
    ], [3.3 * cm, 2.7 * cm, 11.0 * cm]))
    h.append(Spacer(1, 4))
    dh_sure = dh_param_metni(ek)
    dh_metin = (f"bu ölçümde {dh_sure}" if dh_sure else "birkaç saniye ile birkaç on saniye")
    h += maddeler([
        "<b>DH parametreleri:</b> 2048 bitlik güvenli asal aramak pahalıdır ve süresi rastgeledir "
        f"({dh_metin}; aynı bilgisayarda tekrar edildiğinde birkaç saniye ile 20 saniye arasında "
        "değişebilir). Bu yüzden sunucu parametreleri açılışta arka planda bir kez üretip bütün "
        "bağlantılarda kullanır. Parametreler açık bilgidir; her bağlantıda yeni gizli anahtar "
        "üretildiği için yeniden kullanılmaları güvenliği azaltmaz.",
        f"<b>DH uyarısı:</b> {kodf('cryptography')} 50.0.2, sonlu cisim DH'sini (FFDH) "
        f"kullanımdan kaldırılacak olarak işaretler ve {kodf('CryptographyDeprecationWarning')} "
        "verir. Proje dokümanı DH'yi istediği için yöntem korunmuş, uyarı yalnızca konsolda "
        "gizlenmiştir.",
        f"<b>Kyber</b> için ek kütüphane gerekmemiştir: {kodf('cryptography')} 47 ve sonraki "
        "sürümlerde ML-KEM (NIST FIPS 203) yerleşiktir.",
    ])

    h.append(p("4.1 Ölçüm yöntemi", "h2"))
    h.append(p(
        f"Ölçümler {kodf('olcum.py')} betiğiyle dört yöntem için aynı kurallarla yapılmıştır: "
        f"1 ısınma turundan sonra {yontemler[0]['Ölçüm sayısı']} ölçüm, "
        f"{kodf('time.perf_counter()')} ile milisaniye cinsinden. <b>Anahtar üretimi</b>, el "
        "sıkışmadaki bütün anahtar çiftlerinin üretimidir (RSA ve Kyber'de yalnızca sunucu, DH ve "
        "ECC'de iki taraf). <b>Anahtar değişimi</b>, açık anahtarın alınmasından iki tarafın aynı "
        "AES anahtarına ulaşmasına kadar geçen hesaplama süresidir. <b>Paket boyutu</b>, el "
        "sıkışmada iki yönde ağa giden uygulama verisidir (4 B uzunluk öneki dahil, TCP/IP "
        "başlıkları hariç). Son sütun aynı el sıkışmanın projenin gerçek istemci kodu ile bir "
        "soket çifti üzerinden uçtan uca süresidir."))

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
    h.append(tablo(satirlar, [3.3 * cm, 2.7 * cm, 2.8 * cm, 1.3 * cm, 1.3 * cm, 1.8 * cm, 3.8 * cm]))
    ortam = f" Ortam: {ek['Ortam']}." if "Ortam" in ek else ""
    dh_ek = (f" DH-2048 parametre üretimi (bir kerelik, tabloya dahil değil): "
             f"{f(ek['DH-2048 parametre üretimi (bir kerelik, ms)'], 1)} ms."
             if ek.get("DH-2048 parametre üretimi (bir kerelik, ms)") else "")
    h.append(p(f"Tablo 2. {yontemler[0]['Ölçüm sayısı']} ölçümün ortalaması ± standart sapma. "
               "S→İ: sunucudan istemciye, İ→S: istemciden sunucuya. Ham değerler: "
               f"olcum_ham.csv.{ortam}{dh_ek}", "kucuk"))

    adlar = [y["Yöntem"] for y in yontemler]
    h.append(KeepTogether([cubuk_grafik(
        "Şekil 3. Uçtan uca el sıkışma süresi (soket üzerinden)", adlar,
        [float(y["El sıkışma soket ort (ms)"]) for y in yontemler], "ms", logaritmik=True)]))
    h.append(Spacer(1, 6))
    h.append(KeepTogether([cubuk_grafik(
        "Şekil 4. El sıkışmada iki yönde giden toplam veri", adlar,
        [float(y["Toplam paket (B)"]) for y in yontemler], "B", basamak=0)]))

    h.append(p("4.3 Sonuçların yorumu", "h2"))
    s = {y["Yöntem"].split()[0]: y for y in yontemler}

    def deger(k, alan):
        return float(s[k][alan]) if k in s else None

    yorumlar = []
    if "ECC" in s and "Kyber" in s:
        ky = deger('Kyber', 'El sıkışma soket ort (ms)')
        ecc = deger('ECC', 'El sıkışma soket ort (ms)')
        yorumlar.append(
            f"<b>En hızlı yöntemler Kyber ve ECC'dir.</b> Uçtan uca el sıkışma Kyber'de "
            f"{f(ky)} ms, ECC'de {f(ecc)} ms sürmüştür. "
            + ("Kyber'in kuantum sonrası bir yöntem olmasına rağmen en az ECDH kadar hızlı "
               "olması dikkat çekicidir." if ky <= ecc
               else f"Kyber ECDH'den yaklaşık {f(ky / ecc, 1)} kat yavaş kalsa da ikisi de "
                    "milisaniye düzeyindedir; RSA ve DH'nin onlarca ve yüzlerce milisaniyelik "
                    "sürelerinin yanında bu fark pratikte önemsizdir."))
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
    if "Diffie-Hellman" in s and "ECC" in s:
        yorumlar.append(
            "<b>DH en yavaş yöntemdir.</b> Anahtar değişimi ortalama "
            f"{f(deger('Diffie-Hellman', 'Anahtar değişimi ort (ms)'))} ms sürmüştür. Bu sürenin "
            "büyük kısmı ortak sır hesabı (yaklaşık 1–2 ms) değil, PEM içinde gelen 2048 bitlik "
            "p parametresinin yüklenirken kütüphane tarafından doğrulanmasıdır ve iki tarafta da "
            "yapılır. Parametreler her açık anahtarla birlikte gittiği için el sıkışma verisi "
            f"({int(deger('Diffie-Hellman', 'Toplam paket (B)'))} B) ECC'nin yaklaşık "
            f"{f(deger('Diffie-Hellman', 'Toplam paket (B)') / deger('ECC', 'Toplam paket (B)'), 1)} katıdır.")
    h += maddeler(yorumlar)

    h.append(p("4.4 Kuantum dayanıklılığı", "h2"))
    h.append(p(
        "RSA'nın güvenliği büyük sayıları çarpanlarına ayırmanın, DH ve ECDH'nin güvenliği ise "
        "ayrık logaritma probleminin zorluğuna dayanır. Yeterince büyük ve hata düzeltmeli bir "
        "kuantum bilgisayarda çalışan <b>Shor algoritması</b> bu iki problemi polinom zamanda "
        "çözer; bu durumda projedeki RSA, DH ve ECC el sıkışmaları kırılır. Bugün böyle bir "
        "bilgisayar olmasa da bir saldırgan şifreli trafiği şimdi kaydedip ileride çözebilir "
        "(<i>şimdi topla, sonra çöz</i>). <b>Kyber (ML-KEM)</b> ise modül kafesleri üzerindeki "
        "öğrenme-hatalarla (Module-LWE) problemine dayanır ve bu problem için bilinen etkili bir "
        "kuantum algoritması yoktur; NIST 2024'te FIPS 203 ile standartlaştırmıştır. Simetrik "
        "tarafta <b>Grover algoritması</b> anahtar aramasını kareköküne indirir; AES-128 kuantum "
        "saldırgana karşı yaklaşık 64 bitlik güvenliğe düşer, bu yüzden uzun süreli gizlilik "
        "gereken sistemlerde AES-256 önerilir. Projede Kyber ile paylaşılan anahtar bu nedenle "
        "kuantum sonrası açısından dört yöntem içinde tek dayanıklı seçenektir."))


def bolum5(h):
    h.append(p("5. Manuel AES", "h1"))
    h.append(p(
        "<b>Seçilen parametreler:</b> AES-128 (128 bit anahtar, 128 bit = 16 bayt blok, 10 tur), "
        "CBC çalışma modu, her mesaj için " + kodf("os.urandom") + " ile üretilen 16 baytlık "
        "rastgele IV (şifreli verinin başına eklenir) ve PKCS#7 dolgusu. Kütüphaneli "
        f"({kodf('sifreleme.py')}) ve manuel ({kodf('aes_manual.py')}, "
        f"{kodf('sifreleme_manuel.py')}) uygulamalar aynı paket biçimini (IV + şifreli veri) "
        "ürettiği için istemciler farklı uygulamaları seçse bile birbirini anlar."))
    h.append(p(
        "<b>Kütüphanesiz kodlanan adımlar:</b> S-kutusu ve ters S-kutusu, anahtar genişletme "
        "(RotWord, SubWord, Rcon), SubBytes, ShiftRows, MixColumns (GF(2<super>8</super>) "
        "çarpımı; hız için modül yüklenirken hesaplanan çarpım tablolarıyla), AddRoundKey, "
        "bunların tersleri, CBC zincirleme ve PKCS#7 dolgu/doğrulama."))
    h.append(p("5.1 Aynı girdi için manuel ve kütüphaneli çıktı", "h2"))
    h.append(tablo([
        ["Girdi", "Manuel AES çıktısı", "Kütüphaneli AES çıktısı", "Eşit"],
        ["FIPS-197 Ek C.1, tek blok<br/>anahtar 000102…0f<br/>açık metin 00112233…eeff",
         "69c4e0d86a7b0430d8cdb78070b4c55a", "69c4e0d86a7b0430d8cdb78070b4c55a", "Evet"],
        ["SP 800-38A F.2.1, CBC 1. blok<br/>anahtar 2b7e1516…4f3c<br/>IV 000102…0f",
         "7649abac8119b246cee98e9b12e9197d", "7649abac8119b246cee98e9b12e9197d", "Evet"],
        ["Proje örneği, CBC + PKCS#7<br/>anahtar \"KTU_KRIPTO_ANAHT\", IV 00…00<br/>"
         "\"Merhaba, bu RSA testi\"",
         "7b04f6ba36d02f40adf006cd8f442728<br/>d84a4c654fca727da67431e7268d0c6d",
         "7b04f6ba36d02f40adf006cd8f442728<br/>d84a4c654fca727da67431e7268d0c6d", "Evet"],
    ], [4.3 * cm, 5.65 * cm, 5.65 * cm, 1.4 * cm], kod_sutunlari=(1, 2)))
    h.append(p("Tablo 3. Aynı anahtar, IV ve açık metin verildiğinde iki uygulama bayt bayt aynı "
               f"çıktıyı üretir ({kodf('aes_compare.py')}, {kodf('aes_farklar.py')}).", "kucuk"))
    h.append(p("5.2 Farkların nedenleri", "h2"))
    h.append(p("İki uygulamanın çıktısı ancak şu üç parametre aynıysa eşit olur; biri farklıysa "
               "doğru çalışan iki uygulama bile farklı şifreli metin üretir:"))
    h += maddeler([
        "<b>Çalışma modu:</b> ECB'de aynı iki açık blok aynı şifreli bloğa dönüşür ve desen sızar; "
        "CBC'de her blok bir öncekiyle XOR'landığı için aynı bloklar farklı şifrelenir. Biri ECB, "
        "diğeri CBC kullanırsa yalnızca ilk blok (IV sıfırsa) eşleşir.",
        "<b>IV:</b> Aynı metin ve anahtar farklı IV ile tamamen farklı çıktı verir. Projede her "
        "mesajda yeni IV üretildiği için aynı mesajın iki gönderimi de farklı görünür; "
        "karşılaştırmada IV sabitlenmiştir.",
        "<b>Dolgu (padding):</b> PKCS#7 tam 16 baytlık metne bile 16 baytlık bir blok ekler. Biri "
        "dolgulu, diğeri dolgusuz şifrelerse uzunluk ve son blok farklı olur; kütüphane dolgusuz "
        "modda 16'nın katı olmayan veriyi reddeder.",
    ])
    h.append(p("5.3 Doğrulama ve hız", "h2"))
    h.append(p(
        f"{kodf('test_aes_manual.py')}, manuel AES'i FIPS-197 (anahtar genişletme ve tek blok) ve "
        "NIST SP 800-38A (CBC) test vektörleriyle ve rastgele girdilerde kütüphaneyle çapraz "
        "olarak doğrular. Kütüphane AES'i C dilinde ve işlemcinin AES-NI komutlarıyla "
        "çalıştırdığı için saf Python'daki manuel uygulamadan üç dört basamak hızlıdır:"))
    h.append(tablo([
        ["Veri", "İşlem", "Manuel AES", "Kütüphaneli AES", "Oran"],
        ["16 KB", "Şifreleme", "24,6 ms (0,64 MB/s)", "0,013 ms (1228 MB/s)", "≈ 1900×"],
        ["256 KB", "Şifreleme", "394,9 ms (0,63 MB/s)", "0,375 ms (667 MB/s)", "≈ 1050×"],
        ["256 KB", "Çözme", "427,5 ms (0,58 MB/s)", "0,197 ms (1271 MB/s)", "≈ 2200×"],
    ], [2.0 * cm, 2.4 * cm, 4.4 * cm, 4.4 * cm, 2.4 * cm]))
    h.append(p("Tablo 4. AES-128-CBC hız testi (python aes_compare.py --hiz-testi 256; Windows 11, "
               "Python 3.14). Manuel AES kısa mesajlarda fark edilmez, büyük PDF'lerde belirgin "
               "gecikme yaratır (16 KB'lık parça ≈ 25 ms).", "kucuk"))


def bolum6(h):
    h.append(p("6. Wireshark Analizi", "h1"))
    h.append(p(
        "Kayıtlar Şekil 1'deki üç bilgisayarda aynı anda, Wi-Fi arayüzünde "
        f"{kodf('tcp port 65432')} yakalama filtresiyle alınmıştır. Her mod için ayrı bir oturum "
        "yapılmış; İstemci 1 ile İstemci 2 karşılıklı mesaj göndermiş ve bir PDF aktarılmıştır. "
        "Böylece her mod için sunucu tarafında bir, her istemci tarafında birer olmak üzere "
        "toplam 15 kayıt elde edilmiştir (dosya listesi: Ekler). Sunucu tarafı kayıtlarında iki "
        "istemcinin bağlantısı birlikte görülür; istemci kayıtları aynı oturumların karşı uçtan "
        "görünümüdür (TCP kaynak portları eşleşir)."))
    h.append(tablo([
        ["Mod", "İlk baytlar", "El sıkışma (S→İ / İ→S)", "Sonrasında Follow TCP Stream"],
        ["Güvensiz", "'0' → 'K'", "Yok", "Metin, dosya adı/boyutu (JSON) ve %PDF- içeriği açıkça okunur."],
        ["RSA-2048", "'1' → 'K'", "455 B / 260 B", "Yalnızca PEM açık anahtar okunur; şifreli AES anahtarı ve mesajlar okunamaz."],
        ["ECDH P-256", "'2' → 'K'", "182 B / 182 B", "İki kısa PEM açık anahtar; sonrası okunamaz."],
        ["DH-2048", "'3' → 'K'", "808 B / 804 B", "İki uzun PEM açık anahtar (ilk satırları aynı: ortak p, g); sonrası okunamaz."],
        ["ML-KEM-768", "'4' → 'K'", "1188 B / 1092 B", "Açık anahtar ve kapsül ham bayt; baştan sona okunamaz."],
    ], [2.4 * cm, 2.0 * cm, 3.4 * cm, 9.2 * cm]))
    h.append(p("Tablo 5. Kayıtlarda gözlenen TCP yük boyutları. El sıkışma boyutları Tablo 2'deki "
               "ölçümlerle aynıdır (DH'de PEM, açık değerin baştaki sıfır baytlarına göre birkaç "
               "bayt değişebilir); Wireshark'taki çerçeve boyutuna TCP/IP başlıkları da eklenir.",
               "kucuk"))

    gw = 7.3 * cm
    hucreler = [
        (goruntu("ws_guvensiz.png", gw), "Şekil 5. Güvensiz mod: mesaj ve PDF açık metin."),
        (goruntu("ws_rsa.png", gw), "Şekil 6. RSA: PEM açık anahtar, sonrası şifreli."),
        (goruntu("ws_ecc.png", gw), "Şekil 7. ECDH: iki tarafın açık anahtarları."),
        (goruntu("ws_dh.png", gw), "Şekil 8. DH: p ve g'yi taşıyan uzun açık anahtarlar."),
        (goruntu("ws_kyber.png", gw), "Şekil 9. Kyber: ham açık anahtar ve kapsül."),
    ]
    satirlar = []
    for i in range(0, len(hucreler), 2):
        ikili = hucreler[i:i + 2]
        satirlar.append([[g, p(a, "altyazi")] for g, a in ikili] + ([""] if len(ikili) == 1 else []))
    t = Table(satirlar, colWidths=[8.5 * cm, 8.5 * cm])
    t.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"),
                           ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                           ("BOTTOMPADDING", (0, 0), (-1, -1), 6)]))
    h.append(t)
    h.append(p(
        "<b>Yorum.</b> Güvensiz modda ağı dinleyen biri sunucunun yönlendirdiği "
        "<i>\"[İstemci 2] merhaba bu güvensiz mod testi\"</i> mesajını, PDF'in adını, boyutunu ve "
        "içeriğini doğrudan okuyabilmektedir. Güvenli modlarda görülebilen tek anlamlı veri açık "
        "anahtarlardır; bunlar zaten gizli değildir. El sıkışmadan sonraki her çerçeve "
        "<i>uzunluk + tür + IV + şifreli veri</i> biçimindedir ve rastgele IV nedeniyle aynı mesaj "
        "iki kez gönderilse bile farklı görünür. Buna karşın çerçevenin uzunluğu ve tür baytı (T, "
        "B, P, E) şifrelenmediği için gözlemci mesaj türünü ve yaklaşık boyutunu çıkarabilir."))
    h.append(p(
        f"Depodaki eski {kodf('guvensiz_mod.pcapng')} kaydı projenin erken aşamasında tek "
        "bilgisayarda (127.0.0.1) ve mesaj çerçeveleme eklenmeden önce alınmıştır; karşılaştırma "
        "için saklanmıştır.", "kucuk"))


def bolum7(h):
    h.append(p("7. Karşılaşılan Sorunlar ve Çözümler", "h1"))
    h.append(tablo([
        ["Sorun", "Nedeni", "Çözüm"],
        ["İkinci bilgisayardan bağlanırken \"zaman aşımı\".",
         "Telefon hotspot'u Windows'ta <i>Ortak</i> ağ sayıldı; güvenlik duvarında Python için "
         "Ortak ağda engelleme kuralı vardı.",
         "Sunucu bilgisayarında 65432/TCP için gelen bağlantı kuralı (netsh) eklendi ve Python'a "
         "Özel + Ortak ağlarda izin verildi."],
        ["İstemci bilgisayarının IP'si yanlış okundu (192.168.56.1).",
         "ipconfig çıktısındaki ilk adres VirtualBox'ın sanal bağdaştırıcısına aitti.",
         "Wi-Fi bağdaştırıcısının IPv4 adresi (172.20.10.x) kullanıldı."],
        ["İlk kayıtlarda ikinci istemcinin trafiği görünmedi.",
         "İstemci, sunucuyla aynı bilgisayarda çalışıyordu; trafik Wi-Fi'dan değil geri döngüden "
         "(loopback) geçti.",
         "Her istemci ayrı bilgisayarda çalıştırıldı (Şekil 1)."],
        ["Wireshark kaydına bütün internet trafiği girdi.",
         "Filtre, yakalama filtresi yerine görüntüleme filtresi çubuğuna yazılmıştı.",
         f"Yakalama Seçenekleri'nde (Ctrl+K) {kodf('tcp port 65432')} yakalama filtresi verildi."],
        [f"El sıkışma verisi tek {kodf('recv(4096)')} ile okunuyordu.",
         "TCP veriyi birden çok parçaya bölebilir; Kyber'in 1184 B'lık açık anahtarıyla bu "
         "risk büyüdü.",
         "El sıkışma verisi 4 baytlık uzunluk önekiyle gönderilip tam okunuyor (anahtar_gonder / anahtar_al)."],
        ["Kyber ölçüm betiğinin kütüphanesi (oqs) kurulu değildi.",
         "liboqs-python Windows'ta ayrı derleme ve kurulum istiyor.",
         f"{kodf('cryptography')} 50'de yerleşik ML-KEM-768 kullanıldı; yeni bağımlılık gerekmedi."],
        ["İlk DH bağlantısı uzun bekliyordu; konsolda DH uyarısı.",
         "2048 bitlik parametre üretimi 3–17 s sürüyor; kütüphane FFDH'yi eskimiş sayıyor.",
         "Parametreler sunucu açılışında arka planda bir kez üretiliyor; uyarı konsolda gizlendi."],
        ["Dört ölçüm betiğinin sonuçları karşılaştırılabilir değildi.",
         f"{kodf('time.time()')} Windows'ta kaba çözünürlüklü; paket boyutu her betikte farklı "
         "sayılıyordu.",
         f"Ortak {kodf('olcum.py')}: perf_counter, ısınma turu ve dört yöntem için aynı kural."],
        ["Yavaş okuyan istemci sunucuyu bekletiyordu.",
         "Sunucu iletirken doğrudan sokete yazıyordu.",
         "Her alıcı için ayrı gönderim kuyruğu ve yazıcı iş parçacığı."],
        ["Manuel AES büyük PDF'lerde çok yavaştı.",
         "MixColumns'taki GF(2<super>8</super>) çarpımları her seferinde hesaplanıyordu.",
         "Çarpım tabloları ve düz durum dizisiyle hızlandırıldı."],
    ], [4.4 * cm, 6.0 * cm, 6.6 * cm]))


def bolum8(h):
    h.append(p("8. Sonuç", "h1"))
    h.append(p(
        "Dört anahtar dağıtım yöntemiyle AES-128 anahtarı paylaşan, metin ve PDF aktarabilen ve "
        "üç bilgisayar üzerinde çalışan bir haberleşme uygulaması geliştirilmiştir. Wireshark "
        "kayıtları, şifreleme olmadan ağı dinleyen herkesin mesajları ve dosyaları "
        "okuyabildiğini, güvenli modda ise yalnızca açık anahtarların görülebildiğini "
        "göstermiştir. Kütüphanesiz AES resmi test vektörleriyle doğrulanmış, ancak kütüphaneden "
        "yaklaşık üç basamak yavaş olduğu görülmüştür."))
    h.append(p("<b>Öğrenilenler:</b> Asıl verinin simetrik şifreyle, anahtarın ise asimetrik "
               "yöntemle paylaşılmasının nedeni; TCP'nin mesaj sınırı tutmadığı ve bu yüzden "
               "çerçeveleme gerektiği; anahtar anlaşmasında ortak sırrın KDF'den geçirilmesi; "
               "mod, IV ve dolgunun şifreli metni nasıl değiştirdiği; gerçek ağda güvenlik duvarı "
               "ve arayüz seçimi gibi işletim sorunlarının en az kriptografi kadar zaman aldığı."))
    h.append(tablo([
        ["Yöntem", "Ne zaman tercih edilir?"],
        ["ECDH", "Günümüz için varsayılan seçim: en küçük paket ve milisaniyenin altında el sıkışma. "
                 "Kuantum tehdidinin önemsiz olduğu kısa ömürlü veride yeterlidir."],
        ["Kyber (ML-KEM)", "Verinin yıllarca gizli kalması gerekiyorsa (\"şimdi topla, sonra çöz\" "
                           "riski). Pratikte ECDH ile birlikte hibrit kullanılır (ör. TLS 1.3'te "
                           "X25519MLKEM768); bedeli birkaç KB'lık el sıkışmadır."],
        ["RSA-2048", "Eski sistemlerle uyumluluk gerektiğinde. Anahtar taşımada ileri gizlilik "
                     "yoktur (TLS 1.3 bu yüzden kaldırmıştır); anahtar üretimi pahalıdır."],
        ["DH-2048", "Yalnızca eski protokollerle uyumluluk için. En yavaş ve en büyük el sıkışma; "
                    "kütüphanelerde kullanımdan kalkmaktadır."],
    ], [3.2 * cm, 13.8 * cm]))
    h.append(Spacer(1, 4))
    h.append(p("<b>Sınırlamalar:</b> Açık anahtarlar sertifikayla doğrulanmadığı için aktif bir "
               "ortadaki adam saldırısına karşı koruma yoktur; CBC mesaj bütünlüğü sağlamaz (PDF'lerde "
               "SHA-256 özeti vardır, metinlerde yoktur); şifreleme uçtan uca değil sunucu "
               "üzerindendir, sunucu içeriği görebilir; manuel AES zamanlama yan kanallarına karşı "
               "korumalı değildir ve eğitim amaçlıdır.", "govde"))


def bolum9(h):
    h.append(p("9. Görev Dağılımı", "h1"))
    h.append(tablo([
        ["Üye", "Sorumluluk", "Başlıca katkılar"],
        ["Tahir Buğrahan Gök (Lider)", "Asimetrik kriptografi, performans ölçümü, proje analizi",
         "RSA, DH, ECC ve Kyber algoritmaları ve ilk ölçüm betikleri; RSA, ECC ve DH el "
         "sıkışmalarının soket altyapısına entegrasyonu; Kyber (ML-KEM-768) el sıkışması ve el "
         "sıkışma verisinin uzunluk önekiyle gönderilmesi; ortak ölçüm betiği (olcum.py); "
         "İstemci 2 tarafı Wireshark kayıtları ve ekran görüntüleri; proje raporu."],
        ["Muhammed Safa Karaaslan", "Ağ ve sunucu altyapısı",
         "TCP sunucu/istemci iskeleti, çok istemci desteği, algoritma seçimi ve istemci başına "
         "anahtar, mesaj çerçeveleme, AES-CBC mesajlaşma, güvensiz mod, PDF aktarımı, iki "
         "bilgisayar desteği, gönderim kuyruğu, sunucu günlüğü; sunucu tarafı Wireshark kayıtları."],
        ["Kadir Avcı", "Manuel AES ve istemci arayüzü",
         "Kütüphanesiz AES-128, kütüphaneyle karşılaştırma ve hız testi, FIPS-197 / SP 800-38A "
         "testleri, mod/IV/dolgu gösterimi, tkinter arayüzü, arayüzden PDF gönderme, uçtan uca "
         "testler; İstemci 1 tarafı Wireshark kayıtları."],
    ], [3.6 * cm, 3.8 * cm, 9.6 * cm]))
    ozet = commit_ozeti()
    if ozet:
        h.append(Spacer(1, 6))
        toplam = sum(v["sayi"] for v in ozet.values())
        satirlar = [["Üye", "Commit sayısı", "Pay", "İlk commit", "Son commit"]]
        for ad, v in sorted(ozet.items(), key=lambda kv: -kv[1]["sayi"]):
            satirlar.append([ad, str(v["sayi"]), f"%{round(100 * v['sayi'] / toplam)}",
                             tarih_tr(v["ilk"]), tarih_tr(v["son"])])
        h.append(KeepTogether([
            p("GitHub commit özeti", "h2"),
            tablo(satirlar, [5.0 * cm, 2.6 * cm, 1.8 * cm, 3.8 * cm, 3.8 * cm]),
            p(f"Tablo 6. {GITHUB} deposundaki birleştirme (merge) dışı {toplam} commit'in "
              "üyelere dağılımı (rapor üretildiği an itibarıyla, git log).", "kucuk"),
        ]))


def ekler(h):
    h.append(p("Ekler", "h1"))
    h.append(p("A. Kaynakça", "h2"))
    kaynaklar = [
        "NIST FIPS 197, <i>Advanced Encryption Standard (AES)</i>, 2001 (güncelleme 2023).",
        "NIST SP 800-38A, <i>Recommendation for Block Cipher Modes of Operation</i>, 2001.",
        "NIST FIPS 203, <i>Module-Lattice-Based Key-Encapsulation Mechanism Standard</i>, 2024.",
        "RFC 8017, <i>PKCS #1: RSA Cryptography Specifications Version 2.2</i> (RSA-OAEP), 2016.",
        "RFC 5869, <i>HMAC-based Extract-and-Expand Key Derivation Function (HKDF)</i>, 2010.",
        "RFC 8446, <i>The Transport Layer Security (TLS) Protocol Version 1.3</i>, 2018.",
        "NIST SP 800-56A Rev. 3, <i>Pair-Wise Key-Establishment Schemes Using Discrete Logarithm "
        "Cryptography</i>, 2018.",
        "P. W. Shor, <i>Polynomial-Time Algorithms for Prime Factorization and Discrete Logarithms "
        "on a Quantum Computer</i>, SIAM Journal on Computing 26(5), 1997.",
        "pyca/cryptography belgeleri, https://cryptography.io",
        "Wireshark Kullanıcı Kılavuzu, https://www.wireshark.org/docs/",
    ]
    h += [Paragraph(k, B["madde"], bulletText=f"[{i}]") for i, k in enumerate(kaynaklar, 1)]

    h.append(p("B. Wireshark kayıtları (.pcapng)", "h2"))
    modlar = [("guvensiz_mod", "Güvensiz"), ("guvenli_rsa", "RSA"), ("guvenli_ecc", "ECDH"),
              ("guvenli_dh", "DH"), ("guvenli_kyber", "Kyber")]

    def bul(klasor, onek):
        tam = os.path.join(KOK, klasor)
        if not os.path.isdir(tam):
            return "—"
        for ad in sorted(os.listdir(tam)):
            if ad.lower().startswith(onek) and ad.lower().endswith(".pcapng"):
                return ad
        return "—"

    satirlar = [["Mod", f"wireshark_sunucu/ ({SUNUCU_IP})", f"wireshark_istemci1/ ({ISTEMCI1_IP})",
                 f"wireshark_istemci2/ ({ISTEMCI2_IP})"]]
    for onek, ad in modlar:
        satirlar.append([ad, bul("wireshark_sunucu", onek), bul("wireshark_istemci1", onek),
                         bul("wireshark_istemci2", onek)])
    satirlar.append(["Eski", "guvensiz_mod.pcapng (depo kökü, tek bilgisayar)", "", ""])
    h.append(tablo(satirlar, [1.7 * cm, 5.1 * cm, 5.1 * cm, 5.1 * cm], kod_sutunlari=(1, 2, 3)))
    h.append(p("Ekran görüntüleri (Şekil 5–9): wireshark_istemci2/ws_guvensiz.png, ws_rsa.png, "
               "ws_ecc.png, ws_dh.png, ws_kyber.png. Ölçüm verileri: olcum_sonuclari.csv, "
               "olcum_ham.csv.", "kucuk"))


def main():
    global B
    fontlari_yukle()
    B = bicimler()
    yontemler, ek = olcumleri_oku()

    belge = SimpleDocTemplate(
        CIKTI, pagesize=A4, leftMargin=2 * cm, rightMargin=2 * cm,
        topMargin=2 * cm, bottomMargin=2 * cm,
        title="Güvenli Haberleşme Projesi – Proje Raporu",
        author="Tahir Buğrahan Gök, Muhammed Safa Karaaslan, Kadir Avcı",
        subject="Kriptoloji Dersi Proje Raporu")
    h = []
    kapak(h)
    bolum1(h, ek)
    bolum2(h)
    bolum3(h)
    bolum4(h, yontemler, ek)
    bolum5(h)
    bolum6(h)
    bolum7(h)
    bolum8(h)
    bolum9(h)
    ekler(h)
    belge.build(h, onFirstPage=sayfa_suslemesi, onLaterPages=sayfa_suslemesi)
    print(f"Kaydedildi: {CIKTI}")


if __name__ == "__main__":
    main()

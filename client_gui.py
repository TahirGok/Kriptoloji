# client_gui.py
"""İstemci için Tkinter arayüzü.

Metin mesajlaşması ve PDF gönderme/alma yapılır; gelen PDF'ler "Gelen Dosyalar"
butonuyla açılan klasöre kaydedilir. Ağ katmanı istemci_cekirdek.py'dedir (IstemciBaglantisi). Arayüz bağlantıyı
ayrı bir iş parçacığında kurar; gelen mesajlar dinleme iş parçacığından bir
kuyruğa konur ve ana iş parçacığı kuyruğu düzenli aralıklarla boşaltır.
(tkinter bileşenlerine yalnızca ana iş parçacığından dokunulur.)

Çalıştırma:  python client_gui.py
"""
import ipaddress
import os
import queue
import subprocess
import sys
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from tkinter.scrolledtext import ScrolledText
from datetime import datetime

from istemci_cekirdek import ANAHTAR_YONTEMLERI as CEKIRDEK_YONTEMLERI
from istemci_cekirdek import AES_MODULLERI, GELEN_KLASOR, BaglantiHatasi, IstemciBaglantisi, pdf_dogrula

VARSAYILAN_IP = "127.0.0.1"
VARSAYILAN_PORT = 65432
KUYRUK_ARALIGI_MS = 100  # gelen olay kuyruğunun kontrol edilme sıklığı
MANUEL_AES_UYARI_BOYUTU = 256 * 1024  # bundan büyük PDF'lerde manuel AES'in yavaş olacağı hatırlatılır

# Mesaj türü -> mesaj alanındaki görünüm
MESAJ_STILLERI = {
    "sistem": {"foreground": "gray40"},
    "ben": {"foreground": "#1f5fbf"},
    "gelen": {"foreground": "#1d7a35"},
    "hata": {"foreground": "#c0392b"},
}

# Arayüzde görünen ad -> sunucuya gönderilecek seçim tuşu.
# Yalnızca el sıkışması çekirdekte yazılmış yöntemler listelenir; Kyber eklenince kendiliğinden görünür.
ANAHTAR_YONTEMLERI = {ad: tus for tus, (ad, el_sikisma) in CEKIRDEK_YONTEMLERI.items() if el_sikisma}

# Arayüzde görünen ad -> AES fonksiyonlarını sağlayan modül adı.
# İki modül de aynı paket biçimini (IV + şifreli veri) kullandığı için birbiriyle uyumludur.
AES_UYGULAMALARI = {ad: modul for modul, ad in AES_MODULLERI.items()}

# Çekirdekten gelen olay türü -> mesaj alanındaki ön ek
ON_EKLER = {"sistem": "[Sistem] ", "gelen": "", "hata": "[Hata] "}


class IstemciArayuzu(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Güvenli Haberleşme - İstemci")
        self.geometry("860x580")
        self.minsize(740, 460)

        self.ip = tk.StringVar(value=VARSAYILAN_IP)
        self.port = tk.StringVar(value=str(VARSAYILAN_PORT))
        self.mod = tk.StringVar(value="guvenli")
        self.yontem = tk.StringVar(value=next(iter(ANAHTAR_YONTEMLERI)))
        self.aes_turu = tk.StringVar(value=next(iter(AES_UYGULAMALARI)))
        self.mesaj = tk.StringVar()
        self.durum = tk.StringVar(value="Bağlı değil")

        # Dinleme iş parçacığından gelen olaylar burada birikir, _kuyrugu_bosalt() işler
        self.olaylar = queue.Queue()
        self.baglanti = IstemciBaglantisi(lambda tur, metin: self.olaylar.put((tur, metin)))
        self.bagli_gorunuyor = False
        self.dosya_gonderiliyor = False
        self.ilerleme = tk.DoubleVar(value=0)
        self.ilerleme_metni = tk.StringVar(value="")

        self._baglanti_paneli()
        self._mesaj_alani()
        self._gonderme_paneli()
        ttk.Label(self, textvariable=self.durum, anchor="w", relief="sunken").pack(fill="x", side="bottom")
        self._ilerleme_paneli()

        self.protocol("WM_DELETE_WINDOW", self.kapat)
        self.after(KUYRUK_ARALIGI_MS, self._kuyrugu_bosalt)

    # ---------------- Arayüz parçaları ----------------
    def _baglanti_paneli(self):
        panel = ttk.LabelFrame(self, text="Bağlantı", padding=8)
        panel.pack(fill="x", padx=8, pady=(8, 4))

        ttk.Label(panel, text="Sunucu IP:").grid(row=0, column=0, sticky="w")
        self.ip_kutusu = ttk.Entry(panel, textvariable=self.ip, width=16)
        self.ip_kutusu.grid(row=0, column=1, padx=4)
        ttk.Label(panel, text="Port:").grid(row=0, column=2, sticky="w")
        self.port_kutusu = ttk.Entry(panel, textvariable=self.port, width=7)
        self.port_kutusu.grid(row=0, column=3, padx=4)

        self.mod_dugmeleri = []
        for sutun, (metin, deger) in enumerate((("Güvenli mod", "guvenli"), ("Güvensiz mod", "guvensiz"))):
            dugme = ttk.Radiobutton(panel, text=metin, variable=self.mod, value=deger, command=self._mod_degisti)
            dugme.grid(row=1, column=sutun, sticky="w", pady=(6, 0))
            self.mod_dugmeleri.append(dugme)

        ttk.Label(panel, text="Anahtar yöntemi:").grid(row=2, column=0, sticky="w", pady=(6, 0))
        self.yontem_kutusu = ttk.Combobox(panel, textvariable=self.yontem, state="readonly",
                                          values=list(ANAHTAR_YONTEMLERI), width=20)
        self.yontem_kutusu.grid(row=2, column=1, columnspan=2, sticky="w", padx=4, pady=(6, 0))

        ttk.Label(panel, text="AES uygulaması:").grid(row=3, column=0, sticky="w", pady=(6, 0))
        self.aes_dugmeleri = []
        for sutun, ad in enumerate(AES_UYGULAMALARI, start=1):
            dugme = ttk.Radiobutton(panel, text=ad, variable=self.aes_turu, value=ad)
            dugme.grid(row=3, column=sutun, sticky="w", pady=(6, 0))
            self.aes_dugmeleri.append(dugme)

        self.baglan_butonu = ttk.Button(panel, text="Bağlan", command=self.baglan)
        self.baglan_butonu.grid(row=0, column=4, rowspan=4, padx=(16, 0), sticky="ns")

    def _mesaj_alani(self):
        self.mesajlar = ScrolledText(self, state="disabled", wrap="word", height=15)
        self.mesajlar.pack(fill="both", expand=True, padx=8, pady=4)
        for tur, stil in MESAJ_STILLERI.items():
            self.mesajlar.tag_configure(tur, **stil)
        self.mesajlar.tag_configure("zaman", foreground="gray55")

    def _gonderme_paneli(self):
        panel = ttk.Frame(self, padding=(8, 0, 8, 8))
        panel.pack(fill="x")
        giris = ttk.Entry(panel, textvariable=self.mesaj)
        giris.pack(side="left", fill="x", expand=True)
        giris.bind("<Return>", lambda _olay: self.gonder())
        ttk.Button(panel, text="Gönder", command=self.gonder).pack(side="left", padx=(6, 0))
        self.pdf_butonu = ttk.Button(panel, text="PDF Gönder", command=self.pdf_sec)
        self.pdf_butonu.pack(side="left", padx=(6, 0))
        ttk.Button(panel, text="Gelen Dosyalar", command=self.gelen_klasoru_ac).pack(side="left", padx=(6, 0))
        ttk.Button(panel, text="Temizle", command=self.temizle).pack(side="left", padx=(6, 0))
        ttk.Button(panel, text="Kaydet", command=self.kaydet).pack(side="left", padx=(6, 0))

    def _ilerleme_paneli(self):
        """PDF gönderilirken görünen ilerleme çubuğu (boştayken gizlidir)."""
        self.ilerleme_cercevesi = ttk.Frame(self, padding=(8, 0, 8, 4))
        ttk.Progressbar(self.ilerleme_cercevesi, variable=self.ilerleme, maximum=100).pack(
            side="left", fill="x", expand=True)
        ttk.Label(self.ilerleme_cercevesi, textvariable=self.ilerleme_metni, width=26).pack(
            side="left", padx=(8, 0))

    # ---------------- Olaylar ----------------
    def _mod_degisti(self):
        """Güvensiz modda anahtar yöntemi ve AES seçilemez, çünkü şifreleme yapılmaz."""
        guvenli = self.mod.get() == "guvenli"
        self.yontem_kutusu.configure(state="readonly" if guvenli else "disabled")
        for dugme in self.aes_dugmeleri:
            dugme.configure(state="normal" if guvenli else "disabled")

    def _ayarlari_kilitle(self, kilitli):
        """Bağlıyken ya da bağlanırken bağlantı ayarları değiştirilemez."""
        durum = "disabled" if kilitli else "normal"
        for bilesen in (self.ip_kutusu, self.port_kutusu, *self.mod_dugmeleri):
            bilesen.configure(state=durum)
        if kilitli:
            self.yontem_kutusu.configure(state="disabled")
            for dugme in self.aes_dugmeleri:
                dugme.configure(state="disabled")
        else:
            self._mod_degisti()

    def mesaj_ekle(self, metin, tur="sistem"):
        """Mesaj alanının sonuna saatli ve türüne göre renkli bir satır ekler.
        tur: "sistem", "ben", "gelen" ya da "hata". Alan kullanıcıya salt okunurdur."""
        self.mesajlar.configure(state="normal")
        self.mesajlar.insert("end", datetime.now().strftime("[%H:%M:%S] "), "zaman")
        self.mesajlar.insert("end", metin + "\n", tur)
        self.mesajlar.configure(state="disabled")
        self.mesajlar.see("end")

    def _adres_gecerli_mi(self, adres):
        """IPv4/IPv6 adresi ya da 'localhost' kabul edilir."""
        if adres == "localhost":
            return True
        try:
            ipaddress.ip_address(adres)
            return True
        except ValueError:
            return False

    # ---------------- Bağlantı ----------------
    def baglan(self):
        """Bağlı değilken bağlanır, bağlıyken bağlantıyı keser (buton ikisini de yapar)."""
        if self.bagli_gorunuyor:
            self.baglantiyi_kes()
            return

        ip = self.ip.get().strip()
        if not self._adres_gecerli_mi(ip):
            messagebox.showerror("Hata", f"Geçersiz IP adresi: {ip!r}\nÖrnek: 192.168.1.20")
            return
        try:
            port = int(self.port.get())
            if not 1 <= port <= 65535:
                raise ValueError
        except ValueError:
            messagebox.showerror("Hata", "Port 1-65535 arasında bir sayı olmalı.")
            return

        guvenli = self.mod.get() == "guvenli"
        ayarlar = {
            "ip": ip,
            "port": port,
            "guvenli": guvenli,
            "yontem": ANAHTAR_YONTEMLERI[self.yontem.get()],
            "aes_modulu": AES_UYGULAMALARI[self.aes_turu.get()],
        }
        self._ayarlari_kilitle(True)
        self.baglan_butonu.configure(state="disabled")
        self.durum.set(f"{ip}:{port} adresine bağlanılıyor...")
        if guvenli and self.yontem.get().startswith("DH"):
            self.mesaj_ekle("[Sistem] DH el sıkışması sunucu parametreleri hazır değilse birkaç saniye sürebilir.")
        # El sıkışma (özellikle DH) uzun sürebilir: arayüz donmasın diye ayrı iş parçacığında yapılır
        threading.Thread(target=self._baglan_arka_planda, args=(ayarlar,), daemon=True).start()

    def _baglan_arka_planda(self, ayarlar):
        try:
            self.baglanti.baglan(**ayarlar)
            self.olaylar.put(("_baglandi", ayarlar))
        except BaglantiHatasi as hata:
            self.olaylar.put(("_baglanamadi", str(hata)))

    def _bagli_durumuna_gec(self, ayarlar):
        self.bagli_gorunuyor = True
        self.baglan_butonu.configure(text="Bağlantıyı Kes", state="normal")
        if ayarlar["guvenli"]:
            ozet = f"Güvenli mod | {self.yontem.get()} | {self.aes_turu.get()}"
        else:
            ozet = "GÜVENSİZ mod (şifresiz)"
        self.durum.set(f"Bağlı: {ayarlar['ip']}:{ayarlar['port']} | {ozet}")

    def _bagli_degil_durumuna_gec(self, durum_metni="Bağlı değil"):
        self.bagli_gorunuyor = False
        self.baglan_butonu.configure(text="Bağlan", state="normal")
        self._ayarlari_kilitle(False)
        self.durum.set(durum_metni)

    def baglantiyi_kes(self):
        self._olaylari_isle()   # kesmeden önce gelmiş ama henüz gösterilmemiş mesajlar sırayla yazılsın
        self.baglanti.kapat()
        self.mesaj_ekle("[Sistem] Bağlantı kesildi.")
        self._bagli_degil_durumuna_gec()

    def _kuyrugu_bosalt(self):
        """Kuyruğu düzenli aralıklarla kontrol eder (kendini KUYRUK_ARALIGI_MS sonra yeniden planlar)."""
        self._olaylari_isle()
        # Sunucu bağlantıyı kendisi kapattıysa arayüzü de bağlı değil durumuna getir
        if self.bagli_gorunuyor and not self.baglanti.bagli:
            self._bagli_degil_durumuna_gec("Bağlantı koptu")
        self.after(KUYRUK_ARALIGI_MS, self._kuyrugu_bosalt)

    def _olaylari_isle(self):
        """Dinleme iş parçacığının kuyruğa koyduğu olayları ana iş parçacığında işler."""
        try:
            while True:
                tur, veri = self.olaylar.get_nowait()
                if tur == "_baglandi":
                    self._bagli_durumuna_gec(veri)
                elif tur == "_baglanamadi":
                    self.mesaj_ekle(f"[Hata] {veri}", "hata")
                    self._bagli_degil_durumuna_gec("Bağlanılamadı")
                elif tur == "_ilerleme":
                    gonderilen, toplam = veri
                    self.ilerleme.set(gonderilen * 100 / toplam)
                    self.ilerleme_metni.set(f"%{gonderilen * 100 // toplam}  ({gonderilen // 1024} / {toplam // 1024} KB)")
                elif tur == "_dosya_bitti":
                    ad, boyut, sure = veri
                    self._dosya_gonderimi_bitti()
                    self.mesaj_ekle(f"[Ben] PDF gönderildi: {ad} ({boyut / 1024:.1f} KB, {sure:.2f} s). "
                                    "Sunucunun onayı bekleniyor.", "ben")
                elif tur == "_dosya_hatasi":
                    self._dosya_gonderimi_bitti()
                    self.mesaj_ekle(f"[Hata] PDF gönderilemedi: {veri}", "hata")
                else:
                    self.mesaj_ekle(ON_EKLER.get(tur, "") + veri, tur)
        except queue.Empty:
            pass

    def kapat(self):
        """Pencere kapatılırken soketi de düzgünce kapatır."""
        if self.baglanti.bagli:
            self.baglanti.kapat()
        self.destroy()

    # ---------------- Gönderme ----------------
    def gonder(self):
        metin = self.mesaj.get().strip()
        if not metin:
            return
        if not self.bagli_gorunuyor:
            self.mesaj_ekle("[Hata] Mesaj göndermek için önce sunucuya bağlanın.", "hata")
            return
        if self.dosya_gonderiliyor:
            # Çekirdek, çerçeveler karışmasın diye dosya bitene kadar gönderimi kilitler;
            # burada beklemek pencereyi dondururdu.
            self.mesaj_ekle("[Hata] PDF gönderimi sürüyor, bitince tekrar deneyin.", "hata")
            return
        try:
            self.baglanti.metin_gonder(metin)
        except BaglantiHatasi as hata:
            self.mesaj_ekle(f"[Hata] {hata}", "hata")
            self._bagli_degil_durumuna_gec("Bağlantı koptu")
            return
        self.mesaj_ekle(f"[Ben] {metin}", "ben")
        self.mesaj.set("")

    def pdf_sec(self):
        """PDF seçtirir, doğrular ve arka planda parça parça gönderir."""
        if not self.bagli_gorunuyor:
            self.mesaj_ekle("[Hata] PDF göndermek için önce sunucuya bağlanın.", "hata")
            return
        if self.dosya_gonderiliyor:
            return
        yol = filedialog.askopenfilename(title="Gönderilecek PDF'i seçin",
                                         filetypes=[("PDF dosyaları", "*.pdf")])
        if not yol:
            return
        hata = pdf_dogrula(yol)
        if hata:
            self.mesaj_ekle(f"[Hata] {os.path.basename(yol)}: {hata}", "hata")
            return

        self.dosya_gonderiliyor = True
        self.pdf_butonu.configure(state="disabled")
        self.ilerleme.set(0)
        self.ilerleme_metni.set("%0")
        self.ilerleme_cercevesi.pack(fill="x", side="bottom")
        boyut = os.path.getsize(yol)
        self.mesaj_ekle(f"[Ben] PDF gönderiliyor: {os.path.basename(yol)} ({boyut / 1024:.1f} KB)", "ben")
        manuel_aes = self.mod.get() == "guvenli" and AES_UYGULAMALARI[self.aes_turu.get()] == "sifreleme_manuel"
        if manuel_aes and boyut > MANUEL_AES_UYARI_BOYUTU:
            self.mesaj_ekle("[Sistem] Manuel AES saf Python olduğu için büyük dosyalarda gönderim uzun sürebilir.")
        # Gönderim (özellikle manuel AES ile) uzun sürebilir: pencere donmasın diye ayrı iş parçacığında
        threading.Thread(target=self._pdf_gonder_arka_planda, args=(yol,), daemon=True).start()

    def _pdf_gonder_arka_planda(self, yol):
        son_yuzde = [-1]

        def ilerleme(gonderilen, toplam):
            # Her parçada değil, yüzde değiştikçe haber ver (kuyruğu gereksiz doldurmamak için)
            yuzde = gonderilen * 100 // toplam
            if yuzde != son_yuzde[0]:
                son_yuzde[0] = yuzde
                self.olaylar.put(("_ilerleme", (gonderilen, toplam)))

        baslangic = time.perf_counter()
        try:
            self.baglanti.dosya_gonder(yol, ilerleme)
            sure = time.perf_counter() - baslangic
            self.olaylar.put(("_dosya_bitti", (os.path.basename(yol), os.path.getsize(yol), sure)))
        except (ValueError, BaglantiHatasi, OSError) as hata:
            self.olaylar.put(("_dosya_hatasi", str(hata)))

    def _dosya_gonderimi_bitti(self):
        self.dosya_gonderiliyor = False
        self.pdf_butonu.configure(state="normal")
        self.ilerleme_cercevesi.pack_forget()

    def gelen_klasoru_ac(self):
        """Diğer istemcilerden gelen PDF'lerin kaydedildiği klasörü dosya gezgininde açar."""
        os.makedirs(GELEN_KLASOR, exist_ok=True)
        try:
            if sys.platform.startswith("win"):
                os.startfile(GELEN_KLASOR)
            elif sys.platform == "darwin":
                subprocess.Popen(["open", GELEN_KLASOR])
            else:
                subprocess.Popen(["xdg-open", GELEN_KLASOR])
        except OSError as hata:
            self.mesaj_ekle(f"[Hata] Klasör açılamadı ({hata}). Yol: {GELEN_KLASOR}", "hata")

    def temizle(self):
        self.mesajlar.configure(state="normal")
        self.mesajlar.delete("1.0", "end")
        self.mesajlar.configure(state="disabled")

    def kaydet(self):
        """Sohbet geçmişini UTF-8 bir .txt dosyasına kaydeder (rapor ve sunum için)."""
        yol = filedialog.asksaveasfilename(title="Sohbeti kaydet", defaultextension=".txt",
                                           filetypes=[("Metin dosyası", "*.txt")])
        if not yol:
            return
        with open(yol, "w", encoding="utf-8") as dosya:
            dosya.write(self.mesajlar.get("1.0", "end-1c"))
        self.mesaj_ekle(f"[Sistem] Sohbet kaydedildi: {os.path.basename(yol)}")

if __name__ == "__main__":
    IstemciArayuzu().mainloop()

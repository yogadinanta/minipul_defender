# Minipul Defender

Aplikasi keamanan & pembersih trojan untuk **Windows 10/11 (64-bit)** berbahasa Indonesia, dibangun dengan arsitektur **Dual-Engine**:

- **Windows Defender Engine** (`MpCmdRun.exe` + PowerShell cmdlets) — otomatis terhubung untuk update definisi, pemindaian, dan pembersihan ancaman aktif saat Windows Defender aktif (serta menampilkan status mode pasif secara jelas bila antivirus pihak ketiga seperti McAfee sedang aktif).
- **Minipul Independent Engine** — selalu aktif untuk **Scan Cepat**, **Scan Penuh**, **Scan Folder / USB**, dan **Scan File Tunggal** (mendeteksi signature SHA-256 termasuk hash uji EICAR, marker uji aman, penyamaran ekstensi ganda seperti `.pdf.exe`, pola HackTool/Keygen/Ravartar/Posilod, skrip PowerShell terenkode/dropper, `autorun.inf`, dan shortcut `.lnk` mencurigakan).
- **Audit Persistensi Trojan** — memeriksa *Exclusions* Defender (termasuk Registry), *Startup & Registry Run*, *Tugas Terjadwal (Scheduled Tasks)*, dan *Proses Aktif*.
- **Mode Amankan Otomatis (Auto-Secure & Auto-Clean)** — 1 klik (atau terjadwal otomatis tiap 30 menit / 1 jam / 6 jam) untuk memindai sistem, menghentikan proses trojan kritis, menghapus otomatis file & subfolder malware (`crack`/`keygen`/`trojan` di area rawan), membersihkan persistensi kritis (Exclusion, Startup, Tugas Terjadwal), serta menyalakan kembali real-time Defender bila mati. Dilengkapi *safety guard* ketat agar folder sistem Windows dan folder utama pengguna tidak pernah terhapus.
- **Proteksi Otomatis Real-Time & Auto-Scan USB** — memantau folder rawan (`Downloads`, `Desktop`, `Temp`) secara otomatis, membersihkan ancaman saat masuk (pilih **Hapus Langsung** atau **Karantina Aman**), dan memeriksa flashdisk baru.
- **Ruang Karantina Aman** — mengisolasi dan mengenkripsi file dengan **AES-256-GCM** serta verifikasi integritas SHA-256 saat pemulihan.

---

## Prasyarat Menjalankan via Terminal

Pastikan laptop Windows tujuan sudah terpasang:
- **Windows 10 / 11 (64-bit)**
- **Git** (`git --version`)
- **Node.js v18+** (`node -v`)

---

## Cara Menjalankan via Terminal

Salin dan jalankan perintah berikut di PowerShell atau Command Prompt:

```powershell
git clone https://github.com/yogadinanta/minipul_defender.git
cd minipul_defender
npm install
npm start
```

Untuk langsung membuka dalam mode **Administrator** dari terminal (direkomendasikan saat membersihkan trojan sistem):

```powershell
npm run start:admin
```

> **Tips:** Untuk membersihkan ancaman aktif Windows Defender, menghapus *exclusion*/startup sistem, atau menghentikan proses terproteksi, klik tombol **"Jalankan sebagai Admin"** di pojok kiri bawah aplikasi setelah terbuka.

---

## Perintah Lainnya

```powershell
# Menjalankan smoke test otomatis (deteksi, karantina AES-256, status sistem, audit trojan)
npm test

# Membuat installer Windows (.exe) di folder dist/
npm run dist
```

Hasil build installer berada di `dist/Minipul-Defender-Setup-1.0.0.exe`.

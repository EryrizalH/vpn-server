# Docker VPN Server All-In-One (PPTP & Plain L2TP)

Skrip instalasi dan manajemen otomatis **VPN Server (PPTP & Plain L2TP)** berbasis **Docker** dengan autentikasi **FreeRADIUS** dan **Python Rich CLI**.

Sangat cocok digunakan untuk koneksi VPN MikroTik & Windows Client dengan dukungan routing penuh.

---

## 🚀 Fitur Utama

- **All-in-One Installer (`install.sh`)**: Skrip instalasi interaktif wizard otomatis (install Docker, sysctl, kernel module, UFW rules, & CLI).
- **FreeRADIUS Integration**: Menggunakan `radiusclient` untuk autentikasi user PPTP dan L2TP ke server FreeRADIUS terpusat.
- **Python TUI CLI (`vpn-cli`)**: Tampilan antarmuka terminal interaktif berbasis `python3-rich` untuk monitoring status real-time, statistik koneksi user, filter user, kick/disconnect user, dan log tailing.
- **Auto-Kick User Duplikat & Stuck**: Mekanisme dual-tier (kick-on-connect instan via `ip-up` + background systemd watchdog tiap 10 detik) untuk memutus sesi stuck dan membersihkan user dobel lintas protokol (L2TP/PPTP).
- **REST API Gateway CRM**: Server HTTP REST API terintegrasi (`vpn-api.service` di port `6155`) untuk mengambil data user & IP aktif secara real-time, filter query, dan disconnect/kick user langsung dari CRM.
- **Tuned LCP Echo Keepalive**: Interval LCP echo dioptimalkan ke 10s / 3 failure (30 detik) untuk mendeteksi koneksi terputus dengan cepat.
- **Auto Environment Configuration**: Menjaga kerahasiaan kredensial RADIUS & API Key menggunakan file `.env` lokal tanpa pembocoran rahasia di repositori.

---

## 🛠️ Persyaratan Sistem

- **OS**: Ubuntu 20.04 / 22.04 / 24.04 atau Debian 11 / 12
- **Akses**: Root / Sudo privileges
- **Port**:
  - `1723/tcp` (PPTP)
  - `1701/udp` (L2TP)
  - `500/udp`, `4500/udp` (IPsec / IKE)
  - `6155/tcp` (REST API CRM Gateway)

---

## 📥 Instalasi Cepat

Jalankan perintah berikut di terminal server Linux Anda:

```bash
git clone https://github.com/EryrizalH/vpn-server.git /opt/vpn-server
cd /opt/vpn-server
sudo ./install.sh
```

Ikuti petunjuk di layar:
1. Masukkan **IP Server FreeRADIUS** (Contoh: `10.0.0.1`)
2. Masukkan **Shared Secret FreeRADIUS** (Contoh: `my_radius_secret`)
3. Tekan `y` untuk memulai instalasi otomatis.

---

## 🖥️ Penggunaan CLI (`vpn-cli`)

Setelah instalasi selesai, perintah `vpn-cli` dapat dipanggil langsung dari mana saja di terminal:

```bash
# Buka Menu Interaktif TUI
vpn-cli

# Tampilkan Dashboard Status Server
vpn-cli status

# Tampilkan Tabel User Aktif Terhubung
vpn-cli users

# Cari User Berdasarkan Keyword / IP
vpn-cli users -f username_atau_ip

# Disconnect / Kick User Aktif
vpn-cli kick <username_atau_ip>

# Jalankan Uji Diagnostik Server & RADIUS
vpn-cli diag

# Lihat conntrack, koneksi per klien, dan penghitung drop firewall
vpn-cli flood

# Tail Log PPP Real-Time
vpn-cli logs -s l2tp

# Jalankan 1x Pemeriksaan User Duplikat Stuck
vpn-cli watchdog --once

# Jalankan Watchdog Daemon (Foreground)
vpn-cli watchdog --interval 10

# Tail Log Auto-Kick Watchdog
vpn-cli logs -s watchdog

# Jalankan REST API Server di Foreground
vpn-cli api --port 6155
```

---

## 🌐 Integrasi REST API (Untuk CRM)

VPN Server menyediakan REST API internal di port `6155` (dikelola oleh `vpn-api.service`).

### Autentikasi
Gunakan Header `Authorization: Bearer <API_KEY>` atau `X-API-Key: <API_KEY>`.
* **API Key**: Dibuat secara otomatis (*random secure token*) saat menjalankan wizard `install.sh` atau dapat diisi manual pada file `.env` (`API_KEY=...`)
* **Port API**: Default `6155` (dapat diubah di `.env` via `API_PORT=...`)

### Daftar Endpoint

| Method | Endpoint | Keterangan |
| :--- | :--- | :--- |
| `GET` | `/api/health` | Health check & jumlah user aktif (tanpa auth) |
| `GET` | `/api/users` | List seluruh user & IP aktif terhubung |
| `GET` | `/api/users?username=alice` | Filter data aktif berdasarkan username |
| `GET` | `/api/users?ip=192.168.100.10` | Filter data aktif berdasarkan IP VPN |
| `GET` | `/api/users/<username>` | Detail user aktif tertentu |
| `POST` | `/api/users/<username>/kick` | Disconnect / Kick sesi user dari server |
| `POST` | `/api/kick` | Disconnect dengan query `?target=...` atau body JSON |

### Contoh Request (cURL)

**1. Ambil Semua User & IP Aktif:**
```bash
curl -s -H "Authorization: Bearer <API_KEY>" \
  http://<IP_VPN_SERVER>:6155/api/users
```

*Contoh Respon:*
```json
{
  "status": "success",
  "total": 1,
  "data": [
    {
      "username": "client_abc",
      "ip": "192.168.100.10",
      "protocol": "L2TP",
      "interface": "ppp0",
      "connected_at": "2026-09-18T10:15:30Z",
      "timestamp": 1726629330,
      "uptime_seconds": 360
    }
  ]
}
```

**2. Filter Berdasarkan Username:**
```bash
curl -s -H "Authorization: Bearer <API_KEY>" \
  "http://<IP_VPN_SERVER>:6155/api/users?username=client_abc"
```

**3. Kick / Putuskan Koneksi User:**
```bash
curl -s -X POST -H "Authorization: Bearer <API_KEY>" \
  http://<IP_VPN_SERVER>:6155/api/users/client_abc/kick
```

*Contoh Respon:*
```json
{
  "status": "success",
  "message": "User 'client_abc' successfully disconnected",
  "kicked": true,
  "total_kicked": 1
}
```

---

## Pemantauan dan batas koneksi VPN

Installer memuat modul Netfilter dan menerapkan setelan conntrack untuk seluruh host. Firewall IPv4 VPN memblokir paket ke alamat VPN yang jatuh ke rute publik sebelum conntrack. Chain `VPN-EGRESS-GUARD` juga memblokir tujuan privat dan port NetBIOS/SMB yang diteruskan dari PPP ke antarmuka non-PPP, termasuk rute privat non-PPP. Periksa kapasitas RAM dan rute privat VPS sebelum menerapkan perubahan. Klien yang sama-sama online dapat berkomunikasi melalui PPP.

Jalankan `vpn-cli flood` pada jam sibuk untuk melihat pemakaian tabel, koneksi per klien, dan penghitung paket. Selisih penghitung `Paket NEW` antar pembacaan dibagi selang waktu menunjukkan laju paket `NEW` VPN. Watchdog mencatat `[FLOOD-ALERT]` saat kapasitas mencapai 80% atau penghitung drop bertambah, dengan jeda setidaknya 60 detik antar peringatan. Peringatan flood hanya dicatat.

### Deteksi pola per klien

`vpn-cli flood` dan menu `[11]` menampilkan indikasi dari satu sampel conntrack. Setiap temuan menyertakan nama pengguna, IP VPN, antarmuka PPP, dan angka yang memicu deteksi.

- **Scan TCP** memerlukan minimal 64 IP atau port tujuan dari koneksi `SYN_SENT` tanpa balasan. Koneksi tersebut harus mencakup sedikitnya 80% koneksi TCP klien yang tercatat.
- **Flood koneksi** memerlukan minimal 300 koneksi tercatat dengan sedikitnya 70% tanpa balasan.
- **Beban koneksi tinggi** muncul saat satu klien mencapai 1.000 koneksi tercatat, termasuk saat trafik mendapat balasan.
- **Swarm UDP/P2P** memerlukan sedikitnya 48 IP publik dan 32 port tujuan yang berbeda dari satu port sumber klien. Banyak koneksi QUIC yang semuanya menuju port `443` tidak memenuhi syarat ini.

Pada interval watchdog standar, sampel diperbarui sekitar setiap 10 detik. Watchdog mencatat indikasi sesi setelah pola yang sama terlihat pada dua sampel berturut-turut, dengan jeda 60 detik per pola dan sesi. Penghitung paket yang cocok dengan filter BitTorrent tetap ditampilkan terpisah. Deteksi pola memakai metadata koneksi dan hanya mencatat peringatan. Pola UDP saja tidak membuktikan penggunaan BitTorrent.

### Menerapkan batas koneksi

Setelah beban normal terukur, isi `VPN_EGRESS_TOTAL_LIMIT` di `vpn_egress.conf` dengan batas gabungan yang menyisakan ruang bagi layanan host. Periksa batas per IP (`300` koneksi, `30` paket `NEW` per detik, burst `60`), lalu ubah `VPN_EGRESS_LIMITS=1`. Terapkan aturan pada host tanpa restart kontainer dari direktori instalasi.

```bash
sudo bash ./vpn-firewall.sh apply ./vpn_egress.conf ./run
vpn-cli diag
```

Untuk kembali ke mode observasi, setel `VPN_EGRESS_LIMITS=0` dan terapkan ulang aturan.

### Filter BitTorrent

Filter memeriksa trafik IPv4 dari klien VPN ke antarmuka non-PPP, termasuk saat limit koneksi masih dalam mode observasi. Filter membuang paket yang memuat penanda handshake BitTorrent, DHT, atau permintaan koneksi tracker UDP yang dikenali. `vpn-cli flood` menampilkan jumlah paket yang dibuang menurut port tujuan dan penanda protokol.

Port tujuan `6881–6889`, `6969`, dan `51413` diblokir pada TCP dan UDP. Trafik UDP lain seperti DNS, panggilan, dan game tetap mengikuti aturan egress yang berlaku. Jika layanan sah memakai port tersebut, setel `VPN_EGRESS_BLOCK_TORRENT_PORTS=0` dan terapkan ulang firewall. Filter penanda protokol tetap aktif. Filter berbasis paket dapat melewatkan koneksi BitTorrent yang terenkripsi atau yang penandanya tersebar di beberapa paket.

## 📜 Batas dan Rotasi Log

Seluruh log aplikasi VPN menggunakan ambang **10 MiB** dengan **tiga generasi** per sumber: satu berkas aktif dan dua arsip. Log PPP dan log host dikompresi setelah satu putaran; Docker menggunakan rotasi bawaan `json-file` (`max-size: 10m`, `max-file: 3`).

| Sumber | Lokasi | Pemeriksaan rotasi |
| :--- | :--- | :--- |
| PPP PPTP / L2TP | `/var/log/ppp.log` di masing-masing container | Saat startup dan setiap 60 detik di container |
| Riwayat login PPTP | `/var/log/wtmp` di container PPTP | Saat startup dan setiap 60 detik di container |
| Event watchdog / kick-on-connect | `<VPN_DIR>/run/vpn-watchdog.log`, alias `/var/log/vpn-watchdog.log` | Timer host setiap 60 detik |
| Keluaran REST API | `/var/log/vpn-server/api.log` | Timer host setiap 60 detik |
| Keluaran service watchdog | `/var/log/vpn-server/watchdog-service.log` | Timer host setiap 60 detik |
| Stdout/stderr container | Dikelola Docker | Otomatis oleh Docker |

Rotasi PPP berjalan langsung dari entrypoint karena container tidak menjalankan cron/systemd. Di host, installer memasang `vpn-logrotate.timer`, konfigurasi `/etc/vpn-server/logrotate.conf`, dan state `/var/lib/vpn-server/logrotate.status`. Konfigurasi ini terpisah dari rotasi log sistem.

### Menerapkan ke instalasi yang sudah ada

Untuk instalasi default:

```bash
cd /opt/vpn-server
git pull
sudo bash install.sh
# Pilih [2] Update & Rebuild Docker Containers
```

Installer menyelesaikan build terlebih dahulu, kemudian menghentikan sementara service dan container VPN. Log watchdog lama yang lebih besar dari 10 MiB dipangkas di tempat dengan mempertahankan 10 MiB terakhir. Container dibuat ulang agar batas log Docker berlaku; log PPP dan log Docker container lama ikut hilang saat container diganti. **Sesi VPN terputus sementara dan perlu tersambung kembali.** Update juga memasang logrotate di host jika belum tersedia, lalu mengaktifkan ulang service dan timer.

Keluaran API dan service watchdog berikutnya masuk ke berkas pada tabel, menggantikan stdout/stderr aplikasi di journal. Journal lama tetap mengikuti retensi host. Kebijakan journal dan log aplikasi lain tidak diubah.

### Membaca log dan memeriksa rotasi

```bash
vpn-cli logs -s l2tp
vpn-cli logs -s pptp
vpn-cli logs -s watchdog
sudo tail -f /var/log/vpn-server/api.log
sudo tail -f /var/log/vpn-server/watchdog-service.log

systemctl status vpn-logrotate.timer
sudo systemctl start vpn-logrotate.service
journalctl -u vpn-logrotate.service -n 30 --no-pager
docker inspect --format '{{json .HostConfig.LogConfig}}' pptp-server l2tp-server
```

Angka 10 MiB adalah ambang rotasi, sehingga berkas PPP/host dapat melewatinya selama jeda pemeriksaan 60 detik. `copytruncate` menjaga berkas tetap terbuka bagi penulis dan perintah tail, tetapi sedikit entri bisa hilang di sela penyalinan dan pemangkasan. Mode debug PPP tetap aktif untuk mendukung pencarian username cadangan. Uninstall menghapus timer, konfigurasi, state, dan berkas log host milik VPN.

Pengujian rotasi dan alur installer dapat dijalankan di Linux dengan `sudo python3 tests/test_logging.py`. Pengujian menggunakan direktori sementara serta pengganti perintah Docker/systemctl; tidak mengubah service host.

---

## 📄 Lisensi

MIT License.

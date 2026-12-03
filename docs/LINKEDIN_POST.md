# Draft Post LinkedIn

Terinspirasi dari video Bluetooth reverse engineering milik **Matt Brown** (*Reversing Bluetooth Packets for Smart Home Device Freedom*), saya mencoba menerapkan metodologi yang sama pada TWS milik saya sendiri: **Moondrop Space Travel** — perangkat yang sayangnya belum memiliki aplikasi kontrol resmi di Linux.

Beberapa hal menarik yang saya temukan selama proses *hands-on*:

1. **Bukan BLE GATT (`btatt`), melainkan Bluetooth Classic SPP (`btspp`)**
   Setelah mengaktifkan *Bluetooth HCI Snoop Log* di Android dan mengekstraknya lewat `adb bugreport`, filter `btatt` di Wireshark ternyata kosong (`0` paket). Semua perintah dari aplikasi MOONDROP Link ternyata berjalan di **Bluetooth Classic RFCOMM Channel 1 (`btspp`)**.

2. **Decoding Protokol Biner GAIA v4**
   Melalui *differential analysis* saat mengganti preset EQ (*Reference / Basshead / Monitor*), struktur frame biner-nya terbaca sangat bersih:
   `FF 04 <Length:2B> <Vendor:001D> <Command:2B> <Payload>`
   - `[F05_EQ_GET]` `ff04 0000 001d 0a02` → membaca preset EQ aktif
   - `[F05_EQ_SET]` `ff04 0001 001d 0a03 <00|01|02>` → mengubah preset EQ secara *real-time*

3. **Zero-Dependency Linux CLI Controller**
   Karena berjalan di atas RFCOMM, saya tidak butuh library Bluetooth tambahan — cukup Python stdlib (`socket.AF_BLUETOOTH` + `BTPROTO_RFCOMM`) untuk membaca versi, mengganti EQ, hingga `connect`/`disconnect` langsung dari terminal Linux.

4. **Security Takeaway (BLE vs Bluetooth Classic)**
   Meskipun payload GAIA v4 di layer aplikasi berupa plaintext tanpa autentikasi tambahan, batas keamanannya jauh berbeda dengan smart plug BLE tanpa pairing: TWS ini dilindungi oleh **Bluetooth Classic Pairing + Link Key** dan *single-point connection*, sehingga tidak bisa dikontrol paksa oleh perangkat asing yang belum pernah di-pair.

Dokumentasi lengkap, tabel mapping protokol, dan skrip Python-nya saya publikasikan di GitHub: `<LINK_REPO_GITHUB_ANDA>`

#IoTSecurity #Bluetooth #ReverseEngineering #Wireshark #Linux #Python #CyberSecurity

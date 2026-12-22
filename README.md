# Dns-sinkhole

[![tests](https://github.com/lurushu/Dns-sinkhole/actions/workflows/tests.yml/badge.svg)](https://github.com/lurushu/Dns-sinkhole/actions/workflows/tests.yml)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Python 3.11+ ve `asyncio` ile sıfırdan yazılmış yerel DNS sunucusu ve reklam engelleyici.
DNS paketleri harici kütüphane olmadan, yalnızca `struct` ve `socket` ile ayrıştırılır.
Tek çalışma zamanı bağımlılığı `config.yaml` okumak için PyYAML'dır.

## Özellikler

- Reklam ve takipçi alan adlarını DNS seviyesinde engelleme, izin listesi ve sorgu istatistikleri
- TTL süreli önbellek
- Şifreli DNS (DNS-over-HTTPS) ve bilinen engel sayfası yanıtlarını yok sayma
- SNI/DPI engelleri için yerel proxy, isteğe bağlı WARP (SOCKS5) tünel yedeği
- Kütüphane, eduroam gibi kısıtlı ağlarda ağın kendi DNS'ine düşme

## Ölçüm

15 popüler alan adı, medyan süre. Tek bir ev/yurt bağlantısında bir kez ölçüldü; sizde farklı çıkar.
Upstream bu ölçümde düz UDP `1.1.1.1` idi.

| Sunucu | İlk sorgu | İkinci sorgu |
|---|---|---|
| Dns-sinkhole | 77,7 ms | **0,7 ms** |
| Cloudflare 1.1.1.1 | 73,0 ms | 76,7 ms |
| Yandex 77.88.8.8 | 128,3 ms | 125,2 ms |
| Google 8.8.8.8 | 46,4 ms | 47,9 ms |

DoH birincil yapıldığında önbellekte olmayan sorgular aynı ağda yaklaşık 120 ms sürdü.

## Hızlı kurulum (Windows)

**Yönetici** PowerShell'de, proje klasöründe:

```powershell
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

`-Warp` eklenirse wgcf ve wireproxy sağlama toplamı doğrulanarak indirilir ve ücretsiz bir WARP hesabı
açılır (Cloudflare WARP kullanım koşullarını kabul etmiş olursunuz). `-DryRun` hiçbir şeyi değiştirmeden
adımları gösterir.

Her şeyi geri almak için (DNS, proxy, oturum açılış görevi):

```powershell
powershell -ExecutionPolicy Bypass -File .\uninstall.ps1
```

Tepsi simgesini kurduysanız ayrıca `tray.ps1 -Uninstall` çalıştırın.

## Web paneli ve sistem tepsisi

Sunucu çalışırken <http://127.0.0.1:8053> adresinde canlı istatistikler ve engellemeyi duraklatma
düğmeleri bulunur (`config.yaml` içindeki `panel`). Panel yalnızca bu bilgisayardan erişilebilir;
Host başlığı denetlenir ve durum değiştiren istekler özel bir başlık ister.

Windows'ta tepsi simgesi (ek paket ve yönetici yetkisi gerekmez):

```powershell
powershell -ExecutionPolicy Bypass -File .\tray.ps1 -Install
```

Yeşil: engelleme açık, turuncu: duraklatıldı, gri: sunucuya ulaşılamıyor. Kaldırmak için `-Uninstall`.

## Mimari

```mermaid
flowchart TD
    C[İstemci] -->|UDP / TCP sorgusu| S[server.py]
    S --> P[dns_packet.py<br/>ayrıştır]
    P --> F{blocklist.py}
    F -->|engelli| Z[0.0.0.0 / ::]
    F -->|izinli veya listede yok| K{cache.py}
    K -->|isabet| R[Yanıt]
    K -->|yok| U[upstream.py]
    U -->|1. UDP, kesikse TCP| D1[(1.1.1.1:53)]
    U -->|2. zaman aşımı / ağ engeli| D2[(Cloudflare DoH)]
    D1 --> R
    D2 --> R
    Z --> R
    R --> C
    S -.kuyruk.-> L[storage.py] --> DB[(data/dns_logs.db)]
    DB --> ST[stats.py]
```

Karar sırası: **whitelist → blocklist → önbellek → upstream**. `whitelist.txt` her zaman kazanır.

## Klasör yapısı

```
Dns-sinkhole/
├── main.py               # giriş noktası (--host, --port, --update, --config, --verbose)
├── server.py             # UDP/TCP sunucusu ve çözümleme akışı
├── dns_packet.py         # DNS ayrıştırma/üretme, 0xC0 sıkıştırma
├── blocklist.py          # set tabanlı sonek filtreleme
├── cache.py              # TTL süreli LRU önbellek
├── upstream.py           # DoH / UDP iletici ve yerel ağ DNS yedeği
├── dpi_proxy.py          # SNI bölme ve SOCKS5 tünel yedeği
├── control.py            # web paneli ve kontrol API'si
├── web/index.html        # panel sayfası
├── tray.ps1              # sistem tepsisi simgesi
├── warp.py               # wireproxy alt süreç denetleyicisi
├── system_proxy.py       # Windows proxy ayarını yedekleme/geri alma
├── storage.py            # kuyruklu SQLite kayıt katmanı
├── stats.py              # terminal istatistikleri
├── update_lists.py       # engel listesi güncelleyici
├── query.py              # istenen portu sorgulayan test aracı
├── config.py             # config.yaml okuyucu
├── config.yaml
├── whitelist.txt         # izin listesi
├── custom_blocklist.txt  # kendi engel listeniz
├── data/                 # üretilen liste, veritabanı, günlük (git'e girmez)
└── tests/
```

## Kurulum

Windows (PowerShell):

```powershell
python -m venv .venv
```

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

```powershell
.\.venv\Scripts\python.exe update_lists.py
```

Linux:

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python update_lists.py
```

## 5354 portunda test (Windows 11)

Varsayılan adres `127.0.0.1:5354`'tür (`--host` ve `--port` ile değiştirilir). 5353 kullanılmaz:
o port mDNS'e aittir ve Windows, tarayıcılar, Spotify tarafından tutulur.

```powershell
.\.venv\Scripts\python.exe main.py
```

Başka bir pencereden:

```powershell
.\.venv\Scripts\python.exe query.py github.com
```

```powershell
.\.venv\Scripts\python.exe query.py doubleclick.net
```

Engellenen alan adları `0.0.0.0` (AAAA için `::`) döner; diğer sorgu tipleri boş yanıt alır.

### `nslookup -port=5354` neden "No response from server" veriyor?

Windows 11'in `nslookup`'ı (10.0.26100 ile ölçüldü) `-port` ve `set port` seçeneklerini kabul eder
ama paketleri **yine 53 portuna** yollar. 5354'teki sunucuya hiçbir paket ulaşmaz; bu yüzden sorun
sunucu tarafında çözülemez. 5354'te `query.py` kullanın. `nslookup` ile denemek için sunucuyu
53'te başlatın:

```powershell
.\.venv\Scripts\python.exe main.py --port 53
```

```powershell
nslookup github.com 127.0.0.1
```

```powershell
nslookup doubleclick.net 127.0.0.1
```

`nslookup`'ın ilk sorduğu `1.0.0.127.in-addr.arpa` (PTR) ağa çıkmadan `NXDOMAIN` ile yanıtlanır;
bu yüzden çıktıda `Server: UnKnown` görünmesi normaldir.

## 53 portunda canlı kullanım

1. Portun boş olduğunu kontrol edin (çıktı boş olmalı ya da yalnızca `127.0.0.1` dışında adresler görünmeli):

   ```powershell
   Get-NetUDPEndpoint -LocalPort 53 -ErrorAction SilentlyContinue
   ```

2. Sunucuyu 53'te başlatın (ya da `config.yaml` içinde `port: 53` yapın):

   ```powershell
   .\.venv\Scripts\python.exe main.py --port 53
   ```

3. Ağ ayarını değiştirmeden **önce** doğrulayın:

   ```powershell
   nslookup github.com 127.0.0.1
   ```

4. Aşağıdaki `netsh` komutlarıyla sistem DNS'ini `127.0.0.1` yapın.

Linux'ta 53 portu yetki ister: `sudo .venv/bin/python main.py --port 53`.
`systemd-resolved` yalnızca `127.0.0.53` adresini kullandığı için `127.0.0.1:53` ile çakışmaz.

## Oturum açılışında arka plan servisi (Görev Zamanlayıcı)

**Yönetici** PowerShell'i proje klasöründe açın ve bloğun tamamını çalıştırın.
`pythonw.exe` pencere açmaz; günlükler `data\server.log` dosyasına yazılır.

```powershell
$dir = (Get-Location).Path
$action = New-ScheduledTaskAction -Execute "$dir\.venv\Scripts\pythonw.exe" -Argument "`"$dir\main.py`" --port 53" -WorkingDirectory $dir
$trigger = New-ScheduledTaskTrigger -AtLogOn -User "$env:USERDOMAIN\$env:USERNAME"
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
Register-ScheduledTask -TaskName "DnsSinkhole" -Action $action -Trigger $trigger -Settings $settings
```

Yönetim:

```powershell
Start-ScheduledTask -TaskName "DnsSinkhole"
```

```powershell
Stop-ScheduledTask -TaskName "DnsSinkhole"
```

```powershell
Get-Content data\server.log -Tail 20 -Encoding utf8
```

```powershell
Unregister-ScheduledTask -TaskName "DnsSinkhole" -Confirm:$false
```

## Windows DNS ayarını değiştirme ve geri alma

Komutlar yönetici yetkisi ister. Önce bağdaştırıcı adını öğrenin (`Wi-Fi`, `Ethernet` ...):

```powershell
netsh interface show interface
```

`127.0.0.1` yapın:

```powershell
netsh interface ipv4 set dnsservers name="Wi-Fi" source=static address=127.0.0.1 register=primary validate=no
```

```powershell
ipconfig /flushdns
```

**Geri alma (DHCP'ye dönüş):**

```powershell
netsh interface ipv4 set dnsservers name="Wi-Fi" source=dhcp
```

Dikkat edilecekler:

- Sunucu çalışmıyorsa alan adları çözülmez. İnternet "gitti" gibi görünürse geri alma komutunu çalıştırın.
- İkincil DNS olarak genel bir sunucu eklemeyin; Windows ona da sorar ve engelleme delinir.
- Ağınız IPv6 DNS dağıtıyorsa Windows onu kullanıp sunucuyu atlayabilir. Bunu kapatmak için
  `config.yaml` içinde `host: ["127.0.0.1", "::1"]` yazın, sunucuyu yeniden başlatın ve:

  ```powershell
  netsh interface ipv6 set dnsservers name="Wi-Fi" source=static address=::1 register=primary validate=no
  ```

  Geri alma:

  ```powershell
  netsh interface ipv6 set dnsservers name="Wi-Fi" source=dhcp
  ```

- Tarayıcınızda "Güvenli DNS (DoH)" açıksa tarayıcı sistem DNS'ini kullanmaz; kapatın.

## Kısıtlı ağlar (okul, yurt)

Dış UDP 53 engelliyse sorgu 1 saniye sonra DNS-over-HTTPS (TCP 443) ile çözülür; art arda üç
hatadan sonra 30 saniye boyunca doğrudan DoH kullanılır. Sunucu yalnızca Cloudflare'e sorduğu için
okulun iç ağına özel adresler, sistem DNS'i `127.0.0.1` iken çözülmeyebilir.

## Listeler

- Varsayılan kaynaklar: [HaGeZi Light](https://github.com/hagezi/dns-blocklists) ve [OISD Small](https://oisd.nl).
- Satır biçimleri: `0.0.0.0 domain.com`, `domain.com`, `*.domain.com`.
- Her girdi (`*.` ile ya da onsuz) alan adının kendisini **ve tüm alt alanlarını** kapsar.
- Güncellemek için: `python update_lists.py` (ya da `python main.py --update`), ardından sunucuyu
  yeniden başlatın. Bir kaynak indirilemezse eldeki liste korunur.
- `whitelist.txt` ve `custom_blocklist.txt` değişiklikleri de yeniden başlatınca geçerli olur.

## İstatistikler

```powershell
.\.venv\Scripts\python.exe stats.py
```

Toplam sorgu, engelleme oranı, önbellek isabet yüzdesi (engellenmeyen sorgular içinde) ve en çok
engellenen 15 alan adını gösterir. `WHITELISTED` kayıtları önbellekten gelse de bu durumla yazılır;
isabet ayrıca `cached` sütununda tutulur.

`data/dns_logs.db` ziyaret ettiğiniz alan adlarını içerir ve kendiliğinden temizlenmez; sunucu
kapalıyken silebilirsiniz. Proje OneDrive gibi eşitlenen bir klasördeyse `config.yaml` içindeki
`database` ve `log_file` yollarını eşitlenmeyen bir yere almanız önerilir.

## Testler

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
```

```powershell
.\.venv\Scripts\python.exe -m pytest
```

GitHub Actions ([tests.yml](.github/workflows/tests.yml)) her push'ta testleri Ubuntu ve Windows
üzerinde Python 3.11 ve 3.13 ile çalıştırır; Linux'ta ayrıca sunucuyu başlatıp sorgular.

## SNI/DPI engellerini aşma (yerel proxy)

Bazı engeller DNS'ten değil, TLS bağlantısındaki site adına (SNI) bakılarak uygulanır.
`--dpi` bu adı iki parçaya bölen yerel bir HTTP/HTTPS proxy açar:

```powershell
.\.venv\Scripts\python.exe main.py --dpi
```

- Proxy `127.0.0.1:8080` adresinde dinler; açılışta Windows proxy ayarı otomatik yapılır.
- Kapanışta (Ctrl+C, pencereyi kapatma, oturum kapanışı) ayar **eski haline getirilir**.
  Eski değerler `data/proxy_backup.json` dosyasında tutulur.
- Program çökerse bir sonraki açılışta ya da `python main.py --restore-proxy` ile ayar düzelir.
- Alan adları sistem DNS'i yerine bu projenin çözücüsüyle çözülür; engel listesindekiler 403 alır.
- Ayarlar `config.yaml` içindeki `dpi_proxy` bölümündedir (`mode: tcp | record`, `set_system_proxy`).
- IP seviyesinde engellenen siteleri açamaz. Tarayıcıdaki "Güvenli DNS" ve QUIC/HTTP3 kapalı olmalıdır.

## WARP tüneli (wireproxy) ve yedek yollar

`--dpi` açıkken, doğrudan açılmayan siteler Cloudflare WARP tünelinden geçer. Tünel
[wireproxy](https://github.com/windtf/wireproxy) ile sağlanır ve **sinkhole ile birlikte çalışır**:
`config.yaml` içindeki `warp.enabled: true` iken wireproxy'yi sinkhole kendisi başlatır, çökerse
yeniden başlatır, kapanırken durdurur (Windows'ta sinkhole zorla sonlandırılsa bile kapanır).
SOCKS5 portu (`dpi_proxy.socks5`) zaten dinleniyorsa yeni süreç açılmaz.

Kurulum (bir kez): `wgcf` ile ücretsiz WARP hesabı açılır, `wgcf generate` ile profil üretilir ve
`wireproxy.conf` dosyası `%LOCALAPPDATA%\DnsSinkhole\warp\` altına konur (özel anahtar OneDrive'a
eşitlenmesin diye proje klasörünün dışındadır):

```
WGConfig = C:\Users\<kullanıcı>\AppData\Local\DnsSinkhole\warp\wgcf-profile.conf

[Socks5]
BindAddress = 127.0.0.1:40000
```

Yedek sırası (bir site açılmazsa): doğrudan bağlantı (4 sn) → ClientHello bölme (`--dpi`) →
ilk yanıt gelmezse ya da bağlantı kopuyorsa aynı istek tünelden yeniden denenir. `socks5_domains`
listesindeki siteler doğrudan tünelden gider.

DNS tarafında: `upstream.mode: doh` önce şifreli DNS kullanır, `hijack_ips` operatör engel sayfası
IP'lerini yok sayar. `upstream.local_fallback: true` iken (kütüphane, eduroam, giriş sayfalı ağlar)
genel yollar çalışmazsa ya da "böyle bir ad yok" derse ağın DHCP ile verdiği DNS'e sorulur
(yanıtlar en çok 30 sn önbellekte kalır). Bu durumda o sorgular o ağın DNS'ine açık gider.

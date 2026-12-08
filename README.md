# Dns-sinkhole

Python 3.11+ ve `asyncio` ile sıfırdan yazılmış yerel DNS sunucusu ve reklam engelleyici.
DNS paketleri harici kütüphane olmadan, yalnızca `struct` ve `socket` ile ayrıştırılır.
Tek çalışma zamanı bağımlılığı `config.yaml` okumak için PyYAML'dır.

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
├── main.py               # giriş noktası (--port, --update, --config, --verbose)
├── server.py             # UDP/TCP sunucusu ve çözümleme akışı
├── dns_packet.py         # DNS ayrıştırma/üretme, 0xC0 sıkıştırma
├── blocklist.py          # set tabanlı sonek filtreleme
├── cache.py              # TTL süreli LRU önbellek
├── upstream.py           # UDP iletici + DNS-over-HTTPS yedeği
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

## 5353 portunda test (Windows 11)

```powershell
.\.venv\Scripts\python.exe main.py
```

> **5353 açılamazsa (`WinError 10013`):** 5353 mDNS portudur; Windows DNS istemcisi, tarayıcılar
> ve Spotify gibi uygulamalar onu tutabilir. Kimin tuttuğunu görün ve başka port kullanın:
>
> ```powershell
> Get-NetUDPEndpoint -LocalPort 5353 | Select-Object LocalAddress, @{n='Process';e={(Get-Process -Id $_.OwningProcess).ProcessName}}
> ```
>
> ```powershell
> .\.venv\Scripts\python.exe main.py --port 5354
> ```

Başka bir pencereden sorgulayın:

```powershell
nslookup -port=5353 github.com 127.0.0.1
```

```powershell
nslookup -port=5353 g.doubleclick.net 127.0.0.1
```

> Bazı Windows sürümlerinde `nslookup`, `-port` seçeneğini kabul ettiği halde o porta paket
> göndermez ve `No response from server` yazar. Sunucu günlüğünde sorgu görünmüyorsa durum budur;
> aynı testi `query.py` ile yapın:
>
> ```powershell
> .\.venv\Scripts\python.exe query.py g.doubleclick.net --port 5353
> ```

Engellenen alan adları `0.0.0.0` (AAAA için `::`) döner; diğer sorgu tipleri boş yanıt alır.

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

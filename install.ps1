<#
.SYNOPSIS
    Dns-sinkhole'u Windows'a kurar: bağımlılıklar, engel listesi, oturum açılış görevi, sistem DNS'i.
.PARAMETER Warp
    wgcf ve wireproxy'yi indirip ücretsiz bir Cloudflare WARP hesabı açar.
    Bu anahtarı vermek, Cloudflare WARP kullanım koşullarını kabul ettiğiniz anlamına gelir.
.PARAMETER DryRun
    Hiçbir şeyi değiştirmeden yapılacak adımları yazar (yönetici yetkisi gerekmez).
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\install.ps1 -Warp
#>
[CmdletBinding()]
param([switch]$Warp, [switch]$DryRun)

$ErrorActionPreference = 'Stop'
$dir = $PSScriptRoot
$python = Join-Path $dir '.venv\Scripts\python.exe'
$pythonw = Join-Path $dir '.venv\Scripts\pythonw.exe'
$main = Join-Path $dir 'main.py'
$warpDir = Join-Path $env:LOCALAPPDATA 'DnsSinkhole\warp'
$backup = Join-Path $dir 'data\dns_backup.json'
$taskName = 'DnsSinkhole'

function Invoke-Step([string]$Text, [scriptblock]$Action) {
    if ($DryRun) { Write-Host "[deneme] $Text"; return }
    Write-Host "==> $Text"
    & $Action
}

function Assert-ExitCode([string]$What) {
    if ($LASTEXITCODE -ne 0) { throw "$What başarısız oldu (kod $LASTEXITCODE)" }
}

function Get-Verified([string]$Url, [string]$Target, [string]$Sha256) {
    if (-not (Test-Path $Target) -or (Get-FileHash $Target -Algorithm SHA256).Hash -ne $Sha256) {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        Invoke-WebRequest -Uri $Url -OutFile $Target -UseBasicParsing
    }
    if ((Get-FileHash $Target -Algorithm SHA256).Hash -ne $Sha256) {
        Remove-Item $Target -Force
        throw "Sağlama toplamı uyuşmuyor, dosya silindi: $Url"
    }
}

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin -and -not $DryRun) { throw 'Bu betik yönetici PowerShell penceresinde çalıştırılmalı.' }

Invoke-Step 'Python sanal ortamı ve bağımlılıklar' {
    if (-not (Test-Path $python)) {
        $launcher = Get-Command py, python -ErrorAction SilentlyContinue | Select-Object -First 1
        if (-not $launcher) { throw 'Python bulunamadı. Python 3.11 ya da üstünü kurun.' }
        & $launcher.Source -m venv (Join-Path $dir '.venv'); Assert-ExitCode 'venv'
    }
    & $python -c 'import sys; sys.exit(sys.version_info < (3, 11))'; Assert-ExitCode 'Python 3.11+ denetimi'
    & $python -m pip install --quiet -r (Join-Path $dir 'requirements.txt'); Assert-ExitCode 'pip'
}

Invoke-Step 'Engel listesi' {
    if (-not (Test-Path (Join-Path $dir 'data\compiled_blocklist.txt'))) {
        & $python (Join-Path $dir 'update_lists.py'); Assert-ExitCode 'liste güncelleme'
    }
}

if ($Warp) {
    Invoke-Step 'wgcf ve wireproxy indir (sağlama toplamı doğrulanır)' {
        $wgcfDir = Join-Path $dir 'tools\wgcf'
        $wpDir = Join-Path $dir 'tools\wireproxy'
        New-Item -ItemType Directory -Force $wgcfDir, $wpDir, $warpDir | Out-Null
        Get-Verified 'https://github.com/ViRb3/wgcf/releases/download/v2.3.1/wgcf_2.3.1_windows_amd64.exe' `
            (Join-Path $wgcfDir 'wgcf.exe') 'e222fd9443d7cb3264d825a3e86967797fc9c938507c5d93e3cc21e4aed11dcc'
        $archive = Join-Path $wpDir 'wireproxy.tar.gz'
        Get-Verified 'https://github.com/windtf/wireproxy/releases/download/v1.1.3/wireproxy_windows_amd64.tar.gz' `
            $archive 'bce041ea9fe0f8a3351301dcbe29cdf6a523bb25cf9c62f17ebb5699a8051d0f'
        if (-not (Test-Path (Join-Path $wpDir 'wireproxy.exe'))) {
            tar -xzf $archive -C $wpDir; Assert-ExitCode 'arşiv açma'
        }
    }
    Invoke-Step 'WARP hesabı ve wireproxy ayarı' {
        $wgcf = Join-Path $dir 'tools\wgcf\wgcf.exe'
        Push-Location $warpDir
        try {
            # wgcf bilgi satırlarını stderr'e yazar; PS 5.1 bunu hata saymasın
            $ErrorActionPreference = 'Continue'
            if (-not (Test-Path 'wgcf-account.toml')) { & $wgcf register --accept-tos; Assert-ExitCode 'WARP kaydı' }
            if (-not (Test-Path 'wgcf-profile.conf')) { & $wgcf generate; Assert-ExitCode 'WARP profili' }
        } finally { Pop-Location }
        $conf = Join-Path $warpDir 'wireproxy.conf'
        if (-not (Test-Path $conf)) {
            $text = "WGConfig = $warpDir\wgcf-profile.conf`r`n`r`n[Socks5]`r`nBindAddress = 127.0.0.1:40000`r`n"
            [IO.File]::WriteAllText($conf, $text)
        }
    }
}

Invoke-Step "Oturum açılış görevi ($taskName, 53 portu, --dpi)" {
    Stop-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
    Get-CimInstance Win32_Process -Filter "Name like 'python%'" |
        Where-Object { $_.CommandLine -and $_.CommandLine.Contains($main) } |
        ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    $user = "$env:USERDOMAIN\$env:USERNAME"
    $action = New-ScheduledTaskAction -Execute $pythonw -Argument "`"$main`" --port 53 --dpi" -WorkingDirectory $dir
    $trigger = New-ScheduledTaskTrigger -AtLogOn -User $user
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
        -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
    Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Settings $settings -Force | Out-Null
    Start-ScheduledTask -TaskName $taskName
}

# DNS ayarı ancak sunucunun yanıt verdiği görüldükten sonra değiştirilir; yoksa internet gider.
Invoke-Step 'Sunucuyu doğrula (127.0.0.1)' {
    $ok = $false
    foreach ($attempt in 1..15) {
        Start-Sleep -Seconds 1
        try { Resolve-DnsName github.com -Type A -Server 127.0.0.1 -DnsOnly | Out-Null; $ok = $true; break } catch {}
    }
    if (-not $ok) { throw 'Sunucu yanıt vermiyor; DNS ayarına dokunulmadı. data\server.log dosyasına bakın.' }
}

Invoke-Step "Bağlı ağ bağdaştırıcılarının DNS'ini 127.0.0.1 yap (eskisi yedeklenir)" {
    $adapters = @(Get-NetAdapter -Physical | Where-Object Status -eq 'Up')
    $saved = @{}
    if (Test-Path $backup) {
        (Get-Content $backup -Raw | ConvertFrom-Json).PSObject.Properties | ForEach-Object { $saved[$_.Name] = $_.Value }
    }
    foreach ($adapter in $adapters) {
        $guid = $adapter.InterfaceGuid
        if (-not $saved.ContainsKey($guid)) {
            $key = "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$guid"
            $old = [string](Get-ItemProperty $key).NameServer
            if ($old -eq '127.0.0.1') { $old = '' }  # boş = DHCP
            $saved[$guid] = $old
        }
    }
    New-Item -ItemType Directory -Force (Split-Path $backup) | Out-Null
    $saved | ConvertTo-Json | Set-Content $backup -Encoding UTF8
    foreach ($adapter in $adapters) {
        Set-DnsClientServerAddress -InterfaceIndex $adapter.ifIndex -ServerAddresses 127.0.0.1
        Write-Host "    $($adapter.Name): 127.0.0.1"
    }
    Clear-DnsClientCache
}

Write-Host 'Kurulum tamam. Geri almak için: uninstall.ps1'

<#
.SYNOPSIS
    install.ps1'in yaptıklarını geri alır: DNS, proxy, görevler ve çalışan süreçler.
.DESCRIPTION
    Proje dosyaları, indirilen araçlar ve %LOCALAPPDATA%\DnsSinkhole altındaki WARP anahtarları silinmez.
.PARAMETER DryRun
    Hiçbir şeyi değiştirmeden yapılacak adımları yazar (yönetici yetkisi gerekmez).
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\uninstall.ps1
#>
[CmdletBinding()]
param([switch]$DryRun)

$ErrorActionPreference = 'Stop'
$dir = $PSScriptRoot
$main = Join-Path $dir 'main.py'
$python = Join-Path $dir '.venv\Scripts\python.exe'
$backup = Join-Path $dir 'data\dns_backup.json'

function Invoke-Step([string]$Text, [scriptblock]$Action) {
    if ($DryRun) { Write-Host "[deneme] $Text"; return }
    Write-Host "==> $Text"
    & $Action
}

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin -and -not $DryRun) { throw 'Bu betik yönetici PowerShell penceresinde çalıştırılmalı.' }

# DNS önce geri alınır: sonraki bir adım başarısız olsa bile internet çalışmaya devam eder.
Invoke-Step "DNS ayarlarını geri al" {
    $saved = @{}
    if (Test-Path $backup) {
        (Get-Content $backup -Raw | ConvertFrom-Json).PSObject.Properties | ForEach-Object { $saved[$_.Name] = $_.Value }
    }
    foreach ($adapter in Get-NetAdapter -Physical) {
        $key = "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$($adapter.InterfaceGuid)"
        $current = [string](Get-ItemProperty $key -ErrorAction SilentlyContinue).NameServer
        if ($current -ne '127.0.0.1') { continue }  # elle değiştirilmiş ayara dokunma
        $old = [string]$saved[$adapter.InterfaceGuid]
        if ($old) {
            Set-DnsClientServerAddress -InterfaceIndex $adapter.ifIndex -ServerAddresses ($old -split '[ ,]+')
        } else {
            Set-DnsClientServerAddress -InterfaceIndex $adapter.ifIndex -ResetServerAddresses
        }
        Write-Host "    $($adapter.Name): eski ayar"
    }
    Remove-Item $backup -ErrorAction SilentlyContinue
    Clear-DnsClientCache
}

Invoke-Step 'Görevleri kaldır ve süreçleri durdur' {
    foreach ($name in 'DnsSinkhole', 'WireproxyWarp') {
        if (Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue) {
            Stop-ScheduledTask -TaskName $name
            Unregister-ScheduledTask -TaskName $name -Confirm:$false
        }
    }
    Get-CimInstance Win32_Process -Filter "Name like 'python%'" |
        Where-Object { $_.CommandLine -and $_.CommandLine.Contains($main) } |
        ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    Get-Process wireproxy -ErrorAction SilentlyContinue |
        Where-Object { $_.Path -and $_.Path.StartsWith($dir) } | Stop-Process -Force
}

# Süreç zorla durdurulduğunda proxy ayarı açık kalır; burada eski haline getirilir.
Invoke-Step 'Windows proxy ayarını geri al' {
    if (Test-Path $python) { & $python $main --restore-proxy }
}

Write-Host 'Kaldırma tamam.'

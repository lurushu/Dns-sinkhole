<#
.SYNOPSIS
    Sistem tepsisinde Dns-sinkhole simgesi: durum, duraklatma ve web paneli.
.DESCRIPTION
    Ek paket gerektirmez; yerel kontrol API'sine bağlanır (config.yaml -> panel).
    Yeşil: engelleme açık, turuncu: duraklatıldı, gri: sunucuya ulaşılamıyor.
.PARAMETER Install
    Oturum açılışında penceresiz başlaması için Başlangıç klasörüne kısayol ekler (yönetici gerekmez).
.PARAMETER Uninstall
    Bu kısayolu siler.
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\tray.ps1 -Install
#>
[CmdletBinding()]
param([int]$Port = 8053, [switch]$Install, [switch]$Uninstall)

$ErrorActionPreference = 'Stop'
$shortcutPath = Join-Path ([Environment]::GetFolderPath('Startup')) 'Dns-sinkhole tray.lnk'
$arguments = "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$PSCommandPath`" -Port $Port"

if ($Uninstall) {
    Remove-Item $shortcutPath -ErrorAction SilentlyContinue
    Write-Host 'Başlangıç kısayolu silindi.'
    return
}
if ($Install) {
    $shortcut = (New-Object -ComObject WScript.Shell).CreateShortcut($shortcutPath)
    $shortcut.TargetPath = (Get-Command powershell.exe).Source
    $shortcut.Arguments = $arguments
    $shortcut.WindowStyle = 7
    $shortcut.Save()
    Start-Process powershell.exe -ArgumentList $arguments -WindowStyle Hidden
    Write-Host 'Tepsi simgesi başlatıldı; her oturum açılışında kendiliğinden gelecek.'
    return
}

# Aynı anda tek simge
$created = $false
$mutex = New-Object Threading.Mutex($true, 'DnsSinkholeTray', [ref]$created)
if (-not $created) { return }

Add-Type -AssemblyName System.Windows.Forms, System.Drawing
$base = "http://127.0.0.1:$Port"

function New-DotIcon([Drawing.Color]$Color) {
    $bitmap = New-Object Drawing.Bitmap 16, 16
    $graphics = [Drawing.Graphics]::FromImage($bitmap)
    $graphics.SmoothingMode = 'AntiAlias'
    $brush = New-Object Drawing.SolidBrush $Color
    $graphics.FillEllipse($brush, 1, 1, 14, 14)
    $graphics.Dispose(); $brush.Dispose()
    [Drawing.Icon]::FromHandle($bitmap.GetHicon())
}

$icons = @{
    on     = New-DotIcon ([Drawing.Color]::FromArgb(26, 158, 95))
    paused = New-DotIcon ([Drawing.Color]::FromArgb(217, 130, 43))
    down   = New-DotIcon ([Drawing.Color]::Gray)
}

function Update-State([string]$Path = '/api/status', [string]$Method = 'Get') {
    try {
        # Sistem proxy'si sinkhole'un kendisi olabilir; yerel istek proxy'siz gitsin
        $request = [Net.HttpWebRequest]::Create("$base$Path")
        $request.Proxy = $null
        $request.Method = $Method.ToUpper()
        $request.Timeout = 2000
        $request.Headers.Add('X-Sinkhole', '1')
        if ($request.Method -eq 'POST') { $request.ContentLength = 0 }
        $response = $request.GetResponse()
        try { $data = (New-Object IO.StreamReader($response.GetResponseStream())).ReadToEnd() | ConvertFrom-Json }
        finally { $response.Close() }
        if ($data.paused_for -gt 0) {
            $notify.Icon = $icons.paused
            $notify.Text = "Dns-sinkhole: duraklatıldı ($([Math]::Ceiling($data.paused_for / 60)) dk)"
        } else {
            $notify.Icon = $icons.on
            $blocked = if ($data.stats) { $data.stats.blocked } else { 0 }
            $notify.Text = "Dns-sinkhole: açık, $blocked engellendi"
        }
    } catch {
        $notify.Icon = $icons.down
        $notify.Text = 'Dns-sinkhole: sunucuya ulaşılamıyor'
    }
}

$menu = New-Object Windows.Forms.ContextMenuStrip
function Add-Item([string]$Text, [scriptblock]$Action) {
    $item = $menu.Items.Add($Text)
    $item.add_Click($Action)
}
Add-Item 'Paneli aç' { Start-Process $base }
Add-Item '5 dk duraklat' { Update-State '/api/pause?minutes=5' 'Post' }
Add-Item '30 dk duraklat' { Update-State '/api/pause?minutes=30' 'Post' }
Add-Item 'Engellemeyi aç' { Update-State '/api/resume' 'Post' }
Add-Item 'Simgeyi kapat' { $notify.Visible = $false; [Windows.Forms.Application]::Exit() }

$notify = New-Object Windows.Forms.NotifyIcon
$notify.ContextMenuStrip = $menu
$notify.add_DoubleClick({ Start-Process $base })
Update-State
$notify.Visible = $true

$timer = New-Object Windows.Forms.Timer
$timer.Interval = 5000
$timer.add_Tick({ Update-State })
$timer.Start()

try { [Windows.Forms.Application]::Run() }
finally { $notify.Dispose(); $mutex.ReleaseMutex() }

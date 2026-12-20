<#
.SYNOPSIS
    一键自动配置 v2rayN 使用 ArunQuan/v2ray-rules-auto 国内外智能分流规则。
.DESCRIPTION
    纯 Windows PowerShell 5.1+ 原生实现，无需安装 Python/Git/任何第三方组件：
    1. 自动定位 v2rayN 目录（优先检测当前/常见路径，找不到时弹出文件夹选择框）；
    2. 修改前自动备份原 guiNConfig.json（绝不修改你的节点与订阅数据库）；
    3. 自动写入 Geo(.dat) / sing-box(.srs) / 路由规则模板三个来源地址（兼容 v2rayN v6 与 v7 全版本）；
    4. 自动开启 24 小时定时更新 Geo 文件、设置域名策略 IPOnDemand 与防泄露简易 DNS；
    5. 自动下载最新 geoip.dat / geosite.dat 并完成 SHA-256 哈希校验。
.EXAMPLE
    .\setup-v2rayN.ps1
.EXAMPLE
    .\setup-v2rayN.ps1 -V2rayNDir "D:\Tools\v2rayN" -Proxy "http://127.0.0.1:10808"
.EXAMPLE
    .\setup-v2rayN.ps1 -DryRun
#>
[CmdletBinding()]
param(
    [string]$V2rayNDir = "",
    [string]$Proxy = "",
    [switch]$SkipGeoDownload,
    [switch]$UltraFastFakeIP,
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$RepoOwner = "ArunQuan"
$RepoName = "v2ray-rules-auto"
$GeoSourceUrl = "https://github.com/$RepoOwner/$RepoName/releases/latest/download/{0}.dat"
$SrsSourceUrl = "https://raw.githubusercontent.com/$RepoOwner/$RepoName/release/sing-box/rule-set-{0}/{1}.srs"
$TemplateSourceUrl = "https://raw.githubusercontent.com/$RepoOwner/$RepoName/main/v2rayN/template.json"
$ReleaseBase = "https://github.com/$RepoOwner/$RepoName/releases/latest/download"

function Write-Info([string]$Msg) { Write-Host "[INFO] $Msg" -ForegroundColor Cyan }
function Write-Ok([string]$Msg)   { Write-Host "[ OK ] $Msg" -ForegroundColor Green }
function Write-Warn([string]$Msg) { Write-Host "[WARN] $Msg" -ForegroundColor Yellow }

function Find-V2rayNDir {
    param([string]$Hint)
    if ($Hint) {
        $resolved = (Resolve-Path -Path $Hint -ErrorAction Stop).Path
        if (Test-Path (Join-Path $resolved "v2rayN.exe")) { return $resolved }
        if (Test-Path (Join-Path $resolved "guiConfigs\guiNConfig.json")) { return $resolved }
        throw "指定目录未找到 v2rayN.exe 或 guiConfigs\guiNConfig.json：$resolved"
    }

    # 1. Check currently running v2rayN process path first
    $running = Get-Process -Name "v2rayN" -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($running) {
        try {
            $procDir = Split-Path -Parent $running.Path
            if ($procDir -and (Test-Path $procDir)) { return $procDir }
        } catch {}
    }

    # 2. Scan common directories (shallow, fast)
    $candidates = @(
        (Get-Location).Path,
        $PSScriptRoot,
        (Join-Path $env:USERPROFILE "Desktop"),
        (Join-Path $env:USERPROFILE "Downloads"),
        "C:\v2rayN",
        "D:\v2rayN",
        "C:\Tools",
        "D:\Tools",
        "D:\Software",
        "D:\Program Files",
        "C:\Program Files"
    ) | Where-Object { $_ -and (Test-Path $_) } | Select-Object -Unique

    foreach ($base in $candidates) {
        if (Test-Path (Join-Path $base "v2rayN.exe")) { return $base }
        $subs = Get-ChildItem -Path $base -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -like "*v2ray*" }
        foreach ($sub in $subs) {
            if (Test-Path (Join-Path $sub.FullName "v2rayN.exe")) { return $sub.FullName }
        }
    }

    # 3. Fallback: Windows folder browser dialog
    Write-Info "未在常见位置自动找到 v2rayN，请在弹出窗口中选择你的 v2rayN 文件夹..."
    Add-Type -AssemblyName System.Windows.Forms
    $dialog = New-Object System.Windows.Forms.FolderBrowserDialog
    $dialog.Description = "请选择 v2rayN 所在文件夹（包含 v2rayN.exe）"
    $dialog.ShowNewFolderButton = $false
    if ($dialog.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
        $picked = $dialog.SelectedPath
        if ((Test-Path (Join-Path $picked "v2rayN.exe")) -or (Test-Path (Join-Path $picked "guiConfigs"))) {
            return $picked
        }
        throw "所选目录未找到 v2rayN.exe 或 guiConfigs：$picked"
    }
    throw "未选择 v2rayN 目录，已取消操作。"
}

function Set-JsonProp {
    param(
        [Parameter(Mandatory = $true)]$Obj,
        [Parameter(Mandatory = $true)][string]$Name,
        $Value
    )
    if ($null -eq $Obj) { return }
    $existing = $Obj.PSObject.Properties[$Name]
    if ($null -ne $existing) {
        $existing.Value = $Value
    } else {
        $Obj | Add-Member -MemberType NoteProperty -Name $Name -Value $Value
    }
}

function Ensure-SubObject {
    param(
        [Parameter(Mandatory = $true)]$Parent,
        [Parameter(Mandatory = $true)][string]$Name
    )
    $existing = $Parent.PSObject.Properties[$Name]
    if ($null -eq $existing -or $null -eq $existing.Value) {
        $child = New-Object PSObject
        Set-JsonProp -Obj $Parent -Name $Name -Value $child
        return $child
    }
    return $existing.Value
}

function Download-WithOptionalProxy {
    param(
        [string]$Url,
        [string]$OutFile,
        [string]$ProxyUrl
    )
    $params = @{
        Uri             = $Url
        OutFile         = $OutFile
        UseBasicParsing = $true
        TimeoutSec      = 60
    }
    if ($ProxyUrl) { $params["Proxy"] = $ProxyUrl }
    Invoke-WebRequest @params
}

function Resolve-GeoTargetDir {
    param([string]$RootDir)
    foreach ($rel in @("bin", "bin\xray", "")) {
        $candidate = if ($rel) { Join-Path $RootDir $rel } else { $RootDir }
        if ((Test-Path (Join-Path $candidate "geoip.dat")) -or (Test-Path (Join-Path $candidate "geosite.dat"))) {
            return $candidate
        }
    }
    $binDir = Join-Path $RootDir "bin"
    if (Test-Path $binDir) { return $binDir }
    return $RootDir
}

Write-Host ""
Write-Host "=====================================================" -ForegroundColor Magenta
Write-Host "   v2rayN 一键智能分流配置工具 (ArunQuan/v2ray-rules-auto)" -ForegroundColor Magenta
Write-Host "=====================================================" -ForegroundColor Magenta

$targetDir = Find-V2rayNDir -Hint $V2rayNDir
Write-Ok "已定位 v2rayN 目录：$targetDir"

# Check if v2rayN from this target directory is currently running (v2rayN overwrites guiNConfig.json on exit!)
$v2Procs = Get-Process -Name "v2rayN" -ErrorAction SilentlyContinue | Where-Object {
    try {
        $pDir = Split-Path -Parent $_.Path
        $pDir -and ($pDir.TrimEnd('\') -ieq $targetDir.TrimEnd('\'))
    } catch { $true }
}
if ($v2Procs -and -not $DryRun) {
    Write-Warn "检测到该目录下的 v2rayN 正在运行！若直接修改，v2rayN 退出时会覆盖你的修改。"
    $ans = Read-Host "是否由脚本现在自动关闭 v2rayN 并继续？输入 Y 确认，其他键取消"
    if ($ans -notin @("Y", "y")) {
        Write-Warn "请先手动右键托盘图标「退出 v2rayN」，再重新运行本脚本。"
        exit 0
    }
    $v2Procs | Stop-Process -Force
    Start-Sleep -Seconds 2
    Write-Ok "已关闭 v2rayN 进程。"
}

$configDir = Join-Path $targetDir "guiConfigs"
$configPath = Join-Path $configDir "guiNConfig.json"
if (-not (Test-Path $configPath)) {
    throw "未找到 $configPath。请先启动并退出一次 v2rayN 让它初始化基础配置文件后再运行本脚本。"
}

# Read and patch guiNConfig.json
$rawJson = [System.IO.File]::ReadAllText($configPath, [System.Text.Encoding]::UTF8)
$cfg = $rawJson | ConvertFrom-Json

# 1. Routing strategy (RoutingBasicItem)
$routingBasic = Ensure-SubObject -Parent $cfg -Name "RoutingBasicItem"
Set-JsonProp -Obj $routingBasic -Name "DomainStrategy" -Value "IPOnDemand"
Set-JsonProp -Obj $routingBasic -Name "DomainStrategy4Singbox" -Value ""

# 2. Geo / SRS / Template source URLs (ConstItem) & auto-update interval (GuiItem)
$constItem = Ensure-SubObject -Parent $cfg -Name "ConstItem"
Set-JsonProp -Obj $constItem -Name "GeoSourceUrl" -Value $GeoSourceUrl
Set-JsonProp -Obj $constItem -Name "SrsSourceUrl" -Value $SrsSourceUrl
Set-JsonProp -Obj $constItem -Name "RouteRulesTemplateSourceUrl" -Value $TemplateSourceUrl

$guiItem = Ensure-SubObject -Parent $cfg -Name "GuiItem"
Set-JsonProp -Obj $guiItem -Name "AutoUpdateInterval" -Value 24

# 3. Ultra-low-latency & anti-leak SimpleDNSItem
# - DirectDNS: pure dual UDP (AliDNS + DNSPod, 3-15ms, skips DoH TLS handshake) + geoip:cn anti-pollution fallback
# - RemoteDNS: pure dual TCP-53 inside encrypted proxy tunnel (0 nested DoH TLS/H2 overhead, works without proxy UDP)
$simpleDns = Ensure-SubObject -Parent $cfg -Name "SimpleDNSItem"
Set-JsonProp -Obj $simpleDns -Name "DirectDNS" -Value "223.5.5.5,119.29.29.29"
Set-JsonProp -Obj $simpleDns -Name "RemoteDNS" -Value "tcp://1.1.1.1,tcp://8.8.8.8"
Set-JsonProp -Obj $simpleDns -Name "BootstrapDNS" -Value "223.5.5.5"
Set-JsonProp -Obj $simpleDns -Name "DirectExpectedIPs" -Value "geoip:cn"
Set-JsonProp -Obj $simpleDns -Name "BlockAAAAQuery" -Value $true
Set-JsonProp -Obj $simpleDns -Name "ServeStale" -Value $true
Set-JsonProp -Obj $simpleDns -Name "ParallelQuery" -Value $true
if ($UltraFastFakeIP) {
    # Overseas checkout/ordering mode: 0.1ms FakeIP for overseas domains while domestic domains stay real IP
    Set-JsonProp -Obj $simpleDns -Name "FakeIP" -Value $true
    Set-JsonProp -Obj $simpleDns -Name "GlobalFakeIp" -Value $false
}

# 4. Upgrade TUN stack from user-space gvisor to mixed (native Windows kernel TCP stack for faster checkout bursts)
$tunUpgraded = $false
if ($null -ne $cfg.PSObject.Properties["TunModeItem"] -and $null -ne $cfg.TunModeItem) {
    if ($cfg.TunModeItem.Stack -eq "gvisor") {
        Set-JsonProp -Obj $cfg.TunModeItem -Name "Stack" -Value "mixed"
        $tunUpgraded = $true
    }
}

Write-Info "即将写入以下核心配置："
Write-Host "  - ConstItem.GeoSourceUrl                : $GeoSourceUrl"
Write-Host "  - ConstItem.SrsSourceUrl                : $SrsSourceUrl"
Write-Host "  - ConstItem.RouteRulesTemplateSourceUrl : $TemplateSourceUrl"
Write-Host "  - GuiItem.AutoUpdateInterval            : 24 小时"
Write-Host "  - RoutingBasicItem.DomainStrategy       : IPOnDemand (sing-box 留空)"
Write-Host "  - SimpleDNSItem.DirectDNS               : 223.5.5.5,119.29.29.29 (国内双路裸UDP竞速，省DoH握手)"
Write-Host "  - SimpleDNSItem.RemoteDNS               : tcp://1.1.1.1,tcp://8.8.8.8 (加密隧道内裸TCP53，零套娃TLS)"
Write-Host "  - SimpleDNSItem.BootstrapDNS            : 223.5.5.5"
Write-Host "  - SimpleDNSItem.DirectExpectedIPs       : geoip:cn (直连防污染自动回退)"
Write-Host "  - SimpleDNSItem.BlockAAAAQuery          : true (禁无用IPv6查询，海外DNS耗时减半)"
Write-Host "  - SimpleDNSItem.ServeStale              : true (乐观DNS缓存，0.2ms瞬返+后台刷新)"
Write-Host "  - SimpleDNSItem.ParallelQuery           : true (双DNS并行竞速)"
if ($UltraFastFakeIP) {
    Write-Host "  - SimpleDNSItem.FakeIP                  : true (GlobalFakeIp=false，海外抢单首包DNS降至0.1ms)"
}
if ($tunUpgraded) {
    Write-Host "  - TunModeItem.Stack                     : gvisor -> mixed (Windows原生内核TCP协议栈提速)"
}

$geoDir = Resolve-GeoTargetDir -RootDir $targetDir
Write-Info "Geo 数据文件目标目录：$geoDir"

if ($DryRun) {
    Write-Ok "[DryRun] 预览完成，未修改任何本地文件。"
    exit 0
}

# Backup original guiNConfig.json
$ts = Get-Date -Format "yyyyMMdd-HHmmss"
$bakPath = "$configPath.bak.$ts"
Copy-Item -Path $configPath -Destination $bakPath -Force
Write-Ok "已备份原配置文件：$bakPath"

# Write updated JSON (UTF-8 without BOM)
$updatedJson = $cfg | ConvertTo-Json -Depth 20
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText($configPath, $updatedJson + "`n", $utf8NoBom)
Write-Ok "已写入新配置到：$configPath"

# Download & verify latest geoip.dat and geosite.dat
if (-not $SkipGeoDownload) {
    Write-Info "正在下载最新 geoip.dat 与 geosite.dat 并校验 SHA-256..."
    $tmpDir = Join-Path $env:TEMP "v2ray-rules-auto-$ts"
    New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null
    try {
        foreach ($fname in @("geoip.dat", "geosite.dat")) {
            $datTmp = Join-Path $tmpDir $fname
            $shaTmp = Join-Path $tmpDir "$fname.sha256sum"
            Download-WithOptionalProxy -Url "$ReleaseBase/$fname" -OutFile $datTmp -ProxyUrl $Proxy
            Download-WithOptionalProxy -Url "$ReleaseBase/$fname.sha256sum" -OutFile $shaTmp -ProxyUrl $Proxy

            $expectedHash = ((Get-Content -Path $shaTmp -Raw).Trim() -split '\s+')[0].ToLowerInvariant()
            $actualHash = (Get-FileHash -Path $datTmp -Algorithm SHA256).Hash.ToLowerInvariant()
            if ($actualHash -ne $expectedHash) {
                throw "$fname SHA-256 校验失败！期望 $expectedHash，实际 $actualHash"
            }
            Copy-Item -Path $datTmp -Destination (Join-Path $geoDir $fname) -Force
            Write-Ok "已更新并校验通过：$fname"
        }
    } catch {
        Write-Warn "下载最新 Geo 文件失败（可能是直连 GitHub 较慢）：$($_.Exception.Message)"
        Write-Warn "配置已全部写好！你打开 v2rayN 后点击「帮助 → 检查更新」并勾选「通过代理更新」即可自动补下 GeoFiles。"
    } finally {
        Remove-Item -Path $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Write-Host ""
Write-Host "================ 配置完成！最后只需点 1 下 ================" -ForegroundColor Green
Write-Host "1. 重新打开 v2rayN；"
Write-Host "2. 顶部点「设置 → 路由设置 → 左上角 一键导入规则集」；"
Write-Host "3. 勾选「Auto-v4-智能分流（国内外精准去广告·极速）」或「Auto-v4-智能分流（无去广告·极限低延迟）」（旧版可右键删除），点「确定」即可！"
Write-Host "==========================================================" -ForegroundColor Green

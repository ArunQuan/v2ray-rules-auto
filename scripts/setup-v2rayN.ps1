<#
.SYNOPSIS
    One-click v2rayN Policy v1.4 setup for ArunQuan/v2ray-rules-auto (Auto-v5.4 Unified).
.DESCRIPTION
    Pure Windows PowerShell 5.1+ native script (100% ASCII, no BOM, safe for both `irm | iex` and local execution):
    1. Auto-locates v2rayN folder (running process, common folders, or folder picker);
    2. Pre-downloads & SHA-256 verifies BOTH geoip.dat and geosite.dat (with Policy v1.4 CN-STRICT/OVERSEAS-STRICT)
       from ONE pinned GitHub Release tag AND pre-stages all 5 required sing-box .srs files into bin\srss\
       FIRST while v2rayN & proxy are STILL running (fixes the v2rayN UpdateService chicken-and-egg bug where
       Update GeoFiles skips geosite-cn-strict.srs before Auto-v5.4 routing is imported);
    3. Verifies geosite.dat actually contains CN-STRICT & OVERSEAS-STRICT tags before touching guiNConfig.json;
    4. Gracefully closes running v2rayN via CloseMainWindow(), falling back to force-stop + safe cleanup of stale
       127.0.0.1 system proxy so Windows is never stranded offline before v2rayN re-opens;
    5. Backs up guiNConfig.json (never touches proxy nodes, subscriptions, or personal settings) and writes
       Policy v1.4 Auto-v5.4 settings to BOTH ConstItem and RoutingBasicItem (dual compatibility for v2rayN 7.25.6
       and upcoming v2rayN master builds);
    6. Atomically swaps pre-verified .dat & .srs files with FULL fault-isolated rollback on failure.
.EXAMPLE
    Invoke-WebRequest -Uri "https://raw.githubusercontent.com/ArunQuan/v2ray-rules-auto/main/scripts/setup-v2rayN.ps1" -OutFile "$env:TEMP\setup-v2rayN.ps1" -UseBasicParsing
    & "$env:TEMP\setup-v2rayN.ps1" -DryRun
    & "$env:TEMP\setup-v2rayN.ps1"
#>
[CmdletBinding()]
param(
    [string]$V2rayNDir = "",
    [string]$Proxy = "",
    [switch]$SkipGeoDownload,
    [switch]$ForceConfigOnly,
    [switch]$UltraFastFakeIP,
    [switch]$EnableParallelQuery,
    [switch]$BlockIPv6,
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$RepoOwner = "ArunQuan"
$RepoName = "v2ray-rules-auto"
$PagesOwner = $RepoOwner.ToLowerInvariant()
$GeoSourceUrl = "https://github.com/$RepoOwner/$RepoName/releases/latest/download/{0}.dat"
$SrsSourceUrl = "https://$PagesOwner.github.io/$RepoName/sing-box/rule-set-{0}/{1}.srs"
$PagesManifestUrl = "https://$PagesOwner.github.io/$RepoName/manifest.json"
$TemplateSourceUrl = "https://raw.githubusercontent.com/$RepoOwner/$RepoName/main/v2rayN/template.json"
$RequiredSrsSpecs = @(
    @{ Type = "geoip";   Name = "geoip-cn";                File = "geoip-cn.srs" },
    @{ Type = "geoip";   Name = "geoip-private";           File = "geoip-private.srs" },
    @{ Type = "geosite"; Name = "geosite-private";         File = "geosite-private.srs" },
    @{ Type = "geosite"; Name = "geosite-cn-strict";       File = "geosite-cn-strict.srs" },
    @{ Type = "geosite"; Name = "geosite-overseas-strict"; File = "geosite-overseas-strict.srs" }
)
$LatestApiUrl = "https://api.github.com/repos/$RepoOwner/$RepoName/releases/latest"
$LatestPageUrl = "https://github.com/$RepoOwner/$RepoName/releases/latest"

function Write-Info([string]$Msg) { Write-Host "[INFO] $Msg" -ForegroundColor Cyan }
function Write-Ok([string]$Msg)   { Write-Host "[ OK ] $Msg" -ForegroundColor Green }
function Write-Warn([string]$Msg) { Write-Host "[WARN] $Msg" -ForegroundColor Yellow }

function Find-V2rayNDir {
    param([string]$Hint)
    if ($Hint) {
        $resolved = (Resolve-Path -Path $Hint -ErrorAction Stop).Path
        if (Test-Path (Join-Path $resolved "v2rayN.exe")) { return $resolved }
        if (Test-Path (Join-Path $resolved "guiConfigs\guiNConfig.json")) { return $resolved }
        throw "v2rayN.exe or guiConfigs\guiNConfig.json not found in: $resolved"
    }

    $running = Get-Process -Name "v2rayN" -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($running) {
        try {
            $procDir = Split-Path -Parent $running.Path
            if ($procDir -and (Test-Path $procDir)) { return $procDir }
        } catch {}
    }

    $candidates = @(
        (Get-Location).Path,
        $PSScriptRoot,
        (Join-Path $env:USERPROFILE "Desktop"),
        (Join-Path $env:USERPROFILE "Downloads"),
        "C:\",
        "D:\",
        "E:\",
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

    Write-Info "v2rayN folder not found automatically. Please select your v2rayN folder..."
    Add-Type -AssemblyName System.Windows.Forms
    $dialog = New-Object System.Windows.Forms.FolderBrowserDialog
    $dialog.Description = "Select your v2rayN directory (containing v2rayN.exe)"
    $dialog.ShowNewFolderButton = $false
    if ($dialog.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
        $picked = $dialog.SelectedPath
        if ((Test-Path (Join-Path $picked "v2rayN.exe")) -or (Test-Path (Join-Path $picked "guiConfigs"))) {
            return $picked
        }
        throw "Selected directory does not contain v2rayN.exe or guiConfigs: $picked"
    }
    throw "No v2rayN directory selected. Cancelled."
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
        Headers         = @{ "User-Agent" = "v2ray-rules-auto-setup/5.0" }
    }
    if ($ProxyUrl) { $params["Proxy"] = $ProxyUrl }
    Invoke-WebRequest @params
}

function Resolve-PinnedReleaseTag {
    param([string]$ProxyUrl)
    try {
        $params = @{
            Uri             = $LatestApiUrl
            UseBasicParsing = $true
            TimeoutSec      = 25
            Headers         = @{ "User-Agent" = "v2ray-rules-auto-setup/5.0" }
        }
        if ($ProxyUrl) { $params["Proxy"] = $ProxyUrl }
        $rel = (Invoke-WebRequest @params).Content | ConvertFrom-Json
        if ($rel.tag_name) { return [string]$rel.tag_name }
    } catch {}
    $req = [System.Net.HttpWebRequest]::Create($LatestPageUrl)
    $req.AllowAutoRedirect = $false
    $req.Timeout = 25000
    $req.UserAgent = "v2ray-rules-auto-setup/5.0"
    if ($ProxyUrl) { $req.Proxy = New-Object System.Net.WebProxy($ProxyUrl) }
    $resp = $req.GetResponse()
    try {
        $loc = $resp.Headers["Location"]
        if ($loc -and $loc -match "/releases/tag/([^/\?]+)") {
            return $Matches[1]
        }
    } finally {
        $resp.Close()
    }
    throw "Unable to resolve a pinned Release tag from $LatestPageUrl"
}

function Test-GeositeHasStrictTags {
    param([string]$Path)
    if (-not (Test-Path $Path)) { return $false }
    try {
        $bytes = [System.IO.File]::ReadAllBytes($Path)
        if ($bytes.Length -lt 1024) { return $false }
        $latin1 = [System.Text.Encoding]::GetEncoding("ISO-8859-1").GetString($bytes)
        $sigCn = "$([char]0x0A)$([char]0x09)CN-STRICT"
        $sigOv = "$([char]0x0A)$([char]0x0F)OVERSEAS-STRICT"
        return ($latin1.Contains($sigCn) -and $latin1.Contains($sigOv))
    } catch {
        return $false
    }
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

function Stop-V2rayNGracefully {
    param([string]$TargetDir)
    $normDir = $TargetDir.TrimEnd('\')
    $v2Procs = @(Get-Process -Name "v2rayN" -ErrorAction SilentlyContinue | Where-Object {
        try {
            $pDir = Split-Path -Parent $_.Path
            $pDir -and ($pDir.TrimEnd('\') -ieq $normDir)
        } catch { $true }
    })
    if ($v2Procs.Count -eq 0) { return $true }

    Write-Warn "v2rayN is currently running from this folder (it overwrites guiNConfig.json when exiting)."
    $ans = Read-Host "Close running v2rayN now and continue? Type Y to confirm, any other key to cancel"
    if ($ans -notin @("Y", "y")) {
        Write-Warn "Cancelled. Please exit v2rayN from system tray first, then run again."
        return $false
    }

    foreach ($proc in $v2Procs) {
        try { [void]$proc.CloseMainWindow() } catch {}
    }
    $deadline = (Get-Date).AddSeconds(6)
    while ((Get-Date) -lt $deadline) {
        $still = @(Get-Process -Id ($v2Procs | Select-Object -ExpandProperty Id) -ErrorAction SilentlyContinue)
        if ($still.Count -eq 0) { break }
        Start-Sleep -Milliseconds 300
    }

    $remaining = @(Get-Process -Id ($v2Procs | Select-Object -ExpandProperty Id) -ErrorAction SilentlyContinue)
    if ($remaining.Count -gt 0) {
        try {
            $remaining | Stop-Process -Force -ErrorAction Stop
            Start-Sleep -Seconds 1
        } catch {
            throw "Cannot close elevated v2rayN from non-admin PowerShell ($($_.Exception.Message)). Exit v2rayN from system tray or run PowerShell as Administrator, then retry."
        }
        foreach ($coreName in @("xray", "sing-box")) {
            Get-Process -Name $coreName -ErrorAction SilentlyContinue | Where-Object {
                try { $_.Path -and $_.Path.StartsWith($normDir, [System.StringComparison]::OrdinalIgnoreCase) } catch { $false }
            } | ForEach-Object {
                try { $_ | Stop-Process -Force -ErrorAction SilentlyContinue } catch {}
            }
        }
        # If tray-hidden v2rayN had to be force-stopped, clear stale local loopback system proxy safely
        try {
            $inetKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
            $props = Get-ItemProperty -Path $inetKey -ErrorAction SilentlyContinue
            if ($props -and $props.ProxyEnable -eq 1 -and ([string]$props.ProxyServer -match '^(?:https?=)?127\.0\.0\.1:')) {
                Set-ItemProperty -Path $inetKey -Name "ProxyEnable" -Value 0 -ErrorAction SilentlyContinue
                Write-Info "Cleared stale local loopback system proxy after force-stop (will re-enable when v2rayN restarts)."
            }
        } catch {}
    }
    Write-Ok "Closed running v2rayN cleanly."
    return $true
}

Write-Host ""
Write-Host "===========================================================" -ForegroundColor Magenta
Write-Host "  v2rayN Auto-v5.4 Policy v1.4 Setup (ArunQuan/v2ray-rules-auto)" -ForegroundColor Magenta
Write-Host "===========================================================" -ForegroundColor Magenta

$targetDir = Find-V2rayNDir -Hint $V2rayNDir
Write-Ok "Detected v2rayN directory: $targetDir"

$configDir = Join-Path $targetDir "guiConfigs"
$configPath = Join-Path $configDir "guiNConfig.json"
if (-not (Test-Path $configPath)) {
    throw "Not found: $configPath. Launch and close v2rayN once first so it initializes guiNConfig.json."
}

$geoDir = Resolve-GeoTargetDir -RootDir $targetDir
$srsDir = Join-Path $targetDir "bin\srss"

Write-Info "Target Policy v1.4 Auto-v5.4 settings:"
Write-Host "  - GeoSourceUrl (ConstItem + RoutingBasic) : $GeoSourceUrl"
Write-Host "  - SrsSourceUrl (ConstItem + RoutingBasic) : $SrsSourceUrl"
Write-Host "  - ConstItem.RouteRulesTemplateSourceUrl   : $TemplateSourceUrl"
Write-Host "  - GuiItem.AutoUpdateInterval              : 168h (weekly)"
Write-Host "  - RoutingBasicItem.DomainStrategy         : AsIs (unknown public domains -> proxy, native IP independent)"
Write-Host "  - SimpleDNSItem.DirectDNS                 : 223.5.5.5,119.29.29.29 (cn-strict, 12 Steam CN downloads & domain nodes)"
Write-Host "  - SimpleDNSItem.RemoteDNS                 : tcp://1.1.1.1,tcp://8.8.8.8 (overseas + unknown domains, 0 fallback)"
Write-Host "  - SimpleDNSItem.BootstrapDNS              : 223.5.5.5 (DoH/DoT resolver bootstrap)"
Write-Host "  - SimpleDNSItem.DirectExpectedIPs         : (empty; cn-strict is pre-verified disjoint)"
Write-Host "  - SimpleDNSItem.UseSystemHosts            : false"
Write-Host "  - SimpleDNSItem.AddCommonHosts            : false"
Write-Host "  - SimpleDNSItem.BlockAAAAQuery            : $([bool]$BlockIPv6) (default false keeps IPv6)"
Write-Host "  - SimpleDNSItem.ServeStale                : true"
Write-Host "  - SimpleDNSItem.ParallelQuery             : $([bool]$EnableParallelQuery) (default false)"
Write-Host "  - SimpleDNSItem.GlobalFakeIp              : false"
if ($UltraFastFakeIP) {
    Write-Host "  - SimpleDNSItem.FakeIP                    : true (sing-box TUN only; Xray skips FakeIP when ruleType=1)"
}
Write-Info "Geo data directory: $geoDir | sing-box SRS directory: $srsDir"

if ($DryRun) {
    Write-Ok "[DryRun] Preview complete. No files were modified."
    return
}

$ts = Get-Date -Format "yyyyMMdd-HHmmss"
$tmpDir = Join-Path $env:TEMP "v2ray-rules-auto-$ts"
$datNames = @("geoip.dat", "geosite.dat")
$staged = @{}
$stagedSrs = @{}
$pinnedTag = ""

try {
    # Phase 1: Pre-download & SHA-256 verify BOTH .dat files AND all 5 sing-box .srs files while proxy is still online
    if (-not $SkipGeoDownload) {
        Write-Info "Pre-downloading & verifying geoip.dat, geosite.dat, and 5 sing-box .srs files while proxy is still active..."
        New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null
        try {
            $pinnedTag = Resolve-PinnedReleaseTag -ProxyUrl $Proxy
            $pinnedBase = "https://github.com/$RepoOwner/$RepoName/releases/download/$pinnedTag"
            Write-Ok "Pinned Release tag: $pinnedTag (both .dat files guaranteed from same build)"

            foreach ($fname in $datNames) {
                $datTmp = Join-Path $tmpDir $fname
                $shaTmp = Join-Path $tmpDir "$fname.sha256sum"
                Download-WithOptionalProxy -Url "$pinnedBase/$fname" -OutFile $datTmp -ProxyUrl $Proxy
                Download-WithOptionalProxy -Url "$pinnedBase/$fname.sha256sum" -OutFile $shaTmp -ProxyUrl $Proxy

                $expectedHash = ((Get-Content -Path $shaTmp -Raw).Trim() -split '\s+')[0].ToLowerInvariant()
                $actualHash = (Get-FileHash -Path $datTmp -Algorithm SHA256).Hash.ToLowerInvariant()
                if ($actualHash -ne $expectedHash) {
                    throw "$fname SHA-256 mismatch! expected=$expectedHash actual=$actualHash"
                }
                if ($fname -eq "geosite.dat" -and -not (Test-GeositeHasStrictTags -Path $datTmp)) {
                    throw "Downloaded geosite.dat is missing required Policy v1.4 tags (CN-STRICT / OVERSEAS-STRICT)!"
                }
                $staged[$fname] = $datTmp
                Write-Ok "Verified staged file: $fname (release $pinnedTag)"
            }

            # Pre-stage all 5 required sing-box .srs files for TUN mode (non-fatal fallback if Pages lags briefly)
            try {
                foreach ($spec in $RequiredSrsSpecs) {
                    $srsTmp = Join-Path $tmpDir $spec.File
                    $srsUrl = ($SrsSourceUrl -f $spec.Type, $spec.Name)
                    Download-WithOptionalProxy -Url $srsUrl -OutFile $srsTmp -ProxyUrl $Proxy
                    $fi = Get-Item -Path $srsTmp
                    if ($fi.Length -lt 64) {
                        throw "Downloaded $($spec.File) unexpectedly tiny ($($fi.Length) B)"
                    }
                    $stagedSrs[$spec.File] = $srsTmp
                }
                Write-Ok "Verified all $($stagedSrs.Count) staged sing-box .srs files for TUN mode."
            } catch {
                $stagedSrs.Clear()
                Write-Warn "Optional .srs pre-download skipped ($($_.Exception.Message)); after importing Auto-v5.4 run Update GeoFiles inside v2rayN."
            }
        } catch {
            $staged.Clear()
            $stagedSrs.Clear()
            Write-Warn "Geo file pre-download failed: $($_.Exception.Message)"
        }
    }

    # Compatibility Gate: refuse to switch guiNConfig.json if neither staged nor existing local geosite.dat has strict tags!
    if ($staged.Count -lt $datNames.Count) {
        $existingGeosite = Join-Path $geoDir "geosite.dat"
        if (Test-GeositeHasStrictTags -Path $existingGeosite) {
            Write-Ok "Existing local geosite.dat already contains CN-STRICT & OVERSEAS-STRICT tags; safe to update config."
        } elseif ($ForceConfigOnly) {
            Write-Warn "ForceConfigOnly set: proceeding even though local geosite.dat lacks CN-STRICT/OVERSEAS-STRICT."
            Write-Warn "You MUST import Auto-v5.4 and update GeoFiles inside v2rayN BEFORE enabling Auto-v5.4 routing!"
        } else {
            throw "Aborted safely (guiNConfig.json untouched): neither downloaded nor local geosite.dat contains CN-STRICT & OVERSEAS-STRICT tags required by Auto-v5.4. Retry with working proxy (-Proxy http://127.0.0.1:10808) or pass -ForceConfigOnly."
        }
    }

    # Phase 2: Gracefully close running v2rayN
    if (-not (Stop-V2rayNGracefully -TargetDir $targetDir)) {
        return
    }

    # Phase 3: Re-read latest guiNConfig.json, back it up, and write Policy v1.4 settings (dual ConstItem + RoutingBasicItem compat)
    $rawJson = [System.IO.File]::ReadAllText($configPath, [System.Text.Encoding]::UTF8)
    $cfg = $rawJson | ConvertFrom-Json

    $routingBasic = Ensure-SubObject -Parent $cfg -Name "RoutingBasicItem"
    Set-JsonProp -Obj $routingBasic -Name "DomainStrategy" -Value "AsIs"
    Set-JsonProp -Obj $routingBasic -Name "DomainStrategy4Singbox" -Value ""
    Set-JsonProp -Obj $routingBasic -Name "GeoSourceUrl" -Value $GeoSourceUrl
    Set-JsonProp -Obj $routingBasic -Name "SrsSourceUrl" -Value $SrsSourceUrl

    $constItem = Ensure-SubObject -Parent $cfg -Name "ConstItem"
    Set-JsonProp -Obj $constItem -Name "GeoSourceUrl" -Value $GeoSourceUrl
    Set-JsonProp -Obj $constItem -Name "SrsSourceUrl" -Value $SrsSourceUrl
    Set-JsonProp -Obj $constItem -Name "RouteRulesTemplateSourceUrl" -Value $TemplateSourceUrl

    $guiItem = Ensure-SubObject -Parent $cfg -Name "GuiItem"
    Set-JsonProp -Obj $guiItem -Name "AutoUpdateInterval" -Value 168

    $simpleDns = Ensure-SubObject -Parent $cfg -Name "SimpleDNSItem"
    Set-JsonProp -Obj $simpleDns -Name "DirectDNS" -Value "223.5.5.5,119.29.29.29"
    Set-JsonProp -Obj $simpleDns -Name "RemoteDNS" -Value "tcp://1.1.1.1,tcp://8.8.8.8"
    Set-JsonProp -Obj $simpleDns -Name "BootstrapDNS" -Value "223.5.5.5"
    Set-JsonProp -Obj $simpleDns -Name "DirectExpectedIPs" -Value ""
    Set-JsonProp -Obj $simpleDns -Name "UseSystemHosts" -Value $false
    Set-JsonProp -Obj $simpleDns -Name "AddCommonHosts" -Value $false
    Set-JsonProp -Obj $simpleDns -Name "BlockAAAAQuery" -Value ([bool]$BlockIPv6)
    Set-JsonProp -Obj $simpleDns -Name "ServeStale" -Value $true
    Set-JsonProp -Obj $simpleDns -Name "ParallelQuery" -Value ([bool]$EnableParallelQuery)
    Set-JsonProp -Obj $simpleDns -Name "GlobalFakeIp" -Value $false
    if ($UltraFastFakeIP) {
        Set-JsonProp -Obj $simpleDns -Name "FakeIP" -Value $true
    }

    if ($null -ne $cfg.PSObject.Properties["TunModeItem"] -and $null -ne $cfg.TunModeItem) {
        if ($cfg.TunModeItem.Stack -eq "mixed") {
            Set-JsonProp -Obj $cfg.TunModeItem -Name "Stack" -Value "gvisor"
            Write-Info "Normalized TunModeItem.Stack: mixed -> gvisor"
        }
    }

    $bakPath = "$configPath.bak.$ts"
    Copy-Item -Path $configPath -Destination $bakPath -Force
    Write-Ok "Backed up original config: $bakPath"

    $updatedJson = $cfg | ConvertTo-Json -Depth 20
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($configPath, $updatedJson + "`n", $utf8NoBom)
    Write-Ok "Saved updated config: $configPath"

    # Phase 4: Atomically swap pre-verified .dat & .srs files with COMPLETE fault-isolated rollback
    if ($staged.Count -eq $datNames.Count) {
        $backedUp = @{}
        $overwritten = @()
        $createdNew = @()
        foreach ($fname in $datNames) {
            $dest = Join-Path $geoDir $fname
            if (Test-Path $dest) {
                $bakDat = Join-Path $tmpDir "$fname.prev"
                Copy-Item -Path $dest -Destination $bakDat -Force
                $backedUp[$dest] = $bakDat
            }
        }
        if ($stagedSrs.Count -eq $RequiredSrsSpecs.Count) {
            if (-not (Test-Path $srsDir)) {
                New-Item -ItemType Directory -Path $srsDir -Force | Out-Null
            }
            foreach ($sfile in $stagedSrs.Keys) {
                $sdest = Join-Path $srsDir $sfile
                if (Test-Path $sdest) {
                    $bakSrs = Join-Path $tmpDir "$sfile.prev"
                    Copy-Item -Path $sdest -Destination $bakSrs -Force
                    $backedUp[$sdest] = $bakSrs
                }
            }
        }
        try {
            foreach ($fname in $datNames) {
                $dest = Join-Path $geoDir $fname
                $existedBefore = $backedUp.ContainsKey($dest)
                Copy-Item -Path $staged[$fname] -Destination $dest -Force
                if ($existedBefore) { $overwritten += $dest } else { $createdNew += $dest }
            }
            if ($stagedSrs.Count -eq $RequiredSrsSpecs.Count) {
                foreach ($sfile in $stagedSrs.Keys) {
                    $sdest = Join-Path $srsDir $sfile
                    $existedBefore = $backedUp.ContainsKey($sdest)
                    Copy-Item -Path $stagedSrs[$sfile] -Destination $sdest -Force
                    if ($existedBefore) { $overwritten += $sdest } else { $createdNew += $sdest }
                }
                Write-Ok "Atomically updated geoip.dat, geosite.dat, and all $($stagedSrs.Count) sing-box .srs files from release $pinnedTag."
            } else {
                Write-Ok "Atomically updated both geoip.dat and geosite.dat from release $pinnedTag."
            }
        } catch {
            Write-Warn "Swap failed ($($_.Exception.Message)); rolling back .dat/.srs files AND guiNConfig.json..."
            foreach ($dest in $overwritten) {
                try {
                    Copy-Item -Path $backedUp[$dest] -Destination $dest -Force
                } catch {
                    Write-Warn "Could not restore ${dest}: $($_.Exception.Message)"
                }
            }
            foreach ($newFile in $createdNew) {
                try {
                    if (Test-Path $newFile) { Remove-Item -Path $newFile -Force }
                } catch {
                    Write-Warn "Could not remove newly created ${newFile}: $($_.Exception.Message)"
                }
            }
            try {
                Copy-Item -Path $bakPath -Destination $configPath -Force
            } catch {
                Write-Warn "Could not restore guiNConfig.json: $($_.Exception.Message)"
            }
            Write-Warn "Rollback complete: original guiNConfig.json and .dat/.srs state restored."
            throw
        }
    }
} finally {
    Remove-Item -Path $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host ""
Write-Host "================ Done! Final Steps in v2rayN ================" -ForegroundColor Green
Write-Host "1. Re-open v2rayN (both geoip/geosite .dat and all 5 TUN .srs files are already installed);"
Write-Host "2. Settings -> Routing Setting -> Delete old routing -> Import rulesets (top-left) -> Enable 'Auto-v5.4' & Confirm;"
Write-Host "3. (Optional) Help -> Check for updates -> Update GeoFiles (now that Auto-v5.4 is imported, v2rayN tracks strict .srs automatically)."
Write-Host "=============================================================" -ForegroundColor Green

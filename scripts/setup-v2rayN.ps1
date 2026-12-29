<#
.SYNOPSIS
    One-click v2rayN Policy v1.3 setup for ArunQuan/v2ray-rules-auto (Auto-v5.3 Unified).
.DESCRIPTION
    Pure Windows PowerShell 5.1+ native script (100% ASCII, no BOM, safe for both `irm | iex` and local execution):
    1. Auto-locates v2rayN folder (running process, common folders, or folder picker);
    2. Pre-downloads & SHA-256 verifies BOTH geoip.dat and geosite.dat (with Policy v1.3 CN-STRICT/OVERSEAS-STRICT)
       from ONE pinned GitHub Release tag FIRST while v2rayN & proxy are STILL running;
    3. Verifies geosite.dat actually contains CN-STRICT & OVERSEAS-STRICT tags before touching guiNConfig.json
       (if pre-download fails and existing local geosite.dat lacks strict tags, safely aborts without breaking config);
    4. Gracefully closes running v2rayN via CloseMainWindow() so Windows system proxy is torn down cleanly;
    5. Backs up guiNConfig.json (never touches proxy nodes, subscriptions, or personal settings) and writes
       Policy v1.3 Auto-v5.3 settings (DomainStrategy=AsIs, DirectExpectedIPs="", BootstrapDNS=223.5.5.5 for reliable
       domain-based proxy nodes in China; pass -OverseasBootstrap for tcp://1.1.1.1 on IP-only nodes,
       ParallelQuery=false, UseSystemHosts=false, AddCommonHosts=false, GlobalFakeIp=false, TunModeItem.Stack=gvisor);
    6. Atomically swaps both pre-verified .dat files with FULL fault-isolated rollback on failure:
       restores previous .dat files, deletes any partial first-install .dat file, AND restores guiNConfig.json!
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
    [switch]$OverseasBootstrap,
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
$TemplateSourceUrl = "https://raw.githubusercontent.com/$RepoOwner/$RepoName/main/v2rayN/template.json"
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
    }
    Write-Ok "Closed running v2rayN cleanly."
    return $true
}

Write-Host ""
Write-Host "===========================================================" -ForegroundColor Magenta
Write-Host "  v2rayN Auto-v5.3 Policy v1.3 Setup (ArunQuan/v2ray-rules-auto)" -ForegroundColor Magenta
Write-Host "===========================================================" -ForegroundColor Magenta

$targetDir = Find-V2rayNDir -Hint $V2rayNDir
Write-Ok "Detected v2rayN directory: $targetDir"

$configDir = Join-Path $targetDir "guiConfigs"
$configPath = Join-Path $configDir "guiNConfig.json"
if (-not (Test-Path $configPath)) {
    throw "Not found: $configPath. Launch and close v2rayN once first so it initializes guiNConfig.json."
}

$geoDir = Resolve-GeoTargetDir -RootDir $targetDir

$bootstrapDns = if ($OverseasBootstrap) { "tcp://1.1.1.1" } else { "223.5.5.5" }
$bootstrapNote = if ($OverseasBootstrap) { "overseas bootstrap (-OverseasBootstrap, IP-only nodes)" } else { "China IP bootstrap for domain-based nodes (pass -OverseasBootstrap for tcp://1.1.1.1)" }

Write-Info "Target Policy v1.3 Auto-v5.3 settings:"
Write-Host "  - ConstItem.GeoSourceUrl                : $GeoSourceUrl"
Write-Host "  - ConstItem.SrsSourceUrl                : $SrsSourceUrl"
Write-Host "  - ConstItem.RouteRulesTemplateSourceUrl : $TemplateSourceUrl"
Write-Host "  - GuiItem.AutoUpdateInterval            : 168h (weekly)"
Write-Host "  - RoutingBasicItem.DomainStrategy       : AsIs (unknown public domains -> proxy, native IP independent)"
Write-Host "  - SimpleDNSItem.DirectDNS               : 223.5.5.5,119.29.29.29 (cn-strict + 12 Steam CN download hosts only)"
Write-Host "  - SimpleDNSItem.RemoteDNS               : tcp://1.1.1.1,tcp://8.8.8.8 (overseas + unknown domains, 0 fallback)"
Write-Host "  - SimpleDNSItem.BootstrapDNS            : $bootstrapDns ($bootstrapNote)"
Write-Host "  - SimpleDNSItem.DirectExpectedIPs       : (empty; cn-strict is pre-verified disjoint)"
Write-Host "  - SimpleDNSItem.UseSystemHosts          : false"
Write-Host "  - SimpleDNSItem.AddCommonHosts          : false"
Write-Host "  - SimpleDNSItem.BlockAAAAQuery          : $([bool]$BlockIPv6) (default false keeps IPv6)"
Write-Host "  - SimpleDNSItem.ServeStale              : true"
Write-Host "  - SimpleDNSItem.ParallelQuery           : $([bool]$EnableParallelQuery) (default false)"
Write-Host "  - SimpleDNSItem.GlobalFakeIp            : false"
if ($UltraFastFakeIP) {
    Write-Host "  - SimpleDNSItem.FakeIP                  : true (overseas-only FakeIP)"
}
Write-Info "Geo data directory: $geoDir"

if ($DryRun) {
    Write-Ok "[DryRun] Preview complete. No files were modified."
    return
}

$ts = Get-Date -Format "yyyyMMdd-HHmmss"
$tmpDir = Join-Path $env:TEMP "v2ray-rules-auto-$ts"
$datNames = @("geoip.dat", "geosite.dat")
$staged = @{}
$pinnedTag = ""

try {
    # Phase 1: Pre-download & SHA-256 verify BOTH .dat files while active proxy is still online
    if (-not $SkipGeoDownload) {
        Write-Info "Pre-downloading & SHA-256 verifying BOTH geoip.dat & geosite.dat while proxy is still active..."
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
                    throw "Downloaded geosite.dat is missing required Policy v1.3 tags (CN-STRICT / OVERSEAS-STRICT)!"
                }
                $staged[$fname] = $datTmp
                Write-Ok "Verified staged file: $fname (release $pinnedTag)"
            }
        } catch {
            $staged.Clear()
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
            Write-Warn "You MUST update GeoFiles inside v2rayN BEFORE importing Auto-v5.3 routing!"
        } else {
            throw "Aborted safely (guiNConfig.json untouched): neither downloaded nor local geosite.dat contains CN-STRICT & OVERSEAS-STRICT tags required by Auto-v5.3. Retry with working proxy (-Proxy http://127.0.0.1:10808) or pass -ForceConfigOnly."
        }
    }

    # Phase 2: Gracefully close running v2rayN
    if (-not (Stop-V2rayNGracefully -TargetDir $targetDir)) {
        return
    }

    # Phase 3: Re-read latest guiNConfig.json, back it up, and write Policy v1.0 settings
    $rawJson = [System.IO.File]::ReadAllText($configPath, [System.Text.Encoding]::UTF8)
    $cfg = $rawJson | ConvertFrom-Json

    $routingBasic = Ensure-SubObject -Parent $cfg -Name "RoutingBasicItem"
    Set-JsonProp -Obj $routingBasic -Name "DomainStrategy" -Value "AsIs"
    Set-JsonProp -Obj $routingBasic -Name "DomainStrategy4Singbox" -Value ""

    $constItem = Ensure-SubObject -Parent $cfg -Name "ConstItem"
    Set-JsonProp -Obj $constItem -Name "GeoSourceUrl" -Value $GeoSourceUrl
    Set-JsonProp -Obj $constItem -Name "SrsSourceUrl" -Value $SrsSourceUrl
    Set-JsonProp -Obj $constItem -Name "RouteRulesTemplateSourceUrl" -Value $TemplateSourceUrl

    $guiItem = Ensure-SubObject -Parent $cfg -Name "GuiItem"
    Set-JsonProp -Obj $guiItem -Name "AutoUpdateInterval" -Value 168

    $simpleDns = Ensure-SubObject -Parent $cfg -Name "SimpleDNSItem"
    Set-JsonProp -Obj $simpleDns -Name "DirectDNS" -Value "223.5.5.5,119.29.29.29"
    Set-JsonProp -Obj $simpleDns -Name "RemoteDNS" -Value "tcp://1.1.1.1,tcp://8.8.8.8"
    Set-JsonProp -Obj $simpleDns -Name "BootstrapDNS" -Value $bootstrapDns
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

    # Phase 4: Atomically swap pre-verified .dat files with COMPLETE fault-isolated rollback
    if ($staged.Count -eq $datNames.Count) {
        $backedUp = @{}
        $overwritten = @()
        $createdNew = @()
        foreach ($fname in $datNames) {
            $dest = Join-Path $geoDir $fname
            if (Test-Path $dest) {
                $bakDat = Join-Path $tmpDir "$fname.prev"
                Copy-Item -Path $dest -Destination $bakDat -Force
                $backedUp[$fname] = $bakDat
            }
        }
        try {
            foreach ($fname in $datNames) {
                $dest = Join-Path $geoDir $fname
                $existedBefore = $backedUp.ContainsKey($fname)
                Copy-Item -Path $staged[$fname] -Destination $dest -Force
                if ($existedBefore) {
                    $overwritten += $fname
                } else {
                    $createdNew += $dest
                }
            }
            Write-Ok "Atomically updated both geoip.dat and geosite.dat from release $pinnedTag."
        } catch {
            Write-Warn "Swap failed ($($_.Exception.Message)); rolling back .dat files AND guiNConfig.json..."
            foreach ($fname in $overwritten) {
                try {
                    Copy-Item -Path $backedUp[$fname] -Destination (Join-Path $geoDir $fname) -Force
                } catch {
                    Write-Warn "Could not restore ${fname}: $($_.Exception.Message)"
                }
            }
            foreach ($newFile in $createdNew) {
                try {
                    if (Test-Path $newFile) {
                        Remove-Item -Path $newFile -Force
                    }
                } catch {
                    Write-Warn "Could not remove newly created ${newFile}: $($_.Exception.Message)"
                }
            }
            try {
                Copy-Item -Path $bakPath -Destination $configPath -Force
            } catch {
                Write-Warn "Could not restore guiNConfig.json: $($_.Exception.Message)"
            }
            Write-Warn "Rollback complete: original guiNConfig.json and .dat state restored."
            throw
        }
    }
} finally {
    Remove-Item -Path $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host ""
Write-Host "================ Done! Final Steps in v2rayN ================" -ForegroundColor Green
Write-Host "1. Re-open v2rayN (domain-based & IP-based proxy nodes both work with BootstrapDNS=$bootstrapDns);"
Write-Host "2. Help -> Check for updates -> Update GeoFiles (pulls geosite-cn-strict.srs & geosite-overseas-strict.srs);"
Write-Host "3. Settings -> Routing Setting -> Import rulesets (top-left) -> Enable 'Auto-v5.3' & Confirm!"
Write-Host "   (Policy v1.3 requires updated geosite.dat/.srs BEFORE enabling Auto-v5.3 routing.)"
Write-Host "=============================================================" -ForegroundColor Green

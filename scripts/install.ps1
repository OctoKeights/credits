## ============================================================================================== ##
##                          ..::-----::..                                                         ##
##                    ..::--=============--::..                     CREDITS (XCR)                 ##
##              ..::--=========================--::..               ----------------------------- ##
##        ..::--=====================================--::..         PEOPLE * PROGRESS * SECURITY  ##
##  ..::--==================-------------==================--::..                                 ##
## :==================-------------------------==================:  INTEGRITY                     ##
## :==============---------------------------------==============:  INNOVATION                    ##
## :==========-----------------------------------------==========:  OPPORTUNITY FOR ALL           ##
## :=========--------###---------------------###--------=========:                                ##
## :=========-------#####-------------------#####-------=========:  SPDX-License-Identifier:      ##
## :=========--------#####-----------------#####--------=========:  Apache-2.0                    ##
## :=================#####=================#####=================:  Copyright (c) 2026 Credits    ##
## :---------======###############################======---------:                                ##
## :---------======###############################======---------:  ----------------------------- ##
## :---------=======+++++#####+++++++++#####+++++=======---------:  nllv jpap lqxn dwdn uhlr xbci ##
## :---------=============#####=======#####=============---------:  rbcv sxal cupc inxn zczz wjjy ##
##  :---------========#########################========---------:   zlpn jdzq tmkj ggpe rxjt bwoe ##
##  :---------=========#######################=========---------:   lnlk qsyw sbyw jrpd verh sjhs ##
##  :----------=============######+######=============----------:   xgdo xgfu                     ##
##   :----------=============###########=============----------:    ----------------------------- ##
##    :----------=============#########=============----------:                                   ##
##     :-----------============#######============-----------:       VALORES * CONNEXIO * AUCTIO  ##
##      :-----------============#####============-----------:                                     ##
##        :-----------===========###===========-----------:                                       ##
##         :------------==========#==========------------:                                        ##
##           :-------------===============-------------:                                          ##
##             ::---------------=====---------------::                                            ##
##                ::-------------------------------::                                             ##
##                   ::-------------------------::                                                ##
##                       :::---------------:::                                                    ##
##                            :::::::::::                                                         ##
## ============================================================================================== ##

# Credits (∀ / XCR) — Zero-Dependency Binary Installer (Windows x86_64)
# Usage: take the copy of this script from a release tag, read it, then run it (README.md):
#   Invoke-WebRequest -UseBasicParsing https://raw.githubusercontent.com/xcr-org/xcr-core/<tag>/scripts/install.ps1 -OutFile install.ps1
#   $env:XCR_VERSION = "<tag>"; powershell -ExecutionPolicy Bypass -File .\install.ps1
#
# Installs xcr-node and xcr-cli from an updated version of xcr-core: the newest updated version on a channel
# ($env:XCR_CHANNEL, default testnet), or the updated version named in $env:XCR_VERSION (a tag).
#
# What it checks. Each updated version has a signed archive manifest (XCR_ARCHIVES_V1): every archive's
# name and SHA-256, the tag and the channel, approved with the authentication key and the release key.
# The newest updated version on a channel is the manifest on the
# `release-channels` branch, so this script never asks GitHub which updated version is "latest". The
# manifest is checked by xcr-release-verify.exe, a small program this script downloads and checks
# against the SHA-256 pinned below, with the authentication key and the release key pinned below. A manifest or archive
# that fails is refused and nothing is installed.
#
# Until the release key is pinned there is no authorisation key to check. For a testnet
# updated version the script then says so and checks the archive only against the .sha256 file published
# next to it, which catches a damaged download but not a forged updated version. A Mainnet updated version
# ($env:XCR_CHANNEL = "mainnet", or a tag without "testnet" in it, the rule release.yml uses) is
# never installed that way: without the authentication key and the release key the script stops with exit code 1.
#
# Settings: $env:XCR_VERSION (a tag), $env:XCR_CHANNEL (testnet or mainnet), $env:XCR_INSTALL_DIR.
# For tests: $env:XCR_RELEASE_URL, a directory URL holding the release files and its
# credits-archives.manifest, and $env:XCR_VERIFIER_URL, the verifier's URL. Neither can make an
# unsigned archive pass: the verifier is checked against its pinned SHA-256 either way.
$ErrorActionPreference = "Stop"

$Repo       = "xcr-org/xcr-core"
$Tag        = if ($env:XCR_VERSION) { $env:XCR_VERSION } else { "" }
$Channel    = if ($env:XCR_CHANNEL) { $env:XCR_CHANNEL } else { "testnet" }
$InstallDir = if ($env:XCR_INSTALL_DIR) { $env:XCR_INSTALL_DIR } else { Join-Path $HOME ".credits\bin" }
$Target     = "windows-x86_64"

# The release authority (crates/xcr-release/src/release_authority.rs; a test keeps these equal).
$ReleaseClassicalKey = "595bf972fe2a4284ec08efe0715245a8d94ad00857c6e0cb352937ba4508cff9"
$ReleaseAuthorityKey = "040000000000000000000000000000000000000000000000000000000000000000"
# xcr-release-verify.exe: the release it is downloaded from and its SHA-256
# (docs/RELEASE_AND_OPERATIONS.md, "Signed release archives").
$VerifierTag    = ""
$VerifierSha256 = ""

# A tag, channel or file name is letters, digits, '.', '_' and '-' only.
function Test-Plain([string]$Name) { return $Name -cmatch '^[A-Za-z0-9_][A-Za-z0-9._-]*$' }
if (-not (Test-Plain $Channel)) { throw "XCR_CHANNEL '$Channel' is not a channel name" }
if ($Tag -and -not (Test-Plain $Tag)) { throw "XCR_VERSION '$Tag' is not a tag" }

function Get-Url([string]$Url, [string]$OutFile) {
    if ($Url.StartsWith("file://")) {
        Copy-Item -Force ([Uri]$Url).LocalPath $OutFile
    } else {
        Invoke-WebRequest -UseBasicParsing -Uri $Url -OutFile $OutFile
    }
}
function Get-Sha256([string]$Path) { return (Get-FileHash -Algorithm SHA256 -Path $Path).Hash.ToLowerInvariant() }
function Get-ReleaseBase([string]$ReleaseTag) {
    if ($env:XCR_RELEASE_URL) { return $env:XCR_RELEASE_URL }
    return "https://github.com/$Repo/releases/download/$ReleaseTag"
}
function Get-ManifestUrl {
    if ($env:XCR_RELEASE_URL) { return "$($env:XCR_RELEASE_URL)/credits-archives.manifest" }
    if ($Tag) { return "https://github.com/$Repo/releases/download/$Tag/credits-archives.manifest" }
    return "https://raw.githubusercontent.com/$Repo/release-channels/$Channel.manifest"
}

$Pinned = ($ReleaseAuthorityKey.Substring(2) -match '[^0]')

$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("xcr_install_" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $TmpDir | Out-Null

try {
    if ($Pinned) {
        if (-not $VerifierTag -or -not $VerifierSha256) {
            throw "This installer pins the authentication key and the release key but not the xcr-release-verify program, so it can't check an updated version. Nothing was installed. Use the install.ps1 of a later tag (https://github.com/$Repo/releases)."
        }
        $Verifier = Join-Path $TmpDir "xcr-release-verify.exe"
        Write-Host "==> Downloading the release verifier (xcr-release-verify, $VerifierTag)..."
        $VerifierUrl = if ($env:XCR_VERIFIER_URL) { $env:XCR_VERIFIER_URL } else { "https://github.com/$Repo/releases/download/$VerifierTag/xcr-release-verify-$Target.exe" }
        Get-Url $VerifierUrl $Verifier
        if ((Get-Sha256 $Verifier) -ne $VerifierSha256) {
            throw "The downloaded xcr-release-verify.exe doesn't match the SHA-256 pinned in this installer; nothing was installed."
        }

        $Manifest = Join-Path $TmpDir "manifest"
        Write-Host "==> Downloading the signed archive manifest..."
        Get-Url (Get-ManifestUrl) $Manifest
        # Checked with the tag asked for, or else the channel asked for.
        $Expect = if ($Tag) { @("--tag", $Tag) } else { @("--channel", $Channel) }
        $Keys = @("--pubkey", $ReleaseClassicalKey, "--authority", $ReleaseAuthorityKey)
        $Listing = & $Verifier $Manifest --target $Target @Expect @Keys
        if ($LASTEXITCODE -ne 0) { throw "The archive manifest was refused (see above); nothing was installed." }
        $ResolvedTag = ($Listing | Where-Object { $_ -like "tag=*" } | Select-Object -First 1).Substring(4)
        $Archive     = ($Listing | Where-Object { $_ -like "file=*" } | Select-Object -First 1).Substring(5)
        if (-not (Test-Plain $ResolvedTag) -or -not (Test-Plain $Archive)) { throw "Unexpected verifier output." }

        $ArchivePath = Join-Path $TmpDir $Archive
        Write-Host "==> Downloading $Archive..."
        Get-Url "$(Get-ReleaseBase $ResolvedTag)/$Archive" $ArchivePath
        # A Mainnet updated version must be signed by a k-of-n release policy, never a single key.
        $Mainnet = if ($Channel -eq "mainnet" -or $ResolvedTag -notlike "*testnet*") { @("--mainnet") } else { @() }
        & $Verifier $Manifest --target $Target @Expect --archive $ArchivePath @Mainnet @Keys | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "$Archive doesn't match the signed manifest; nothing was installed." }
        Write-Host "==> Verified: the authentication key and the release key match."
    } else {
        # Mainnet fails closed: no pinned key means no verified signature, so nothing is installed.
        function Stop-UnsignedMainnet([string]$What) {
            # Like every refusal here, a terminating error: exit code 1 under -File.
            throw "$What is a Mainnet updated version, and Mainnet installs one only when the authentication key and the release key both match. This installer doesn't pin the release key yet, so it can't check one. Nothing was installed. Use the install.ps1 of a later tag, or build from source."
        }
        if ($Channel -eq "mainnet") { Stop-UnsignedMainnet "Channel mainnet" }
        if ($Tag -and $Tag -notlike "*testnet*") { Stop-UnsignedMainnet "Updated version $Tag" }
        Write-Warning "The Credits release key is not pinned yet, so this installer can't check an updated version. The archive is checked only against the SHA-256 file published next to it: that catches a damaged download, not a forged updated version. Testnet only: a Mainnet updated version is refused until the key is pinned."
        $ResolvedTag = $Tag
        if (-not $ResolvedTag) {
            try {
                $Manifest = Join-Path $TmpDir "manifest"
                Get-Url (Get-ManifestUrl) $Manifest
                $Line = Get-Content $Manifest | Where-Object { $_ -like "tag=*" } | Select-Object -First 1
                if ($Line) { $ResolvedTag = $Line.Substring(4) }
            } catch {}
        }
        if (-not $ResolvedTag) {
            # GitHub's "latest" skips pre-releases, which every testnet release is: ask for the
            # newest release of any kind instead.
            try {
                $Newest = Invoke-RestMethod -UseBasicParsing -Uri "https://api.github.com/repos/$Repo/releases?per_page=1"
                if ($Newest -and $Newest[0].tag_name) { $ResolvedTag = $Newest[0].tag_name }
            } catch {}
        }
        if (-not (Test-Plain $ResolvedTag)) { throw "Couldn't find an updated version to install; set XCR_VERSION to a tag." }
        if ($ResolvedTag -notlike "*testnet*") { Stop-UnsignedMainnet "Release $ResolvedTag" }
        $Archive     = "credits-$ResolvedTag-$Target.tar.gz"
        $ArchivePath = Join-Path $TmpDir $Archive
        $ShaPath     = Join-Path $TmpDir "$Archive.sha256"
        $BaseUrl     = Get-ReleaseBase $ResolvedTag
        Write-Host "==> Downloading $Archive and its SHA-256 checksum (updated version $ResolvedTag)..."
        Get-Url "$BaseUrl/$Archive" $ArchivePath
        Get-Url "$BaseUrl/$Archive.sha256" $ShaPath
        $ExpectedSha = ((Get-Content -Raw $ShaPath).Trim() -split '\s+')[0].ToLowerInvariant()
        $ActualSha   = Get-Sha256 $ArchivePath
        if ($ExpectedSha -ne $ActualSha) {
            throw "$Archive doesn't match its published SHA-256 checksum (expected $ExpectedSha, got $ActualSha); nothing was installed."
        }
        Write-Host "==> SHA-256 checksum matches (not a signature): $ActualSha"
    }
    $Stage = $Archive -replace '\.tar\.gz$', ''

    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    & tar.exe -xzf $ArchivePath -C $TmpDir
    if (-not (Test-Path (Join-Path (Join-Path $TmpDir $Stage) "xcr-node.exe"))) {
        throw "$Archive has no $Stage\xcr-node.exe; nothing was installed."
    }
    foreach ($bin in @("xcr-node.exe", "xcr-cli.exe")) {
        $SrcBin = Join-Path (Join-Path $TmpDir $Stage) $bin
        if (Test-Path $SrcBin) {
            Copy-Item -Force $SrcBin (Join-Path $InstallDir $bin)
        }
    }

    $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
    if (-not (($UserPath -split ';') -contains $InstallDir)) {
        [Environment]::SetEnvironmentVariable("Path", "$UserPath;$InstallDir", "User")
        $env:Path = "$env:Path;$InstallDir"
    }

    Write-Host ""
    Write-Host "=========================================================================="
    Write-Host "  Credits (∀ / XCR) $ResolvedTag installed to $InstallDir"
    Write-Host "=========================================================================="
    Write-Host "  1. Check an updated version's manifest yourself, offline:"
    Write-Host "     xcr-cli release-verify --manifest credits-archives.manifest"
    Write-Host ""
    Write-Host "  2. Join the Live Global Public Testnet (solo PoNC rewards every 60s):"
    Write-Host "     xcr-node peer --testnet --bind 0.0.0.0:9501 --data-dir .\my-testnet-node"
    Write-Host ""
    Write-Host "  3. Pre-join the 2027-01-01T00:00:00Z Mainnet Live Standby Mesh:"
    Write-Host "     xcr-node peer --mainnet --bind 0.0.0.0:9500 --data-dir .\my-mainnet-node"
    Write-Host "=========================================================================="
} finally {
    Remove-Item -Recurse -Force $TmpDir -ErrorAction SilentlyContinue
}

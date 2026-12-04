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
# Usage: irm https://raw.githubusercontent.com/xcr-org/xcr-core/main/scripts/install.ps1 | iex
#
# Installs xcr-node and xcr-cli from a GitHub release: the latest, or the one named in
# $env:XCR_VERSION (a release tag). The archive is checked against the SHA-256 file published in
# the same release. That catches a damaged download. It is not a signature: whoever can change
# the release can change both files.
$ErrorActionPreference = "Stop"

$Repo       = "xcr-org/xcr-core"
$Tag        = if ($env:XCR_VERSION) { $env:XCR_VERSION } else { "latest" }
$InstallDir = if ($env:XCR_INSTALL_DIR) { $env:XCR_INSTALL_DIR } else { Join-Path $HOME ".credits\bin" }

if ($Tag -eq "latest") {
    $BaseUrl     = "https://github.com/$Repo/releases/latest/download"
    $ResolvedTag = "latest"
    try {
        $LatestMeta = Invoke-RestMethod -UseBasicParsing -Uri "https://api.github.com/repos/$Repo/releases/latest"
        if ($LatestMeta.tag_name) {
            $ResolvedTag = $LatestMeta.tag_name
        }
    } catch {}
} else {
    $ResolvedTag = $Tag
    $BaseUrl     = "https://github.com/$Repo/releases/download/$Tag"
}

$Stage   = "credits-$ResolvedTag-windows-x86_64"
$Archive = "$Stage.tar.gz"

$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("xcr_install_" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $TmpDir | Out-Null

try {
    $ArchivePath = Join-Path $TmpDir $Archive
    $ShaPath     = Join-Path $TmpDir "$Archive.sha256"

    Write-Host "==> Downloading $Archive and SHA-256 checksum from GitHub Releases..."
    Invoke-WebRequest -UseBasicParsing -Uri "$BaseUrl/$Archive" -OutFile $ArchivePath
    Invoke-WebRequest -UseBasicParsing -Uri "$BaseUrl/$Archive.sha256" -OutFile $ShaPath

    $ExpectedSha = ((Get-Content -Raw $ShaPath).Trim() -split '\s+')[0].ToLowerInvariant()
    $ActualSha   = (Get-FileHash -Algorithm SHA256 -Path $ArchivePath).Hash.ToLowerInvariant()
    if ($ExpectedSha -ne $ActualSha) {
        throw "SHA-256 verification failed! Expected $ExpectedSha, got $ActualSha"
    }
    Write-Host "==> Verified SHA-256: $ActualSha"

    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    & tar.exe -xzf $ArchivePath -C $TmpDir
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
    Write-Host "  1. Verify release manifest signatures offline:"
    Write-Host "     xcr-cli release-verify --manifest desktop-update.manifest"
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

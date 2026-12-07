param(
    [string] $OutDir = (Join-Path $PSScriptRoot "..\target\ttd-runtime"),
    [ValidateSet("x64", "x86", "arm64")]
    [string] $Arch = "x64",
    [string] $MsixBundle = ""
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

$resolvedOutDir = Resolve-Path -Path $OutDir -ErrorAction SilentlyContinue
if ($null -eq $resolvedOutDir) {
    New-Item -ItemType Directory -Path $OutDir | Out-Null
    $resolvedOutDir = Resolve-Path -Path $OutDir
}

$tempDir = Join-Path $resolvedOutDir "TempTtdReplay"
if (Test-Path $tempDir) {
    Remove-Item $tempDir -Recurse -Force
}
New-Item -ItemType Directory -Path $tempDir | Out-Null

$bundleZip = Join-Path $tempDir "ttd.zip"
$replayFiles = @("TTDReplay.dll", "TTDReplayCPU.dll")

# Expand-Archive is avoided because Windows PowerShell can load a newer
# Microsoft.PowerShell.Archive module from pwsh's PSModulePath that calls an
# ExtractToDirectory overload missing from .NET Framework.
Add-Type -AssemblyName System.IO.Compression.FileSystem
function Expand-ZipFile([string] $Path, [string] $DestinationPath) {
    [System.IO.Compression.ZipFile]::ExtractToDirectory($Path, $DestinationPath)
}

try {
    if ($MsixBundle -eq "") {
        Write-Host "Downloading TTD appinstaller metadata from https://aka.ms/ttd/download"
        $appInstaller = Join-Path $tempDir "ttd.appinstaller"
        Invoke-WebRequest "https://aka.ms/ttd/download" -OutFile $appInstaller
        $bundleUri = ([xml](Get-Content $appInstaller)).AppInstaller.MainBundle.Uri
        Write-Host "Downloading TTD bundle from $bundleUri"
        Invoke-WebRequest $bundleUri -OutFile $bundleZip
    }
    else {
        Copy-Item $MsixBundle -Destination $bundleZip
    }

    $bundleDir = Join-Path $tempDir "bundle"
    Expand-ZipFile -Path $bundleZip -DestinationPath $bundleDir

    $msixName = "TTD-$Arch.msix"
    $msixPath = Join-Path $bundleDir $msixName
    if (!(Test-Path $msixPath)) {
        $fallback = Get-ChildItem -Path $bundleDir -Filter "*$Arch*.msix" -Recurse -File | Select-Object -First 1
        if ($null -ne $fallback) {
            $msixPath = $fallback.FullName
            $msixName = $fallback.Name
        }
        else {
            throw "Could not find $msixName inside the downloaded bundle."
        }
    }

    $msixZip = Join-Path $tempDir "TTD-$Arch.zip"
    Copy-Item $msixPath $msixZip

    $expandedMsix = Join-Path $tempDir "expanded"
    Expand-ZipFile -Path $msixZip -DestinationPath $expandedMsix

    foreach ($fileName in $replayFiles) {
        $source = Get-ChildItem -Path $expandedMsix -Filter $fileName -Recurse -File | Select-Object -First 1
        if ($null -eq $source) {
            throw "Could not find $fileName in $msixName."
        }
        Copy-Item $source.FullName -Destination (Join-Path $resolvedOutDir $fileName) -Force
    }

    Write-Host "TTD replay runtime copied to $resolvedOutDir"
}
finally {
    if (Test-Path $tempDir) {
        Remove-Item $tempDir -Recurse -Force
    }
}

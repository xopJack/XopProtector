# Build an unsigned macOS desktop distribution from Windows or PowerShell Core.
# Prefer scripts/release-desktop-mac.sh on a real Mac (especially for jlink).
#
#   dist/XopProtector.app/
#   dist/XopProtector-<ver>-<rid>.zip
#
# Notes:
# - dotnet can cross-publish -r osx-arm64 from Windows (downloads RID packs).
# - jlink on Windows cannot produce a macOS JRE — jlink is skipped unless
#   run on Darwin. Use -SkipJlink explicitly or finish jlink on macOS / Actions.
# - Compress-Archive may strip Unix +x on XopProtector / java. Prefer
#   scripts/release-desktop-mac.sh on macOS (ditto/zip) for shippable .app zips.
#
# Examples:
#   powershell -ExecutionPolicy Bypass -File scripts\release-desktop-mac.ps1
#   powershell -ExecutionPolicy Bypass -File scripts\release-desktop-mac.ps1 -SkipNativeShell -SkipJlink
#   powershell -ExecutionPolicy Bypass -File scripts\release-desktop-mac.ps1 -Runtime osx-x64

param(
    [switch]$SkipNativeShell,
    [switch]$SkipJlink,
    [string]$Configuration = "Release",
    [string]$Runtime = "osx-arm64"
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

if ($Runtime -notin @("osx-arm64", "osx-x64")) {
    throw "Unsupported -Runtime '$Runtime' (use osx-arm64 or osx-x64)"
}

$csproj = Join-Path $Root "desktop\Protector.Mac\Protector.Mac.csproj"
$verMatch = Select-String -Path $csproj -Pattern "<Version>([^<]+)</Version>" | Select-Object -First 1
$Version = if ($verMatch) { $verMatch.Matches[0].Groups[1].Value } else { "0.0.0" }

$DistApp = Join-Path $Root "dist\XopProtector.app"
$MacOsDir = Join-Path $DistApp "Contents\MacOS"
$Engine = Join-Path $MacOsDir "engine"
$RuntimeDir = Join-Path $Engine "runtime"
$ZipOut = Join-Path $Root "dist\XopProtector-$Version-$Runtime.zip"
$PublishOut = Join-Path $Root "desktop\Protector.Mac\bin\publish\$Runtime"
$PlistSrc = Join-Path $Root "desktop\Protector.Mac\Packaging\Info.plist"

$gradleCmd = if (Test-Path (Join-Path $Root "gradlew.bat")) { ".\gradlew.bat" } else { ".\gradlew" }

Write-Host "==> :packer:jar"
& $gradleCmd :packer:jar
if ($LASTEXITCODE -ne 0) { throw "packer jar failed" }

$jar = Get-ChildItem (Join-Path $Root "packer\build\libs\protector-packer-*.jar") |
    Sort-Object LastWriteTime -Descending |
    Select-Object -First 1
if ($null -eq $jar) { throw "protector-packer-*.jar not found" }
Write-Host "    $($jar.FullName)"

$shellSrc = Join-Path $Root "executable\shell-files"
if (-not $SkipNativeShell) {
    Write-Host "==> exportShellFiles"
    & $gradleCmd exportShellFiles
    if ($LASTEXITCODE -ne 0) { throw "exportShellFiles failed" }
}
if (!(Test-Path (Join-Path $shellSrc "dex\classes.dex"))) {
    throw "Missing shell-files at $shellSrc (run exportShellFiles or pass -SkipNativeShell)"
}

Write-Host "==> dotnet publish ($Configuration / $Runtime)"
dotnet publish $csproj -c $Configuration -r $Runtime --self-contained true `
    -p:PublishSingleFile=false `
    -o $PublishOut
if ($LASTEXITCODE -ne 0) { throw "dotnet publish failed" }

Write-Host "==> assemble $DistApp"
if (Test-Path $DistApp) { Remove-Item $DistApp -Recurse -Force }
New-Item -ItemType Directory -Path $MacOsDir -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $DistApp "Contents\Resources") -Force | Out-Null
Copy-Item (Join-Path $PublishOut "*") $MacOsDir -Recurse -Force

$appHost = Join-Path $MacOsDir "XopProtector"
$altHost = Join-Path $MacOsDir "Protector.Mac"
if ((Test-Path $altHost) -and -not (Test-Path $appHost)) {
    Rename-Item $altHost "XopProtector"
}

New-Item -ItemType Directory -Path $Engine -Force | Out-Null
Copy-Item $jar.FullName (Join-Path $Engine "protector-packer.jar") -Force
$shellDest = Join-Path $Engine "shell-files"
if (Test-Path $shellDest) { Remove-Item $shellDest -Recurse -Force }
Copy-Item $shellSrc $shellDest -Recurse -Force

if (Test-Path $PlistSrc) {
    $plist = (Get-Content $PlistSrc -Raw) -replace "APP_VERSION", $Version
    Set-Content -Path (Join-Path $DistApp "Contents\Info.plist") -Value $plist -Encoding UTF8
} else {
    Write-Host "WARN: Info.plist template missing"
}

$isDarwin = $IsMacOS -or ($env:OS -eq $null -and (uname 2>$null) -eq "Darwin")
if (-not $SkipJlink) {
    if (-not $isDarwin) {
        Write-Host "WARN: jlink skipped on non-macOS host (cannot emit osx JRE here)."
        Write-Host "      Bundle JRE later on macOS / Actions, or ship with -SkipJlink and require system Java."
    } else {
        $javaHome = $env:JAVA_HOME
        if ([string]::IsNullOrWhiteSpace($javaHome) -and (Test-Path "/usr/libexec/java_home")) {
            $javaHome = & /usr/libexec/java_home
        }
        if ([string]::IsNullOrWhiteSpace($javaHome)) {
            $javaCmd = Get-Command java -ErrorAction SilentlyContinue
            if ($null -eq $javaCmd) { throw "JAVA_HOME not set and java not on PATH" }
            $javaHome = Split-Path (Split-Path $javaCmd.Source -Parent) -Parent
        }
        $jlink = Join-Path $javaHome "bin/jlink"
        if (!(Test-Path $jlink)) { throw "jlink not found: $jlink" }

        Write-Host "==> jlink runtime -> $RuntimeDir"
        if (Test-Path $RuntimeDir) { Remove-Item $RuntimeDir -Recurse -Force }
        $modules = "java.base,java.logging,java.xml,java.desktop,java.management,java.naming,java.security.jgss,java.sql,jdk.crypto.ec,jdk.unsupported,jdk.zipfs"
        & $jlink `
            --add-modules $modules `
            --strip-debug `
            --no-header-files `
            --no-man-pages `
            --compress=2 `
            --output $RuntimeDir
        if ($LASTEXITCODE -ne 0) { throw "jlink failed" }
    }
} else {
    Write-Host "==> SkipJlink: release will require JAVA_HOME / PATH java at runtime"
}

Write-Host "==> zip $ZipOut"
$distDir = Join-Path $Root "dist"
New-Item -ItemType Directory -Path $distDir -Force | Out-Null
if (Test-Path $ZipOut) { Remove-Item $ZipOut -Force }

# Prefer Compress-Archive; structure: XopProtector.app at zip root
$stage = Join-Path $distDir "_zipstage"
if (Test-Path $stage) { Remove-Item $stage -Recurse -Force }
New-Item -ItemType Directory -Path $stage -Force | Out-Null
Copy-Item $DistApp (Join-Path $stage "XopProtector.app") -Recurse -Force
Compress-Archive -Path (Join-Path $stage "XopProtector.app") -DestinationPath $ZipOut -Force
Remove-Item $stage -Recurse -Force

Write-Host ""
Write-Host "Done (unsigned macOS build):"
Write-Host "  $DistApp"
Write-Host "  $ZipOut"
Write-Host "  Contents/MacOS/XopProtector + engine/"
if (Test-Path $RuntimeDir) { Write-Host "  engine/runtime/ (jlink)" }
Write-Host ""
Write-Host "Gatekeeper (unsigned): right-click Open, or: xattr -cr XopProtector.app"

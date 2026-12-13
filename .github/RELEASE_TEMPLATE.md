<!--
  Copy this body into the GitHub "Release" description when tagging.
  Replace placeholders: VERSION, DATE, and attach artifacts as needed.
-->

## XopProtector v{{VERSION}}

**Date:** {{YYYY-MM-DD}}

Apache-2.0 Android APK protector (packer CLI + native shell + Windows / macOS desktop).

### Highlights

- …
- …

### Artifacts (optional)

| File | Notes |
|------|--------|
| `XopProtector-Setup-{{VERSION}}.exe` | Windows installer (Inno) |
| `XopProtector-{{VERSION}}-win-x64.zip` | Portable folder (`dist/XopProtector`) |
| `XopProtector-{{VERSION}}-osx-arm64.zip` | Unsigned macOS `.app` (Actions: `release-mac.yml`) |
| `protector-packer-{{VERSION}}.jar` | CLI packer only (needs JDK + shell-files) |

> macOS builds are **unsigned** (no Apple Developer ID). First open: right-click → Open, or `xattr -cr XopProtector.app`.

> Do **not** attach customer APKs, keystores, or internal logs.

### Build from source

```bat
gradlew.bat :packer:jar
gradlew.bat exportShellFiles
powershell -ExecutionPolicy Bypass -File scripts\release-desktop.ps1 -SkipInstaller
```

macOS (on a Mac, with jlink):

```bash
./scripts/release-desktop-mac.sh
```

Or use Actions workflow **Release macOS desktop** (`.github/workflows/release-mac.yml`).

See [README.md](../README.md#快速开始) / [README.en.md](../README.en.md#quick-start) ·
[macOS desktop](../README.en.md#macos-desktop-xoprotector).

### Compatibility

| Item | Support |
|------|---------|
| Host | Windows 10+ / macOS 12+ (desktop); JDK 17+ (packer) |
| Device ABI | `armeabi-v7a`, `arm64-v8a` (shell); packer may keep more ABIs from input |
| minSdk | 24 |

### Security

Report vulnerabilities privately — see [SECURITY.md](../SECURITY.md).
Do not file public issues for bypass PoCs.

### Checksums

```
SHA256  {{hash}}  XopProtector-Setup-{{VERSION}}.exe
SHA256  {{hash}}  XopProtector-{{VERSION}}-win-x64.zip
SHA256  {{hash}}  XopProtector-{{VERSION}}-osx-arm64.zip
```

### Full changelog

See [CHANGELOG.md](../CHANGELOG.md).

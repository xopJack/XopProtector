# Contributing

Thanks for contributing to Protector. Please read this before opening a PR.

## Prerequisites

| Tool | Purpose |
|------|---------|
| JDK 17+ | Packer jar and Gradle Android builds |
| Android SDK + NDK | `:native`, `:demo`, `exportShellFiles` |
| .NET SDK 7+ | Desktop UI (`Protector.Desktop` WPF, `Protector.Mac` Avalonia) |
| Inno Setup 6 (optional) | Windows installer |

Edit root `local.properties` (`sdk.dir`) for your machine, or export `ANDROID_HOME` / `ANDROID_SDK_ROOT`. Optional UniMP host builds also need `unimp.sdk.libs` in `local.properties`.

Native shell depends on vendored `native/src/main/cpp/external/bhook` (bytehook). Keep that tree in the repo when cloning/pushing.

## Build

From the repository root:

```bat
gradlew.bat :packer:jar
gradlew.bat exportShellFiles
gradlew.bat :demo:assembleRelease
```

Desktop (dev) — shared logic is `desktop/Protector.Core`:

```bat
cd desktop
dotnet run --project Protector.Desktop
dotnet run --project Protector.Mac
```

Mac release zip (unsigned): `scripts/release-desktop-mac.sh` or
`scripts/release-desktop-mac.ps1`. CI: `.github/workflows/release-mac.yml`.

Protected demo smoke (requires `ANDROID_HOME` or `ANDROID_SDK_ROOT`):

```bat
powershell -ExecutionPolicy Bypass -File scripts\release-demo.ps1 -SkipInstall
```

## Pull requests

1. Keep changes focused; prefer small PRs over large mixed refactors.
2. Match existing code style in the module you touch.
3. Do not commit secrets, keystores, customer APKs, or machine-local paths.
4. If you change user-visible **Windows** desktop strings, update both
   `desktop/Protector.Desktop/Resources/Strings.resx` (English default) and
   `Strings.zh-CN.resx`. Mac UI strings live in `desktop/Protector.Mac/Services/Loc.cs`.
5. Prefer putting packer/engine glue in `Protector.Core` so Windows and macOS stay in sync.
6. Describe *why* the change is needed in the PR description.

## License

By contributing, you agree that your contributions are licensed under the
Apache License 2.0 (see `LICENSE`).

using System.Globalization;
using Protector.Core;

namespace Protector.Mac.Services;

/// <summary>Lightweight en / zh-CN strings for the Mac UI (independent of WPF .resx).</summary>
public static class Loc
{
    public const string System = "system";
    public const string English = "en";
    public const string ChineseSimplified = "zh-CN";

    public static string Preference { get; private set; } = System;

    public static event Action? LanguageChanged;

    /// <summary>
    /// Prefer Preference over ambient thread culture so Task.Run / thread-pool
    /// (e.g. keytool probe) still returns the UI language.
    /// </summary>
    private static bool Zh =>
        Preference switch
        {
            ChineseSimplified => true,
            English => false,
            _ => CultureInfo.InstalledUICulture.TwoLetterISOLanguageName
                .Equals("zh", StringComparison.OrdinalIgnoreCase)
        };

    public static void Initialize()
    {
        Preference = Normalize(AppSettings.Load().Language);
        ApplyCulture(Preference);
    }

    public static void SetPreference(string preference)
    {
        Preference = Normalize(preference);
        AppSettings.Update(d => d.Language = Preference);
        ApplyCulture(Preference);
        LanguageChanged?.Invoke();
    }

    public static string Normalize(string? pref) =>
        pref switch
        {
            English => English,
            ChineseSimplified => ChineseSimplified,
            _ => System
        };

    private static void ApplyCulture(string pref)
    {
        var name = pref switch
        {
            English => "en",
            ChineseSimplified => "zh-CN",
            _ => CultureInfo.InstalledUICulture.Name
        };
        try
        {
            var ci = CultureInfo.GetCultureInfo(name);
            CultureInfo.CurrentUICulture = ci;
            CultureInfo.CurrentCulture = ci;
            CultureInfo.DefaultThreadCurrentUICulture = ci;
            CultureInfo.DefaultThreadCurrentCulture = ci;
        }
        catch
        {
            // keep process defaults
        }
    }

    private static string T(string en, string zh) => Zh ? zh : en;

    public static string ProductName => "XopProtector";
    public static string NavHarden => T("App protection", "应用加固");
    public static string NavHistory => T("History", "历史记录");
    public static string NavReports => T("Reports", "安全报告");
    public static string NavSettings => T("Settings", "设置");
    public static string NavContact => T("Contact us", "联系我们");
    public static string EngineReady => T("Engine ready · Local engine", "引擎就绪 · 本地引擎");
    public static string EngineNotFound => T("Engine not found", "未找到引擎");
    public static string EngineMissingDetail => T(
        "Cannot locate the packer engine. Set PROTECTOR_ENGINE_HOME, place engine/ next to the app, or build :packer:jar and exportShellFiles in the repo.",
        "找不到加固引擎。请设置 PROTECTOR_ENGINE_HOME，或在应用旁放置 engine/，或在仓库中编译 :packer:jar 并 exportShellFiles。");
    public static string SelectApk => T("Select APK…", "选择 APK…");
    public static string ClearApk => T("Clear", "清除");
    public static string DropHint => T("Drop an APK here, or click to browse", "拖入 APK，或点击选择");
    public static string DropZoneSub => T("Max 2 GB · .apk", "最大 2 GB · .apk");
    public static string Profile => T("Profile", "加固策略");
    public static string ProtectSo => T("SO library protect", "SO 库保护");
    public static string SoMode => T("SO mode", "SO 模式");
    public static string SoBudget => T("SO size budget", "SO 体积预算");
    public static string SoBudgetDefault => T("Default (engine)", "默认（引擎）");
    public static string PaymentAutoVmp => T("Payment auto True-VMP", "支付 SDK 自动 True-VMP");
    public static string IndustryAutoVmp => T("Industry auto True-VMP", "行业敏感自动 True-VMP");
    public static string SignNone => T("No signing", "不签名");
    public static string SignCustom => T("Custom signing", "自定义签名");
    public static string Keystore => T("Keystore", "密钥库");
    public static string Alias => T("Alias", "别名");
    public static string StorePass => T("Store password", "库密码");
    public static string KeyPass => T("Key password (optional)", "密钥密码（可选）");
    public static string Output => T("Output path", "输出路径");
    public static string Channel => T("Channel id (needs signing)", "渠道号（需签名）");
    public static string Advanced => T("Advanced", "高级选项");
    public static string Hollow => T("Hollow prefixes", "抽空前缀");
    public static string Vmp1 => T("VMP1 prefixes", "VMP1 前缀");
    public static string TrueVmp => T("True-VMP prefixes", "True-VMP 前缀");
    public static string Protect => T("Protect", "开始加固");
    public static string Cancel => T("Cancel", "取消");
    public static string OpenFolder => T("Reveal in Finder", "在文件夹中显示");
    public static string Reset => T("Protect again", "再次加固");
    public static string Browse => T("Browse…", "浏览…");
    public static string Log => T("Log", "日志");
    public static string Theme => T("Theme", "主题");
    public static string Language => T("Language", "语言");
    public static string Dark => T("Dark", "深色");
    public static string Light => T("Light", "浅色");
    public static string LangSystem => T("Follow system", "跟随系统");
    public static string About => T("About", "关于");
    public static string RestartHint => T(
        "Language applied. Other pages refresh immediately.",
        "语言已应用，各页面会立即刷新。");
    public static string ClearHistory => T("Clear history", "清空历史");
    public static string NoHistory => T("No history yet.", "暂无历史记录。");
    public static string NoReports => T("No successful jobs yet.", "暂无成功加固记录。");
    public static string ContactBody => T(
        "WeChat / support: see project README. Hotfix: https://hotfix.yqsh168.cn/",
        "微信 / 支持见项目 README。热更新：https://hotfix.yqsh168.cn/");
    public static string NeedApk => T("Select an APK first.", "请先选择 APK。");
    public static string NeedOutput => T("Set an output path.", "请设置输出路径。");
    public static string NeedSign => T("Fill keystore, alias, and store password.", "请填写密钥库、别名和库密码。");
    public static string ChannelNeedSign => T("Channel requires custom signing.", "渠道号需要开启自定义签名。");
    public static string Running => T("Protecting…", "加固中…");
    public static string Done => T("Protected APK ready", "加固完成");
    public static string Failed => T("Failed", "失败");
    public static string Cancelled => T("Cancelled", "已取消");
    public static string Ok => T("OK", "确定");
    public static string UnhandledError => T(
        "Unexpected error ({0}):\n{1}",
        "未处理异常（{0}）：\n{1}");
    public static string KsFileMissing => T("Keystore file not found.", "未找到密钥库文件。");
    public static string KsPassEmpty => T("Store password is empty.", "库密码为空。");
    public static string KsNoKeytool => T("keytool not found next to bundled java.", "在捆绑 java 旁未找到 keytool。");
    public static string KsStartFailed => T("Failed to start keytool.", "无法启动 keytool。");
    public static string KsBadPassword => T("Incorrect keystore password.", "密钥库密码不正确。");
    public static string KsOpenFailed => T("Cannot open keystore.", "无法打开密钥库。");
    public static string KsAliasMissing => T(
        "Alias '{0}' not found. Available: {1}",
        "别名 '{0}' 不存在。可用：{1}");
    public static string KsTimeout => T("keytool timed out.", "keytool 超时。");
    public static string InstallTest => T("Install & launch", "安装并启动");
    public static string Installing => T("Installing…", "安装中…");
    public static string RefreshDevices => T("Refresh devices", "刷新设备");
    public static string NoDevice => T("No device selected.", "未选择设备。");
    public static string ApkMissing => T("APK missing: {0}", "APK 不存在：{0}");
    public static string AdbMissing => T("adb not found. Install Android platform-tools or set ANDROID_HOME.", "未找到 adb。请安装 platform-tools 或设置 ANDROID_HOME。");
    public static string InstallOk => T("Installed and launched on {0}.", "已在 {0} 安装并启动。");
    public static string InstallOkNoLaunch => T("Installed on {0}, but launch failed:\n{1}", "已在 {0} 安装，但启动失败：\n{1}");
    public static string InstallFail => T("Install failed:\n{0}", "安装失败：\n{0}");
    public static string MetaOn => T("On", "开");
    public static string MetaOff => T("Off", "关");

    // Reports
    public static string ReportExcellent => T("Excellent", "优秀");
    public static string ReportGood => T("Good", "良好");
    public static string ReportImprove => T("Needs work", "待加强");
    public static string ReportSizeSummary => T(
        "In {0:F2} MB → Out {1:F2} MB (Δ {2:+0.00;-0.00} MB / {3:+0.0;-0.0}%)",
        "输入 {0:F2} MB → 输出 {1:F2} MB（Δ {2:+0.00;-0.00} MB / {3:+0.0;-0.0}%）");
    public static string ReportCatCode => T("Code protection", "代码保护");
    public static string ReportDexProtect => T("DEX protect", "DEX 保护");
    public static string ReportDexProtectDetail => T(
        "Shell DEX extraction / protection applied",
        "已应用壳 DEX 抽离 / 保护");
    public static string ReportProfileCheck => T("Profile", "策略");
    public static string ReportProfileDetail => T("Current profile: {0}", "当前策略：{0}");
    public static string ReportSoOnDetail => T("Business SO .text encryption enabled (mode {0})", "已启用业务 SO .text 加密（模式 {0}）");
    public static string ReportSoOffDetail => T("SO protect disabled; native risk is higher", "未开启 SO 保护，原生风险较高");
    public static string ReportShellInject => T("Shell asset inject", "壳资源注入");
    public static string ReportShellInjectDetail => T(
        "Runtime shell files written to the output APK",
        "运行时壳文件已写入输出 APK");
    public static string ReportCatSign => T("Signing and output", "签名与产物");
    public static string ReportCustomSign => T("Custom signing", "自定义签名");
    public static string ReportCustomSignDetail => T("Signed with a custom keystore", "已使用自定义密钥库签名");
    public static string ReportAppSign => T("App signing", "应用签名");
    public static string ReportAppSignWarn => T("Not signed after protect; sign before install/release", "加固后未签名；安装/发布前请先签名");
    public static string ReportOutputArtifact => T("Output artifact", "输出产物");
    public static string ReportNoOutputPath => T("No output path", "无输出路径");
    public static string ReportDuration => T("Duration", "耗时");
    public static string ReportCatVolume => T("Size and SO decisions", "体积与 SO 决策");
    public static string ReportSizeReportMissing => T("size_report.json not found; showing job summary only", "未找到 size_report.json，仅显示任务摘要");
    public static string ReportPkgSize => T("Package size", "包体积");
    public static string ReportPkgSizeChange => T("Package size change", "包体积变化");
    public static string ReportPkgSizeChangeDetail => T("{0:F2} MB → {1:F2} MB (Δ {2:+0.00;-0.00} MB)", "{0:F2} MB → {1:F2} MB（Δ {2:+0.00;-0.00} MB）");
    public static string ReportSoEncrypt => T("SO encryption", "SO 加密");
    public static string ReportSoEncryptedCount => T("Encrypted {0} SO(s)", "已加密 {0} 个 SO");
    public static string ReportSoEncryptEmpty => T("SO protect on but no encrypted entries", "已开 SO 保护但无加密条目");
    public static string ReportSoEncryptOff => T("size_report shows SO protect off", "size_report 显示 SO 保护关闭");
    public static string ReportBudget => T("Size budget", "体积预算");
    public static string ReportBudgetHit => T("Budget truncate; some SOs skipped", "触发预算截断，部分 SO 被跳过");
    public static string ReportBudgetOk => T("Budget truncate not triggered", "未触发预算截断");
    public static string ReportPolicySkip => T("Policy skip", "策略跳过");
    public static string ReportPolicySkipDetail => T("{0} SO(s) skipped by policy", "{0} 个 SO 因策略跳过");
    public static string ReportRelocSkip => T("Reloc skip", "重定位跳过");
    public static string ReportRelocSkipDetail => T("{0} SO(s) skipped due to reloc", "{0} 个 SO 因重定位跳过");
    public static string ReportBudgetSkip => T("Budget skip", "预算跳过");
    public static string ReportBudgetSkipDetail => T("{0} SO(s) skipped by budget", "{0} 个 SO 因预算跳过");
    public static string ReportAutoVmp => T("Auto True-VMP", "自动 True-VMP");
    public static string ReportAutoVmpDetail => T("Payment={0}, Industry={1}", "支付={0}，行业={1}");
    public static string ReportAutoVmpOffDetail => T("Payment and Industry auto True-VMP both off", "支付与行业自动 True-VMP 均关闭");
}

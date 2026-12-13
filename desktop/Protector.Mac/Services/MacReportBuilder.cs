using System.Text.Json;
using Protector.Core;

namespace Protector.Mac.Services;

/// <summary>Security-report VM for Mac UI (mirrors Desktop ReportBuilder scoring).</summary>
public static class MacReportBuilder
{
    public static IReadOnlyList<HistoryRecord> SuccessfulJobs() =>
        HistoryStore.Load().Where(r => r.Status == "done").ToList();

    public static MacReportDetail Build(HistoryRecord job)
    {
        var sizePath = ResolveSizeReportPath(job);
        SizeReportData? size = null;
        if (!string.IsNullOrEmpty(sizePath) && File.Exists(sizePath))
        {
            try { size = ParseSizeReport(File.ReadAllText(sizePath)); }
            catch { /* ignore */ }
        }

        var checks = BuildChecks(job, size);
        var pass = checks.SelectMany(c => c.Items).Count(i => i.Status == "pass");
        var warn = checks.SelectMany(c => c.Items).Count(i => i.Status == "warn");
        var fail = checks.SelectMany(c => c.Items).Count(i => i.Status == "fail");
        var score = ComputeScore(job, size, fail);

        return new MacReportDetail
        {
            Id = job.Id,
            AppName = string.IsNullOrEmpty(job.InputName) ? Path.GetFileName(job.InputPath) : job.InputName,
            Date = string.IsNullOrEmpty(job.FinishedAt) ? job.StartedAt : job.FinishedAt,
            Score = score,
            ScoreLabel = score >= 90 ? Loc.ReportExcellent
                : score >= 75 ? Loc.ReportGood
                : Loc.ReportImprove,
            PassCount = pass,
            WarnCount = warn,
            FailCount = fail,
            InputSize = HistoryStore.FormatBytes(job.InputBytes),
            OutputSize = HistoryStore.FormatBytes(job.OutputBytes),
            Duration = HistoryStore.FormatDuration(job.DurationMs),
            Profile = job.Profile,
            ProtectSo = job.ProtectSo,
            ProtectSoMode = job.ProtectSoMode,
            Signed = job.Signed,
            OutputPath = job.OutputPath,
            SizeReportPath = sizePath,
            SizeSummary = size == null
                ? null
                : string.Format(Loc.ReportSizeSummary, size.InputMb, size.OutputMb, size.DeltaMb, size.DeltaPct),
            Categories = checks
        };
    }

    public static string? ResolveSizeReportPath(HistoryRecord job)
    {
        if (!string.IsNullOrWhiteSpace(job.SizeReport) && File.Exists(job.SizeReport))
            return job.SizeReport;
        if (string.IsNullOrWhiteSpace(job.OutputPath)) return null;
        var outDir = Path.GetDirectoryName(job.OutputPath) ?? "";
        var baseName = Path.GetFileNameWithoutExtension(job.OutputPath) + "-size_report.json";
        var inLog = Path.Combine(outDir, "Log", baseName);
        if (File.Exists(inLog)) return inLog;
        var beside = Path.Combine(outDir, baseName);
        return File.Exists(beside) ? beside : job.SizeReport;
    }

    private static int ComputeScore(HistoryRecord job, SizeReportData? size, int fail)
    {
        var score = 80;
        score += job.Profile switch
        {
            "max" => 10,
            "aggressive" => 8,
            "industry" => 7,
            "balanced" => 5,
            "perf" => 3,
            _ => 3
        };
        if (job.ProtectSo) score += 8;
        else score -= 5;
        if (job.PaymentAutoVmp) score += 2;
        if (job.IndustryAutoVmp) score += 3;
        if (job.DetectProxy) score += 2;
        if (!string.IsNullOrWhiteSpace(job.Channel)) score += 1;
        if (job.Signed) score += 5;
        if (size != null)
        {
            if (size.EncryptedCount > 0) score += 3;
            else if (job.ProtectSo) score -= 2;
            if (size.BudgetTruncated) score -= 2;
            var skipped = size.SkippedBudget + size.SkippedReloc;
            if (skipped > 0)
                score -= Math.Min(5, (skipped + 4) / 5);
        }
        score -= fail * 6;
        return Math.Clamp(score, 0, 100);
    }

    private static List<MacReportCategory> BuildChecks(HistoryRecord job, SizeReportData? size)
    {
        var code = new MacReportCategory
        {
            Title = Loc.ReportCatCode,
            Items =
            {
                new MacReportCheck(Loc.ReportDexProtect, "pass", Loc.ReportDexProtectDetail),
                new MacReportCheck(Loc.ReportProfileCheck, "pass",
                    string.Format(Loc.ReportProfileDetail, job.Profile)),
                job.ProtectSo
                    ? new MacReportCheck(Loc.ProtectSo, "pass",
                        string.Format(Loc.ReportSoOnDetail, job.ProtectSoMode))
                    : new MacReportCheck(Loc.ProtectSo, "warn", Loc.ReportSoOffDetail),
                new MacReportCheck(Loc.ReportShellInject, "pass", Loc.ReportShellInjectDetail),
                job.PaymentAutoVmp || job.IndustryAutoVmp
                    ? new MacReportCheck(Loc.ReportAutoVmp, "pass",
                        string.Format(Loc.ReportAutoVmpDetail,
                            job.PaymentAutoVmp ? Loc.MetaOn : Loc.MetaOff,
                            job.IndustryAutoVmp ? Loc.MetaOn : Loc.MetaOff))
                    : new MacReportCheck(Loc.ReportAutoVmp, "warn", Loc.ReportAutoVmpOffDetail),
            }
        };

        var runtime = new MacReportCategory
        {
            Title = Loc.ReportCatSign,
            Items =
            {
                job.Signed
                    ? new MacReportCheck(Loc.ReportCustomSign, "pass", Loc.ReportCustomSignDetail)
                    : new MacReportCheck(Loc.ReportAppSign, "warn", Loc.ReportAppSignWarn),
                new MacReportCheck(Loc.ReportOutputArtifact,
                    !string.IsNullOrEmpty(job.OutputPath) && File.Exists(job.OutputPath) ? "pass" : "fail",
                    string.IsNullOrEmpty(job.OutputPath) ? Loc.ReportNoOutputPath : job.OutputPath),
                new MacReportCheck(Loc.ReportDuration, "pass", HistoryStore.FormatDuration(job.DurationMs)),
            }
        };

        var volume = new MacReportCategory { Title = Loc.ReportCatVolume };
        if (size == null)
        {
            volume.Items.Add(new MacReportCheck("size_report", "warn", Loc.ReportSizeReportMissing));
            volume.Items.Add(new MacReportCheck(Loc.ReportPkgSize, "pass",
                $"{HistoryStore.FormatBytes(job.InputBytes)} → {HistoryStore.FormatBytes(job.OutputBytes)}"));
        }
        else
        {
            volume.Items.Add(new MacReportCheck(Loc.ReportPkgSizeChange, "pass",
                string.Format(Loc.ReportPkgSizeChangeDetail, size.InputMb, size.OutputMb, size.DeltaMb)));
            volume.Items.Add(size.ProtectSo
                ? new MacReportCheck(Loc.ReportSoEncrypt, size.EncryptedCount > 0 ? "pass" : "warn",
                    size.EncryptedCount > 0
                        ? string.Format(Loc.ReportSoEncryptedCount, size.EncryptedCount)
                        : Loc.ReportSoEncryptEmpty)
                : new MacReportCheck(Loc.ReportSoEncrypt, "warn", Loc.ReportSoEncryptOff));
            volume.Items.Add(size.BudgetTruncated
                ? new MacReportCheck(Loc.ReportBudget, "warn", Loc.ReportBudgetHit)
                : new MacReportCheck(Loc.ReportBudget, "pass", Loc.ReportBudgetOk));
            if (size.SkippedPolicy > 0)
                volume.Items.Add(new MacReportCheck(Loc.ReportPolicySkip, "pass",
                    string.Format(Loc.ReportPolicySkipDetail, size.SkippedPolicy)));
            if (size.SkippedReloc > 0)
                volume.Items.Add(new MacReportCheck(Loc.ReportRelocSkip, "pass",
                    string.Format(Loc.ReportRelocSkipDetail, size.SkippedReloc)));
            if (size.SkippedBudget > 0)
                volume.Items.Add(new MacReportCheck(Loc.ReportBudgetSkip, "pass",
                    string.Format(Loc.ReportBudgetSkipDetail, size.SkippedBudget)));
        }

        return new List<MacReportCategory> { code, runtime, volume };
    }

    private static SizeReportData ParseSizeReport(string json)
    {
        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;
        return new SizeReportData
        {
            InputMb = GetDouble(root, "input_mb"),
            OutputMb = GetDouble(root, "output_mb"),
            DeltaMb = GetDouble(root, "delta_mb"),
            DeltaPct = GetDouble(root, "delta_pct"),
            ProtectSo = root.TryGetProperty("protect_so", out var ps) && ps.ValueKind == JsonValueKind.True,
            BudgetTruncated = root.TryGetProperty("budget_truncated", out var bt) && bt.ValueKind == JsonValueKind.True,
            EncryptedCount = CountArray(root, "so_encrypted"),
            SkippedBudget = CountArray(root, "so_skipped_budget"),
            SkippedPolicy = CountArray(root, "so_skipped_policy"),
            SkippedReloc = CountArray(root, "so_skipped_reloc"),
        };
    }

    private static double GetDouble(JsonElement root, string name) =>
        root.TryGetProperty(name, out var el) && el.TryGetDouble(out var d) ? d : 0;

    private static int CountArray(JsonElement root, string name) =>
        root.TryGetProperty(name, out var el) && el.ValueKind == JsonValueKind.Array ? el.GetArrayLength() : 0;

    private sealed class SizeReportData
    {
        public double InputMb { get; set; }
        public double OutputMb { get; set; }
        public double DeltaMb { get; set; }
        public double DeltaPct { get; set; }
        public bool ProtectSo { get; set; }
        public bool BudgetTruncated { get; set; }
        public int EncryptedCount { get; set; }
        public int SkippedBudget { get; set; }
        public int SkippedPolicy { get; set; }
        public int SkippedReloc { get; set; }
    }
}

public sealed class MacReportDetail
{
    public string Id { get; set; } = "";
    public string AppName { get; set; } = "";
    public string Date { get; set; } = "";
    public int Score { get; set; }
    public string ScoreLabel { get; set; } = "";
    public int PassCount { get; set; }
    public int WarnCount { get; set; }
    public int FailCount { get; set; }
    public string InputSize { get; set; } = "";
    public string OutputSize { get; set; } = "";
    public string Duration { get; set; } = "";
    public string Profile { get; set; } = "";
    public bool ProtectSo { get; set; }
    public string ProtectSoMode { get; set; } = "";
    public bool Signed { get; set; }
    public string OutputPath { get; set; } = "";
    public string? SizeReportPath { get; set; }
    public string? SizeSummary { get; set; }
    public List<MacReportCategory> Categories { get; set; } = new();
}

public sealed class MacReportCategory
{
    public string Title { get; set; } = "";
    public List<MacReportCheck> Items { get; set; } = new();
}

public sealed class MacReportCheck
{
    public MacReportCheck(string name, string status, string detail)
    {
        Name = name;
        Status = status;
        Detail = detail;
    }

    public string Name { get; set; }
    public string Status { get; set; }
    public string Detail { get; set; }
}

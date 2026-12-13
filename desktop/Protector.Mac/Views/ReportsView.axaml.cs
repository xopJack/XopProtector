using System.Text;
using Avalonia.Controls;
using Protector.Core;
using Protector.Mac.Services;

namespace Protector.Mac.Views;

public partial class ReportsView : UserControl
{
    private List<(HistoryRecord Job, MacReportDetail Detail)> _reports = new();

    public ReportsView()
    {
        InitializeComponent();
        ApplyLabels();
        HistoryStore.Changed += () => Avalonia.Threading.Dispatcher.UIThread.Post(Reload);
        Loc.LanguageChanged += () => Avalonia.Threading.Dispatcher.UIThread.Post(() =>
        {
            ApplyLabels();
            Reload();
        });
    }

    public void RefreshLabels() => ApplyLabels();

    private void ApplyLabels()
    {
        TitleText.Text = Loc.NavReports;
        EmptyText.Text = Loc.NoReports;
    }

    public void Reload()
    {
        ApplyLabels();
        var jobs = MacReportBuilder.SuccessfulJobs();
        _reports = jobs.Select(j => (j, MacReportBuilder.Build(j))).ToList();
        List.ItemsSource = _reports.Select(r =>
            $"{r.Detail.Score} · {r.Detail.AppName}  ·  {r.Detail.Date}").ToList();
        EmptyText.IsVisible = _reports.Count == 0;
        DetailText.Text = "";
    }

    private void List_SelectionChanged(object? sender, SelectionChangedEventArgs e)
    {
        if (List.SelectedIndex < 0 || List.SelectedIndex >= _reports.Count)
        {
            DetailText.Text = "";
            return;
        }

        var d = _reports[List.SelectedIndex].Detail;
        var sb = new StringBuilder();
        sb.AppendLine($"{d.AppName}  ·  {d.Date}");
        sb.AppendLine($"Score: {d.Score} ({d.ScoreLabel})  pass={d.PassCount} warn={d.WarnCount} fail={d.FailCount}");
        sb.AppendLine($"Size: {d.InputSize} → {d.OutputSize}  ·  {d.Duration}");
        sb.AppendLine($"Profile: {d.Profile}  SO={d.ProtectSo}/{d.ProtectSoMode}  Signed={d.Signed}");
        if (!string.IsNullOrEmpty(d.SizeSummary))
            sb.AppendLine(d.SizeSummary);
        sb.AppendLine($"Output: {d.OutputPath}");
        sb.AppendLine();
        foreach (var cat in d.Categories)
        {
            sb.AppendLine($"## {cat.Title}");
            foreach (var item in cat.Items)
                sb.AppendLine($"  [{item.Status}] {item.Name}: {item.Detail}");
            sb.AppendLine();
        }
        DetailText.Text = sb.ToString();
    }
}

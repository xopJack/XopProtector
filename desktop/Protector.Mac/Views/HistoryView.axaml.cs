using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Protector.Core;
using Protector.Mac.Platform;
using Protector.Mac.Services;

namespace Protector.Mac.Views;

public partial class HistoryView : UserControl
{
    public HistoryView()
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
        TitleText.Text = Loc.NavHistory;
        ClearBtn.Content = Loc.ClearHistory;
        EmptyText.Text = Loc.NoHistory;
    }

    public void Reload()
    {
        ApplyLabels();
        var rows = HistoryStore.Load()
            .Select(r =>
                $"{r.Status.ToUpperInvariant()}  {r.InputName}  ·  {r.FinishedAt}  ·  {HistoryStore.FormatDuration(r.DurationMs)}\n{r.OutputPath}")
            .ToList();
        List.ItemsSource = rows;
        EmptyText.IsVisible = rows.Count == 0;
        List.IsVisible = rows.Count > 0;
    }

    private void Clear_Click(object? sender, RoutedEventArgs e) => HistoryStore.Clear();

    private void List_DoubleTapped(object? sender, TappedEventArgs e)
    {
        if (List.SelectedIndex < 0) return;
        var all = HistoryStore.Load();
        if (List.SelectedIndex >= all.Count) return;
        var path = all[List.SelectedIndex].OutputPath;
        if (!string.IsNullOrEmpty(path))
            ShellReveal.Reveal(path);
    }
}

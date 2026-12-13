using Avalonia.Controls;
using Avalonia.Interactivity;
using Protector.Core;
using Protector.Mac.Platform;
using Protector.Mac.Services;

namespace Protector.Mac;

public partial class MainWindow : Window
{
    private EnginePaths? _paths;

    public MainWindow()
    {
        // Loc.Initialize() runs in App before this window is constructed.
        InitializeComponent();
        ApplyNavLabels();
        TryBindEngine();
        ShowPage("harden");
        Loc.LanguageChanged += () => Avalonia.Threading.Dispatcher.UIThread.Post(OnLanguageChanged);
    }

    private void OnLanguageChanged()
    {
        ApplyNavLabels();
        PageHarden.RefreshLabels();
        PageHistory.RefreshLabels();
        PageReports.RefreshLabels();
        PageSettings.RefreshLabels();
        PageContact.RefreshLabels();
        // Re-bind status strings if engine already resolved
        if (_paths != null)
            EngineStatusText.Text = Loc.EngineReady;
        else if (!string.IsNullOrEmpty(EngineVerText.Text))
            EngineStatusText.Text = Loc.EngineNotFound;
    }

    private void ApplyNavLabels()
    {
        NavHarden.Content = Loc.NavHarden;
        NavHistory.Content = Loc.NavHistory;
        NavReports.Content = Loc.NavReports;
        NavSettings.Content = Loc.NavSettings;
        NavContact.Content = Loc.NavContact;
        Title = Loc.ProductName;
    }

    private void TryBindEngine()
    {
        try
        {
            _paths = EnginePaths.Resolve();
            EngineStatusText.Text = Loc.EngineReady;
            EngineVerText.Text = Path.GetFileName(_paths.PackerJar);
            PageHarden.BindEngine(_paths);
            PageSettings.BindEngine(_paths);
        }
        catch (Exception ex)
        {
            _paths = null;
            EngineStatusText.Text = Loc.EngineNotFound;
            EngineVerText.Text = ex.Message;
        }
    }

    private void Nav_Click(object? sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: string tag })
            ShowPage(tag);
    }

    private void Hotfix_Click(object? sender, RoutedEventArgs e) =>
        ShellReveal.OpenUrl("https://hotfix.yqsh168.cn/?from=protector");

    private void ShowPage(string tag)
    {
        PageHarden.IsVisible = tag == "harden";
        PageHistory.IsVisible = tag == "history";
        PageReports.IsVisible = tag == "reports";
        PageSettings.IsVisible = tag == "settings";
        PageContact.IsVisible = tag == "contact";

        if (tag == "history") PageHistory.Reload();
        if (tag == "reports") PageReports.Reload();
    }
}

using System.Diagnostics;
using System.Reflection;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using Protector.Desktop.Pages;
using Protector.Desktop.Resources;

namespace Protector.Desktop;

public partial class MainWindow : Window
{
    private readonly HardenPage _harden = new();
    private readonly HistoryPage _history = new();
    private readonly ReportsPage _reports = new();
    private readonly SettingsPage _settings = new();
    private readonly ContactPage _contact = new();
    private string _nav = "harden";

    public MainWindow()
    {
        InitializeComponent();
        ApplyInitialWindowSize();
        MountPages();
        ShowPage(_nav);
        SetNavStyles();
        SidebarEngineVer.Text = ResolveAppVersion();
        Loaded += (_, _) =>
        {
            try
            {
                var paths = EnginePaths.Resolve();
                EngineStatusText.Text = Strings.EngineReady;
                EngineStatusText.SetResourceReference(TextBlock.ForegroundProperty, "TextDim");
                _harden.BindEngine(paths);
                _settings.BindEngine(paths);
            }
            catch (Exception ex)
            {
                EngineStatusText.Text = Strings.EngineNotFound;
                EngineStatusText.SetResourceReference(TextBlock.ForegroundProperty, "Danger");
                _harden.ShowEngineError(ex.Message);
            }
        };
    }

    /// <summary>
    /// Keep all pages in the visual tree and toggle Visibility.
    /// Swapping ContentControl.Content tears down / rebuilds large trees every click.
    /// </summary>
    private void MountPages()
    {
        foreach (UIElement page in new UIElement[] { _harden, _history, _reports, _settings, _contact })
        {
            page.Visibility = Visibility.Collapsed;
            PageHost.Children.Add(page);
        }
    }

    private void ShowPage(string tag)
    {
        _harden.Visibility = tag == "harden" ? Visibility.Visible : Visibility.Collapsed;
        _history.Visibility = tag == "history" ? Visibility.Visible : Visibility.Collapsed;
        _reports.Visibility = tag == "reports" ? Visibility.Visible : Visibility.Collapsed;
        _settings.Visibility = tag == "settings" ? Visibility.Visible : Visibility.Collapsed;
        _contact.Visibility = tag == "contact" ? Visibility.Visible : Visibility.Collapsed;
    }

    /// <summary>
    /// Fit the design size (1180×760) into the current monitor work area.
    /// Large screens keep the design size; small screens shrink (and may maximize).
    /// </summary>
    private void ApplyInitialWindowSize()
    {
        var wa = SystemParameters.WorkArea;
        const double idealW = 1180;
        const double idealH = 760;
        const double edgeMargin = 40;

        var maxW = Math.Max(0, wa.Width - edgeMargin);
        var maxH = Math.Max(0, wa.Height - edgeMargin);

        // Very small displays: use the full work area.
        if (maxW < 800 || maxH < 500)
        {
            if (MinWidth > wa.Width) MinWidth = wa.Width;
            if (MinHeight > wa.Height) MinHeight = wa.Height;
            WindowState = WindowState.Maximized;
            return;
        }

        if (MinWidth > maxW) MinWidth = maxW;
        if (MinHeight > maxH) MinHeight = maxH;

        Width = Math.Clamp(idealW, MinWidth, maxW);
        Height = Math.Clamp(idealH, MinHeight, maxH);
    }

    private static string ResolveAppVersion()
    {
        var asm = typeof(App).Assembly;
        var info = asm.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
        if (!string.IsNullOrWhiteSpace(info))
        {
            var plus = info.IndexOf('+');
            return plus > 0 ? info[..plus] : info;
        }
        var v = asm.GetName().Version;
        return v == null ? "0.7.9" : $"{v.Major}.{v.Minor}.{v.Build}";
    }

    private const string HotfixUrl = "https://hotfix.yqsh168.cn/?from=protector";

    private void Nav_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button btn || btn.Tag is not string tag)
            return;
        if (tag == _nav)
            return;
        _nav = tag;
        SetNavStyles();
        ShowPage(tag);
    }

    /// <summary>Open hotfix portal in the default browser (does not switch in-app page).</summary>
    private void Hotfix_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            Process.Start(new ProcessStartInfo
            {
                FileName = HotfixUrl,
                UseShellExecute = true,
            });
        }
        catch (Exception ex)
        {
            MessageBox.Show(
                string.Format(Strings.Msg_OpenUrlFailed, HotfixUrl, ex.Message),
                Strings.ProductName,
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
        }
    }

    private void SetNavStyles()
    {
        ApplyNav(NavHarden, _nav == "harden");
        ApplyNav(NavHistory, _nav == "history");
        ApplyNav(NavReports, _nav == "reports");
        ApplyNav(NavSettings, _nav == "settings");
        ApplyNav(NavContact, _nav == "contact");
        // Hotfix opens an external URL — never mark as the active in-app page.
        ApplyNav(NavHotfix, active: false);
    }

    /// <summary>
    /// Toggle colors only — avoid swapping ControlTemplate Style on every click.
    /// </summary>
    private static void ApplyNav(Button btn, bool active)
    {
        if (active)
        {
            btn.SetResourceReference(BackgroundProperty, "Accent");
            btn.Foreground = Brushes.White;
        }
        else
        {
            btn.Background = Brushes.Transparent;
            btn.SetResourceReference(ForegroundProperty, "TextDim");
        }
    }

    private void Minimize_Click(object sender, RoutedEventArgs e) => WindowState = WindowState.Minimized;

    private void Maximize_Click(object sender, RoutedEventArgs e)
    {
        WindowState = WindowState == WindowState.Maximized ? WindowState.Normal : WindowState.Maximized;
        // E922 = maximize, E923 = restore
        MaxBtn.Content = WindowState == WindowState.Maximized ? "\uE923" : "\uE922";
        MaxBtn.ToolTip = WindowState == WindowState.Maximized ? Strings.TooltipRestore : Strings.TooltipMaximize;
    }

    private void Close_Click(object sender, RoutedEventArgs e) => Close();

    private void CloseBtn_MouseEnter(object sender, MouseEventArgs e)
    {
        CloseBtn.Background = ThemeService.Brush("DangerHover");
        CloseBtn.Foreground = ThemeService.Brush("DangerHoverFg");
    }

    private void CloseBtn_MouseLeave(object sender, MouseEventArgs e)
    {
        CloseBtn.Background = Brushes.Transparent;
        CloseBtn.SetResourceReference(ForegroundProperty, "TextPrimary");
    }
}

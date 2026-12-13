using Avalonia;
using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Styling;
using Protector.Core;
using Protector.Mac.Services;

namespace Protector.Mac.Views;

public partial class SettingsView : UserControl
{
    public SettingsView()
    {
        InitializeComponent();
        ApplyLabels();
        var theme = AppSettings.Load().Theme;
        if (Application.Current != null)
            Application.Current.RequestedThemeVariant =
                theme == "light" ? ThemeVariant.Light : ThemeVariant.Dark;
        Loc.LanguageChanged += () => Avalonia.Threading.Dispatcher.UIThread.Post(ApplyLabels);
    }

    public void BindEngine(EnginePaths paths)
    {
        JarPathText.Text = "JAR: " + paths.PackerJar;
        ShellPathText.Text = "Shell: " + paths.ShellDir;
        JavaPathText.Text = "Java: " + paths.JavaExe;
    }

    public void RefreshLabels() => ApplyLabels();

    private void ApplyLabels()
    {
        TitleText.Text = Loc.NavSettings;
        ThemeLabel.Text = Loc.Theme;
        ThemeDarkBtn.Content = Loc.Dark;
        ThemeLightBtn.Content = Loc.Light;
        LangLabel.Text = Loc.Language;
        LangSystemBtn.Content = Loc.LangSystem;
        LangEnBtn.Content = "English";
        LangZhBtn.Content = "简体中文";
        RestartHint.Text = Loc.RestartHint;
        AboutLabel.Text = Loc.About;
    }

    private void ThemeDark_Click(object? sender, RoutedEventArgs e)
    {
        if (Application.Current != null)
            Application.Current.RequestedThemeVariant = ThemeVariant.Dark;
        AppSettings.Update(d => d.Theme = "dark");
    }

    private void ThemeLight_Click(object? sender, RoutedEventArgs e)
    {
        if (Application.Current != null)
            Application.Current.RequestedThemeVariant = ThemeVariant.Light;
        AppSettings.Update(d => d.Theme = "light");
    }

    private void LangSystem_Click(object? sender, RoutedEventArgs e) => Loc.SetPreference(Loc.System);
    private void LangEn_Click(object? sender, RoutedEventArgs e) => Loc.SetPreference(Loc.English);
    private void LangZh_Click(object? sender, RoutedEventArgs e) => Loc.SetPreference(Loc.ChineseSimplified);
}

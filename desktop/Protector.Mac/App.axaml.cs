using System;
using Avalonia;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;
using Avalonia.Threading;
using Protector.Core;
using Protector.Mac.Platform;
using Protector.Mac.Services;

namespace Protector.Mac;

public partial class App : Application
{
    public override void Initialize() => AvaloniaXamlLoader.Load(this);

    public override void OnFrameworkInitializationCompleted()
    {
        // Language before any window/control ApplyLabels (same idea as WPF App.OnStartup).
        Loc.Initialize();
        SecretProtection.Current = new AesFileSecretProtector();
        AppDataPaths.EnsureReady();

        if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop)
        {
            Dispatcher.UIThread.UnhandledException += OnUiUnhandledException;
            desktop.MainWindow = new MainWindow();
        }

        AppDomain.CurrentDomain.UnhandledException += (_, args) =>
        {
            if (args.ExceptionObject is Exception ex)
                TryShowFatal(ex);
        };

        base.OnFrameworkInitializationCompleted();
    }

    private static void OnUiUnhandledException(object? sender, DispatcherUnhandledExceptionEventArgs e)
    {
        TryShowFatal(e.Exception);
        e.Handled = true;
    }

    private static void TryShowFatal(Exception ex)
    {
        try
        {
            var desktop = Application.Current?.ApplicationLifetime as IClassicDesktopStyleApplicationLifetime;
            var owner = desktop?.MainWindow;
            UiMessage.ShowOkFireAndForget(
                owner,
                string.Format(Loc.UnhandledError, ex.GetType().Name, ex.Message));
        }
        catch
        {
            // ignore
        }
    }
}

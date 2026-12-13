using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Threading;

namespace Protector.Mac.Services;

internal static class UiMessage
{
    public static async Task ShowOkAsync(Window? owner, string message)
    {
        if (owner == null) return;

        async Task ShowCore()
        {
            var dialog = new Window
            {
                Title = Loc.ProductName,
                Width = 440,
                SizeToContent = SizeToContent.Height,
                WindowStartupLocation = WindowStartupLocation.CenterOwner,
                CanResize = false
            };
            var ok = new Button
            {
                Content = Loc.Ok,
                MinWidth = 80,
                HorizontalAlignment = HorizontalAlignment.Right,
                Margin = new Avalonia.Thickness(0, 16, 0, 0)
            };
            ok.Click += (_, _) => dialog.Close();
            dialog.Content = new StackPanel
            {
                Margin = new Avalonia.Thickness(20),
                Children =
                {
                    new TextBlock
                    {
                        Text = message,
                        TextWrapping = TextWrapping.Wrap
                    },
                    ok
                }
            };
            await dialog.ShowDialog(owner);
        }

        if (Dispatcher.UIThread.CheckAccess())
            await ShowCore();
        else
            await Dispatcher.UIThread.InvokeAsync(ShowCore);
    }

    public static void ShowOkFireAndForget(Window? owner, string message) =>
        _ = ShowOkAsync(owner, message);
}

using Avalonia.Controls;
using Avalonia.Interactivity;
using Protector.Mac.Platform;
using Protector.Mac.Services;

namespace Protector.Mac.Views;

public partial class ContactView : UserControl
{
    public ContactView()
    {
        InitializeComponent();
        ApplyLabels();
        Loc.LanguageChanged += () => Avalonia.Threading.Dispatcher.UIThread.Post(ApplyLabels);
    }

    public void RefreshLabels() => ApplyLabels();

    private void ApplyLabels()
    {
        TitleText.Text = Loc.NavContact;
        BodyText.Text = Loc.ContactBody;
    }

    private void Hotfix_Click(object? sender, RoutedEventArgs e) =>
        ShellReveal.OpenUrl("https://hotfix.yqsh168.cn/?from=protector");
}

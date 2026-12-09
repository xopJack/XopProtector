using System.Diagnostics;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using Protector.Desktop.Resources;

namespace Protector.Desktop.Pages;

public partial class ContactPage : UserControl
{
    private const string WebsiteUrl = "https://xop.yqsh168.cn/";

    public ContactPage()
    {
        InitializeComponent();
    }

    private void Website_Click(object sender, MouseButtonEventArgs e)
    {
        try
        {
            Process.Start(new ProcessStartInfo
            {
                FileName = WebsiteUrl,
                UseShellExecute = true,
            });
        }
        catch (Exception ex)
        {
            MessageBox.Show(
                string.Format(Strings.Msg_OpenUrlFailed, WebsiteUrl, ex.Message),
                Strings.ProductName,
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
        }
    }
}

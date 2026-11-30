using Avalonia.Controls;
using Avalonia.Interactivity;

namespace CryptoCourseWork.Client.Views;

public partial class NewChatDialog : Window
{
    public bool Confirmed { get; private set; }

    public NewChatDialog()
    {
        InitializeComponent();
    }

    private void OnStartClick(object? sender, RoutedEventArgs e)
    {
        Confirmed = true;
        Close();
    }

    private void OnCancelClick(object? sender, RoutedEventArgs e)
    {
        Confirmed = false;
        Close();
    }
}

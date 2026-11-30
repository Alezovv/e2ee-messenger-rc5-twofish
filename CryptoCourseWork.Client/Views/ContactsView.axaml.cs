using Avalonia.Controls;
using Avalonia.Input;
using CryptoCourseWork.Client.ViewModels;

namespace CryptoCourseWork.Client.Views;

public partial class ContactsView : UserControl
{
    public ContactsView()
    {
        InitializeComponent();
    }

    private void OnNewFriendKeyDown(object? sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter)
        {
            if (DataContext is ContactsViewModel vm && !string.IsNullOrWhiteSpace(vm.NewFriendName))
            {
                e.Handled = true;
                vm.AddFriendCommand.Execute(null);
            }
        }
    }
}

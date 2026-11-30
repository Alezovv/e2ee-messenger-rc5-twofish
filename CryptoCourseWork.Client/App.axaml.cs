using Avalonia;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;
using CryptoCourseWork.Client.Network;
using CryptoCourseWork.Client.ViewModels;
using CryptoCourseWork.Client.Views;

namespace CryptoCourseWork.Client;

public partial class App : Application
{
    public override void Initialize()
    {
        AvaloniaXamlLoader.Load(this);
    }

    public override void OnFrameworkInitializationCompleted()
    {
        if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop)
        {
            var knownServers = new KnownServersStore();
            var api = new ServerApiClient(knownServers.GetLastServerUrl(), knownServers);
            var mainWindow = new MainWindow();
            var mainWindowVm = new MainWindowViewModel(api, () => mainWindow);
            mainWindow.DataContext = mainWindowVm;
            mainWindow.Closed += (s, e) => mainWindowVm.Dispose();

            desktop.MainWindow = mainWindow;
        }

        base.OnFrameworkInitializationCompleted();
    }
}

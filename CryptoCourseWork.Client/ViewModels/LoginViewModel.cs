using System;
using System.Collections.ObjectModel;
using System.Threading.Tasks;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using CryptoCourseWork.Client.Network;

namespace CryptoCourseWork.Client.ViewModels;

public sealed record DiscoveredServerOption(
    string Url,
    string Host,
    string CertSha256,
    string FormattedFingerprint)
{
    public string DisplayTitle => string.IsNullOrWhiteSpace(Host) ? Url : $"{Host} — {Url}";
    public string DisplayFingerprint => string.IsNullOrWhiteSpace(FormattedFingerprint)
        ? "TLS-отпечаток отсутствует"
        : $"SHA-256: {FormattedFingerprint}";
}

public sealed partial class LoginViewModel : ObservableObject
{
    private readonly ServerApiClient _api;
    private readonly Action<string, string> _onSuccess;
    private string? _discoveredCertSha256;
    private bool _settingUrlFromSelection;

    [ObservableProperty]
    private string _username = "";

    [ObservableProperty]
    private string _password = "";

    [ObservableProperty]
    private string _serverUrl;

    [ObservableProperty]
    private string _errorMessage = "";

    [ObservableProperty]
    private string _networkHint = "";

    [ObservableProperty]
    private bool _hasTlsPinError;

    [ObservableProperty]
    private bool _isBusy;

    public ObservableCollection<DiscoveredServerOption> DiscoveredServers { get; } = new();

    public LoginViewModel(ServerApiClient api, Action<string, string> onSuccess)
    {
        _api = api;
        _onSuccess = onSuccess;
        _serverUrl = api.BaseUrl;
    }

    partial void OnServerUrlChanged(string value)
    {
        if (!_settingUrlFromSelection)
        {
            _discoveredCertSha256 = null;
            HasTlsPinError = false;
        }
    }

    [RelayCommand]
    private async Task DiscoverServerAsync()
    {
        IsBusy = true;
        ErrorMessage = "";
        NetworkHint = "";
        HasTlsPinError = false;
        DiscoveredServers.Clear();
        try
        {
            var found = await LanServerDiscovery.DiscoverAsync(timeoutMs: 1500);
            if (found.Count == 0)
            {
                ErrorMessage = "Сервер в локальной сети не ответил (UDP 5052). Убедитесь, что сервер запущен, порты 5051/5052 открыты в брандмауэре, либо введите адрес вручную (например, https://192.168.1.10:5051).";
                return;
            }

            foreach (var srv in found)
            {
                string fpFormatted = KnownServersStore.FormatFingerprint(srv.CertSha256);
                DiscoveredServers.Add(new DiscoveredServerOption(srv.Url, srv.Host, srv.CertSha256, fpFormatted));
            }

            // Не применяем и не подключаемся автоматически без явного выбора пользователя
            NetworkHint = $"Найдено серверов: {found.Count}. Сверьте SHA-256 отпечаток и подтвердите выбор кнопкой «Выбрать».";
        }
        catch (Exception ex)
        {
            ErrorMessage = $"Ошибка поиска сервера: {ex.Message}";
        }
        finally
        {
            IsBusy = false;
        }
    }

    [RelayCommand]
    private void SelectDiscoveredServer(DiscoveredServerOption? option)
    {
        if (option is null)
            return;

        _settingUrlFromSelection = true;
        try
        {
            ServerUrl = option.Url;
        }
        finally
        {
            _settingUrlFromSelection = false;
        }

        _discoveredCertSha256 = string.IsNullOrWhiteSpace(option.CertSha256) ? null : option.CertSha256;
        _api.SetBaseUrl(option.Url, _discoveredCertSha256);
        DiscoveredServers.Clear();
        ErrorMessage = "";
        HasTlsPinError = false;
        NetworkHint = $"Выбран сервер: {option.Host} ({option.Url}). Нажмите «Войти» или «Регистрация».";
    }

    [RelayCommand]
    private void ResetTlsPin()
    {
        _api.SetBaseUrl(ServerUrl);
        _api.ForgetCurrentServerPin();
        _discoveredCertSha256 = null;
        HasTlsPinError = false;
        ErrorMessage = "";
        NetworkHint = "Сохранённый отпечаток TLS сброшен — повторите вход для привязки (TOFU).";
    }

    [RelayCommand]
    private async Task LoginAsync()
    {
        if (string.IsNullOrWhiteSpace(Username) || string.IsNullOrWhiteSpace(Password))
        {
            ErrorMessage = "Введите логин и пароль.";
            return;
        }

        IsBusy = true;
        ErrorMessage = "";
        NetworkHint = "";
        HasTlsPinError = false;
        try
        {
            _api.SetBaseUrl(ServerUrl, _discoveredCertSha256);
            var resp = await _api.LoginAsync(Username.Trim(), Password);
            if (resp.Success && resp.Token is not null)
            {
                _api.KnownServers.SaveLastServerUrl(_api.BaseUrl);
                _api.SetToken(resp.Token);
                _onSuccess(Username.Trim(), resp.Token);
            }
            else
            {
                ErrorMessage = resp.Error ?? "Ошибка входа в систему.";
            }
        }
        catch (Exception ex)
        {
            if (!string.IsNullOrWhiteSpace(_api.LastTlsError))
            {
                ErrorMessage = _api.LastTlsError!;
                HasTlsPinError = true;
            }
            else
            {
                ErrorMessage = $"Сетевая ошибка: {ex.Message}";
            }
        }
        finally
        {
            IsBusy = false;
        }
    }

    [RelayCommand]
    private async Task RegisterAsync()
    {
        if (string.IsNullOrWhiteSpace(Username) || Password.Length < 6)
        {
            ErrorMessage = "Логин не должен быть пустым, пароль не менее 6 символов.";
            return;
        }

        IsBusy = true;
        ErrorMessage = "";
        NetworkHint = "";
        HasTlsPinError = false;
        try
        {
            _api.SetBaseUrl(ServerUrl, _discoveredCertSha256);
            var resp = await _api.RegisterAsync(Username.Trim(), Password);
            if (!resp.Success)
            {
                ErrorMessage = resp.Error ?? "Ошибка регистрации.";
            }
            else
            {
                _api.KnownServers.SaveLastServerUrl(_api.BaseUrl);
                NetworkHint = "Регистрация успешна! Теперь выполните вход.";
            }
        }
        catch (Exception ex)
        {
            if (!string.IsNullOrWhiteSpace(_api.LastTlsError))
            {
                ErrorMessage = _api.LastTlsError!;
                HasTlsPinError = true;
            }
            else
            {
                ErrorMessage = $"Сетевая ошибка: {ex.Message}";
            }
        }
        finally
        {
            IsBusy = false;
        }
    }
}

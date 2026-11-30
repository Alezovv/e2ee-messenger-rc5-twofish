using System;
using System.Linq;
using System.Threading.Tasks;
using Avalonia.Controls;
using CommunityToolkit.Mvvm.ComponentModel;
using CryptoCourseWork.Client.Data;
using CryptoCourseWork.Client.Network;
using CryptoCourseWork.Client.Views;
using CryptoCourseWork.Contracts.Enums;
using CryptoCourseWork.Contracts.Messaging;

namespace CryptoCourseWork.Client.ViewModels;

public sealed partial class MainWindowViewModel : ObservableObject, IDisposable
{
    private readonly ServerApiClient _api;
    private readonly Func<Window?> _getOwnerWindow;

    private LocalDatabase? _db;
    private MessageDispatcher? _dispatcher;
    private string? _myUsername;

    private ContactsViewModel? _contactsVm;
    private ChatViewModel? _activeChatVm;

    [ObservableProperty]
    private object? _currentView;

    [ObservableProperty]
    private string _windowTitle = "CryptoMessenger — Авторизация";

    public MainWindowViewModel(ServerApiClient api, Func<Window?> getOwnerWindow)
    {
        _api = api;
        _getOwnerWindow = getOwnerWindow;

        var loginVm = new LoginViewModel(_api, (username, token) =>
        {
            OnLoginSuccess(username);
        });

        CurrentView = loginVm;
    }

    private void OnLoginSuccess(string username)
    {
        _myUsername = username;
        _db = new LocalDatabase($"client_{username}.db");

        _dispatcher = new MessageDispatcher(_api, _db, username, peer => OpenChatAsync(peer, null));
        _contactsVm = new ContactsViewModel(_api, _db, OpenChatAsync, _dispatcher, username, Logout);

        CurrentView = _contactsVm;
        WindowTitle = $"CryptoMessenger — Контакты ({username})";
    }

    public void Logout()
    {
        _activeChatVm?.Dispose();
        _activeChatVm = null;
        _dispatcher?.Dispose();
        _dispatcher = null;
        _db?.Dispose();
        _db = null;
        _myUsername = null;
        _contactsVm = null;
        _api.SetToken(null);

        var loginVm = new LoginViewModel(_api, (username, token) =>
        {
            OnLoginSuccess(username);
        });

        CurrentView = loginVm;
        WindowTitle = "CryptoMessenger — Авторизация";
    }

    public async Task OpenChatAsync(string peer, ChatRoomDto? existingRoom = null)
    {
        if (_db is null || _dispatcher is null || _myUsername is null)
            return;

        ChatRoomDto? room = existingRoom;
        if (room is null)
        {
            try
            {
                var rooms = await _api.GetChatRoomsAsync();
                room = rooms.FirstOrDefault(r =>
                    string.Equals(r.PeerUsername, peer, StringComparison.OrdinalIgnoreCase));
            }
            catch (Exception ex)
            {
                if (_contactsVm is not null)
                    _contactsVm.StatusMessage = $"Ошибка получения списка комнат: {ex.Message}";
                return;
            }
        }

        AlgorithmType alg;
        CipherModeDto mode;
        PaddingModeDto padding;
        string roomId;

        if (room is not null)
        {
            alg = room.Algorithm;
            mode = room.Mode;
            padding = room.Padding;
            try
            {
                room = await _api.JoinChatRoomAsync(room.RoomId);
                roomId = room.RoomId;
            }
            catch (Exception ex)
            {
                if (_contactsVm is not null)
                    _contactsVm.StatusMessage = $"Не удалось подключиться к комнате #{room.RoomId}: {ex.Message}";
                return;
            }
        }
        else
        {
            var existingSession = await _db.GetSessionAsync(peer);
            var dialogVm = new NewChatViewModel();
            if (existingSession is not null)
            {
                dialogVm.Algorithm = existingSession.Alg;
                dialogVm.Mode = existingSession.Mode;
                dialogVm.Padding = existingSession.Padding;
            }

            var dialog = new NewChatDialog { DataContext = dialogVm };
            var owner = _getOwnerWindow();
            if (owner is not null)
            {
                await dialog.ShowDialog(owner);
            }
            else
            {
                dialog.Show();
            }

            if (!dialog.Confirmed)
                return;

            alg = dialogVm.Algorithm;
            mode = dialogVm.Mode;
            padding = dialogVm.Padding;

            try
            {
                room = await _api.CreateChatRoomAsync(new CreateChatRoomRequest(peer, alg, mode, padding));
                roomId = room.RoomId;
            }
            catch (Exception ex)
            {
                if (_contactsVm is not null)
                    _contactsVm.StatusMessage = $"Не удалось создать секретный чат: {ex.Message}";
                return;
            }
        }

        DetachActiveChat();
        _activeChatVm = new ChatViewModel(
            _api,
            _db,
            _dispatcher,
            _myUsername,
            peer,
            alg,
            mode,
            padding,
            roomId: roomId,
            onBack: ReturnToContacts,
            onRoomClosed: ReturnToContacts,
            chunkTransfers: _dispatcher.ChunkTransfers);

        _activeChatVm.PropertyChanged += OnActiveChatPropertyChanged;

        CurrentView = _activeChatVm;
        WindowTitle = _activeChatVm.ChatTitle;
    }

    private void OnActiveChatPropertyChanged(object? sender, System.ComponentModel.PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(ChatViewModel.ChatTitle) && _activeChatVm is not null)
        {
            WindowTitle = _activeChatVm.ChatTitle;
        }
    }

    private void DetachActiveChat()
    {
        if (_activeChatVm is not null)
        {
            _activeChatVm.PropertyChanged -= OnActiveChatPropertyChanged;
            _activeChatVm.Dispose();
            _activeChatVm = null;
        }
    }

    public void ReturnToContacts()
    {
        DetachActiveChat();
        CurrentView = _contactsVm;
        WindowTitle = $"CryptoMessenger — Контакты ({_myUsername})";
        _ = _contactsVm?.LoadContactsCommand.ExecuteAsync(null);
    }

    public void Dispose()
    {
        DetachActiveChat();
        _dispatcher?.Dispose();
        _db?.Dispose();
        _api.Dispose();
    }
}

using System;
using System.Collections.ObjectModel;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using CryptoCourseWork.Client.Data;
using CryptoCourseWork.Client.Network;
using CryptoCourseWork.Contracts.Friends;
using CryptoCourseWork.Contracts.Messaging;

namespace CryptoCourseWork.Client.ViewModels;

public sealed partial class ContactItem : ObservableObject
{
    public string Username { get; }
    public string Initial => string.IsNullOrEmpty(Username) ? "?" : Username[..1].ToUpperInvariant();

    [ObservableProperty]
    private string _statusText = "Доступен для E2E";

    [ObservableProperty]
    private bool _hasUnread;

    public ContactItem(string username)
    {
        Username = username;
    }
}

public sealed class ChatRoomItem
{
    public ChatRoomDto Dto { get; }
    public string RoomId => Dto.RoomId;
    public string PeerUsername => Dto.PeerUsername;
    public string PeerInitial => string.IsNullOrEmpty(PeerUsername) ? "?" : PeerUsername[..1].ToUpperInvariant();
    public string CipherSummary => $"{Dto.Algorithm} / {Dto.Mode} / {Dto.Padding}";
    public bool IsConnected => Dto.IsConnected;
    public bool CanJoin => !Dto.IsConnected;
    public string JoinOrOpenText => Dto.IsConnected ? "Открыть" : "Подключиться";

    public string ConnectionStatusText => (Dto.IsConnected, Dto.PeerConnected) switch
    {
        (true, true) => "🟢 Оба участника в чате",
        (true, false) => "🟡 Вы в чате (ожидание собеседника)",
        (false, true) => "🔵 Собеседник в чате (нажмите «Подключиться»)",
        _ => "⚪ Комната открыта (вы отключены)"
    };

    public ChatRoomItem(ChatRoomDto dto)
    {
        Dto = dto;
    }
}

public sealed partial class ContactsViewModel : ObservableObject
{
    private readonly ServerApiClient _api;
    private readonly LocalDatabase _db;
    private readonly Func<string, ChatRoomDto?, Task> _openChat;
    private readonly MessageDispatcher _dispatcher;
    private readonly Action? _onLogout;

    [ObservableProperty]
    private string _currentUsername = "";

    [ObservableProperty]
    private string _newFriendName = "";

    [ObservableProperty]
    private string _statusMessage = "";

    private CancellationTokenSource? _toastCts;

    partial void OnStatusMessageChanged(string value)
    {
        var prev = Interlocked.Exchange(ref _toastCts, null);
        prev?.Cancel();
        prev?.Dispose();

        if (string.IsNullOrWhiteSpace(value))
            return;

        var cts = new CancellationTokenSource();
        _toastCts = cts;
        _ = AutoDismissStatusAsync(cts.Token);
    }

    private async Task AutoDismissStatusAsync(CancellationToken ct)
    {
        try
        {
            await Task.Delay(TimeSpan.FromSeconds(5), ct);
            await Dispatcher.UIThread.InvokeAsync(() =>
            {
                if (!ct.IsCancellationRequested)
                    StatusMessage = "";
            });
        }
        catch (OperationCanceledException)
        {
        }
    }

    [RelayCommand]
    private void DismissStatus()
    {
        StatusMessage = "";
    }

    [ObservableProperty]
    private string _outgoingRequestsText = "";

    [ObservableProperty]
    private bool _hasOutgoingRequests;

    public ObservableCollection<ContactItem> Contacts { get; } = new();
    public ObservableCollection<FriendRequestDto> IncomingRequests { get; } = new();
    public ObservableCollection<ChatRoomItem> ActiveRooms { get; } = new();

    public ContactsViewModel(
        ServerApiClient api,
        LocalDatabase db,
        Func<string, ChatRoomDto?, Task> openChat,
        MessageDispatcher dispatcher,
        string currentUsername = "",
        Action? onLogout = null)
    {
        _api = api;
        _db = db;
        _openChat = openChat;
        _dispatcher = dispatcher;
        _currentUsername = currentUsername;
        _onLogout = onLogout;

        _dispatcher.OnNotification += msg =>
        {
            Dispatcher.UIThread.InvokeAsync(() =>
            {
                StatusMessage = msg;
            });
        };

        _dispatcher.OnContactsOrRoomsChanged += () =>
        {
            Dispatcher.UIThread.InvokeAsync(async () =>
            {
                await LoadContactsAsync();
            });
        };

        _dispatcher.OnPeerNotification += (peer, text) =>
        {
            Dispatcher.UIThread.InvokeAsync(async () =>
            {
                var item = Contacts.FirstOrDefault(c => string.Equals(c.Username, peer, StringComparison.OrdinalIgnoreCase));
                if (item is null)
                {
                    await LoadContactsAsync();
                    item = Contacts.FirstOrDefault(c => string.Equals(c.Username, peer, StringComparison.OrdinalIgnoreCase));
                }

                if (item is not null)
                {
                    item.StatusText = text;
                    item.HasUnread = true;
                }
            });
        };

        _ = LoadContactsAsync();
    }

    [RelayCommand]
    public async Task LoadContactsAsync()
    {
        try
        {
            var overview = await _api.GetFriendsOverviewAsync();
            var rooms = await _api.GetChatRoomsAsync();

            var existingUnread = Contacts
                .Where(c => c.HasUnread)
                .ToDictionary(c => c.Username, c => c.StatusText, StringComparer.OrdinalIgnoreCase);

            Contacts.Clear();
            foreach (var c in overview.Friends)
            {
                var item = new ContactItem(c);
                if (existingUnread.TryGetValue(c, out var unreadText))
                {
                    item.StatusText = unreadText;
                    item.HasUnread = true;
                }
                Contacts.Add(item);
            }

            IncomingRequests.Clear();
            foreach (var req in overview.IncomingRequests)
            {
                IncomingRequests.Add(req);
            }

            if (overview.OutgoingRequests.Count > 0)
            {
                HasOutgoingRequests = true;
                OutgoingRequestsText = "Ожидают подтверждения: " + string.Join(", ", overview.OutgoingRequests);
            }
            else
            {
                HasOutgoingRequests = false;
                OutgoingRequestsText = "";
            }

            ActiveRooms.Clear();
            foreach (var r in rooms)
            {
                ActiveRooms.Add(new ChatRoomItem(r));
            }
        }
        catch (Exception ex)
        {
            StatusMessage = $"Ошибка загрузки данных: {ex.Message}";
        }
    }

    [RelayCommand]
    private async Task AddFriendAsync()
    {
        if (string.IsNullOrWhiteSpace(NewFriendName))
            return;

        string target = NewFriendName.Trim();
        if (string.Equals(target, CurrentUsername, StringComparison.OrdinalIgnoreCase))
        {
            StatusMessage = "Нельзя добавить самого себя в контакты.";
            return;
        }

        if (Contacts.Any(c => string.Equals(c.Username, target, StringComparison.OrdinalIgnoreCase)))
        {
            StatusMessage = "Этот пользователь уже есть в вашем списке контактов.";
            return;
        }

        try
        {
            string status = await _api.AddFriendAsync(target);
            StatusMessage = status switch
            {
                "accepted_mutual" => $"Встречная заявка принята! {target} добавлен в контакты.",
                "already_friends" => $"Пользователь {target} уже в контактах.",
                "already_sent" => $"Заявка пользователю {target} уже отправлена.",
                _ => $"Заявка на добавление контакта {target} отправлена."
            };
            NewFriendName = "";
            await LoadContactsAsync();
        }
        catch (Exception ex)
        {
            StatusMessage = $"Ошибка добавления: {ex.Message}";
        }
    }

    [RelayCommand]
    private async Task AcceptRequestAsync(FriendRequestDto? req)
    {
        if (req is null)
            return;
        try
        {
            await _api.RespondFriendRequestAsync(req.FromUsername, true);
            StatusMessage = $"Контакт {req.FromUsername} принят!";
            await LoadContactsAsync();
        }
        catch (Exception ex)
        {
            StatusMessage = $"Ошибка принятия заявки: {ex.Message}";
        }
    }

    [RelayCommand]
    private async Task RejectRequestAsync(FriendRequestDto? req)
    {
        if (req is null)
            return;
        try
        {
            await _api.RespondFriendRequestAsync(req.FromUsername, false);
            StatusMessage = $"Заявка от {req.FromUsername} отклонена.";
            await LoadContactsAsync();
        }
        catch (Exception ex)
        {
            StatusMessage = $"Ошибка отклонения заявки: {ex.Message}";
        }
    }

    [RelayCommand]
    private async Task RemoveFriendAsync(ContactItem? item)
    {
        if (item is null)
            return;
        try
        {
            await _api.RemoveFriendAsync(item.Username);
            StatusMessage = $"Контакт {item.Username} удалён.";
            await LoadContactsAsync();
        }
        catch (Exception ex)
        {
            StatusMessage = $"Ошибка удаления контакта: {ex.Message}";
        }
    }

    [RelayCommand]
    private async Task JoinRoomAsync(ChatRoomItem? room)
    {
        if (room is null)
            return;
        StatusMessage = "";
        var item = Contacts.FirstOrDefault(c => string.Equals(c.Username, room.PeerUsername, StringComparison.OrdinalIgnoreCase));
        if (item is not null)
        {
            item.HasUnread = false;
            item.StatusText = "Доступен для E2E";
        }
        await _openChat(room.PeerUsername, room.Dto);
    }

    [RelayCommand]
    private async Task LeaveRoomAsync(ChatRoomItem? room)
    {
        if (room is null)
            return;
        try
        {
            await _api.LeaveChatRoomAsync(room.RoomId);
            StatusMessage = $"Вы отключились от секретного чата #{room.RoomId} ({room.PeerUsername}).";
            await LoadContactsAsync();
        }
        catch (Exception ex)
        {
            StatusMessage = $"Ошибка отключения: {ex.Message}";
        }
    }

    [RelayCommand]
    private async Task CloseRoomAsync(ChatRoomItem? room)
    {
        if (room is null)
            return;
        try
        {
            await _api.CloseChatRoomAsync(room.RoomId);
            await _db.DeleteSessionAsync(room.PeerUsername, room.RoomId);
            await _db.ClearMessagesAsync(room.PeerUsername, room.RoomId);
            StatusMessage = $"Секретный чат #{room.RoomId} ({room.PeerUsername}) закрыт, переписка удалена.";
            await LoadContactsAsync();
        }
        catch (Exception ex)
        {
            StatusMessage = $"Ошибка закрытия чата: {ex.Message}";
        }
    }

    [RelayCommand]
    private void Logout()
    {
        _onLogout?.Invoke();
    }

    [RelayCommand]
    private async Task OpenChatAsync(ContactItem? item)
    {
        if (item is not null && !string.IsNullOrWhiteSpace(item.Username))
        {
            StatusMessage = "";
            item.HasUnread = false;
            item.StatusText = "Доступен для E2E";
            var existingRoom = ActiveRooms.FirstOrDefault(r =>
                string.Equals(r.PeerUsername, item.Username, StringComparison.OrdinalIgnoreCase))?.Dto;
            await _openChat(item.Username, existingRoom);
        }
    }
}

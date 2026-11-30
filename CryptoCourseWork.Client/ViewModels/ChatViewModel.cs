using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Avalonia.Media.Imaging;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using CryptoCourseWork.Client.Crypto;
using CryptoCourseWork.Client.Data;
using CryptoCourseWork.Client.Network;
using CryptoCourseWork.Contracts.DiffieHellman;
using CryptoCourseWork.Contracts.Enums;
using CryptoCourseWork.Contracts.Messaging;
using CryptoCourseWork.Core.DiffieHellman;

namespace CryptoCourseWork.Client.ViewModels;

public sealed partial class ChatViewModel : ObservableObject, IDisposable
{
    private const int ChunkSizeBytes = 64 * 1024; // 64 КБ фрагмент шифротекста для брокера RabbitMQ

    private readonly ServerApiClient _api;
    private readonly LocalDatabase _db;
    private readonly MessageDispatcher _dispatcher;
    private readonly string _myUsername;
    private readonly string _peerUsername;
    private readonly string? _roomId;
    private readonly Action? _onBack;
    private readonly Action? _onRoomClosed;

    private byte[]? _sessionKey;
    private byte[]? _encKey;
    private byte[]? _macKey;

    private AlgorithmType _algorithm;
    private CipherModeDto _mode;
    private PaddingModeDto _padding;

    private DiffieHellmanContext? _dhCtx;
    private bool _isDhInitiator;
    private CancellationTokenSource? _sendCts;
    private string? _activeSendTransferId;
    private readonly ConcurrentDictionary<string, CancellationTokenSource> _activeReceiveCts = new(StringComparer.OrdinalIgnoreCase);

    private readonly ChunkTransferStore _chunkTransfers;
    private string? _lastKnownFingerprint;
    private readonly Task _initTask;

    private static readonly string[] FingerprintEmojis = ["🛡️", "🔑", "⚡", "🌟", "🔥", "💎", "🍀", "🚀", "🪐", "🦊", "🌊", "👑", "🌈", "🧩", "🎯", "⚓"];

    [ObservableProperty]
    private bool _isRoomActive = true;

    [ObservableProperty]
    private bool _isFingerprintVerified;

    public string SafetyVerificationLabel => IsFingerprintVerified ? "✔ Ключ проверен" : "⚠ Сверьте код (MITM?)";
    public string SafetyVerificationBackground => IsFingerprintVerified ? "#DCFCE7" : "#FEF3C7";
    public string SafetyVerificationForeground => IsFingerprintVerified ? "#166534" : "#92400E";

    partial void OnIsFingerprintVerifiedChanged(bool value)
    {
        OnPropertyChanged(nameof(SafetyVerificationLabel));
        OnPropertyChanged(nameof(SafetyVerificationBackground));
        OnPropertyChanged(nameof(SafetyVerificationForeground));
    }

    [ObservableProperty]
    private string _inputText = "";

    [ObservableProperty]
    private double _progress;

    [ObservableProperty]
    private bool _isSending;

    [ObservableProperty]
    private string _sendStatusText = "Шифрование и отправка данных...";

    [ObservableProperty]
    private double _receiveProgress;

    [ObservableProperty]
    private bool _isReceiving;

    [ObservableProperty]
    private string _receiveStatusText = "Получение и расшифрование данных...";

    [ObservableProperty]
    private string _chatTitle = "";

    [ObservableProperty]
    private string _sessionStatus = "Согласование защищенного канала...";

    [ObservableProperty]
    private string _sessionStatusColor = "#F59E0B";

    [ObservableProperty]
    private string _keyFingerprint = "—";

    [ObservableProperty]
    private string _keyFingerprintEmojis = "🔒";

    public bool HasRoom => !string.IsNullOrWhiteSpace(_roomId);

    // --- Attached File / Staging for sending with caption ---
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasAttachedFile))]
    [NotifyPropertyChangedFor(nameof(AttachedFileName))]
    [NotifyPropertyChangedFor(nameof(AttachedFileIcon))]
    private string? _attachedFilePath;

    public bool HasAttachedFile => !string.IsNullOrEmpty(AttachedFilePath);
    public string AttachedFileName => !string.IsNullOrEmpty(AttachedFilePath) ? Path.GetFileName(AttachedFilePath) : "";
    public string AttachedFileIcon => IsImageFile(AttachedFilePath) ? "🖼️" : "📄";

    public static bool IsImageFile(string? path)
    {
        if (string.IsNullOrEmpty(path)) return false;
        string ext = Path.GetExtension(path).ToLowerInvariant();
        return ext is ".png" or ".jpg" or ".jpeg" or ".bmp" or ".gif" or ".webp";
    }

    [RelayCommand]
    private void RemoveAttachment()
    {
        AttachedFilePath = null;
    }

    // --- Crypto Inspector Properties ---
    [ObservableProperty]
    private bool _isInspectorOpen;

    [ObservableProperty]
    private string _inspectorAlgorithm = "—";

    [ObservableProperty]
    private string _inspectorMode = "—";

    [ObservableProperty]
    private string _inspectorPadding = "—";

    [ObservableProperty]
    private string _inspectorBlockSize = "—";

    [ObservableProperty]
    private string _inspectorKeySize = "—";

    [ObservableProperty]
    private string _inspectorIvHex = "—";

    [ObservableProperty]
    private string _inspectorCiphertextPreview = "—";

    [ObservableProperty]
    private string _inspectorHmacPreview = "—";

    [ObservableProperty]
    private string _inspectorExecutionTime = "—";

    public AlgorithmType Algorithm => _algorithm;
    public CipherModeDto Mode => _mode;
    public PaddingModeDto Padding => _padding;

    public string PeerInitial => string.IsNullOrEmpty(_peerUsername) ? "?" : _peerUsername[..1].ToUpperInvariant();
    public string PeerName => _peerUsername;

    public ObservableCollection<ChatMessageItem> Messages { get; } = new();

    public ChatViewModel(
        ServerApiClient api,
        LocalDatabase db,
        MessageDispatcher dispatcher,
        string myUsername,
        string peerUsername,
        AlgorithmType alg = AlgorithmType.Twofish,
        CipherModeDto mode = CipherModeDto.CBC,
        PaddingModeDto padding = PaddingModeDto.Pkcs7,
        string? roomId = null,
        Action? onBack = null,
        Action? onRoomClosed = null,
        ChunkTransferStore? chunkTransfers = null)
    {
        _api = api;
        _db = db;
        _dispatcher = dispatcher;
        _chunkTransfers = chunkTransfers ?? dispatcher.ChunkTransfers;
        _myUsername = myUsername;
        _peerUsername = peerUsername;
        _algorithm = alg;
        _mode = mode;
        _padding = padding;
        _roomId = roomId;
        _onBack = onBack;
        _onRoomClosed = onRoomClosed;

        ChatTitle = $"Чат с {_peerUsername} ({_algorithm}/{_mode}/{_padding})";
        RefreshInspectorMetadata(_algorithm, _mode, _padding, clearPacketTelemetry: true);

        _dispatcher.RegisterChat(_peerUsername, this);

        _initTask = InitializeChatAsync();
    }

    private async Task InitializeChatAsync()
    {
        try
        {
            await InitSessionAsync();
            await LoadHistoryAsync();
        }
        catch (Exception ex)
        {
            SessionStatus = $"Ошибка инициализации чата: {ex.Message}";
            SessionStatusColor = "#EF4444";
        }
    }

    [RelayCommand]
    private void ToggleInspector()
    {
        IsInspectorOpen = !IsInspectorOpen;
    }

    [RelayCommand]
    private async Task VerifyFingerprintAsync()
    {
        if (_sessionKey is null || string.IsNullOrWhiteSpace(KeyFingerprint) || KeyFingerprint == "—" || KeyFingerprint == "ЗАКРЫТ")
            return;

        string fullFp = LocalDatabase.ComputeSafetyFingerprint(_sessionKey);
        await _db.SetSessionVerifiedAsync(_peerUsername, fullFp, !IsFingerprintVerified, _roomId);
        IsFingerprintVerified = !IsFingerprintVerified;
        SessionStatus = IsFingerprintVerified
            ? $"✔ Safety Number подтверждён ({_algorithm}/{_mode})"
            : $"⚠ Требуется сверка Safety Number ({_algorithm}/{_mode})";
        SessionStatusColor = IsFingerprintVerified ? "#10B981" : "#F59E0B";
    }

    public void NotifyPeerConnectionChanged(bool connected, string? roomId = null)
    {
        if (!string.IsNullOrWhiteSpace(roomId) &&
            !string.IsNullOrWhiteSpace(_roomId) &&
            !string.Equals(roomId, _roomId, StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        Dispatcher.UIThread.InvokeAsync(() =>
        {
            if (_sessionKey is not null)
            {
                SessionStatus = connected
                    ? $"Защищенный E2E канал активен ({_algorithm}/{_mode}) · собеседник в комнате"
                    : $"E2E канал активен ({_algorithm}/{_mode}) · собеседник отключился";
                SessionStatusColor = connected ? "#10B981" : "#F59E0B";
            }
        });
    }

    public void NotifyRoomClosedByPeer(string? closedRoomId = null)
    {
        if (!string.IsNullOrWhiteSpace(closedRoomId) &&
            !string.IsNullOrWhiteSpace(_roomId) &&
            !string.Equals(closedRoomId, _roomId, StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        ClearSessionKeys();
        Dispatcher.UIThread.InvokeAsync(() =>
        {
            IsRoomActive = false;
            IsFingerprintVerified = false;
            AttachedFilePath = null;
            InputText = "";
            foreach (var m in Messages)
                m.Dispose();
            Messages.Clear();
            SessionStatus = "🔒 Секретный чат закрыт собеседником (переписка и ключи удалены).";
            SessionStatusColor = "#EF4444";
            KeyFingerprint = "ЗАКРЫТ";
            KeyFingerprintEmojis = "🔒";
        });
    }

    private void ClearSessionKeys(bool keepPendingDh = false)
    {
        if (_sessionKey is not null)
            CryptographicOperations.ZeroMemory(_sessionKey);
        if (_encKey is not null)
            CryptographicOperations.ZeroMemory(_encKey);
        if (_macKey is not null)
            CryptographicOperations.ZeroMemory(_macKey);

        _sessionKey = null;
        _encKey = null;
        _macKey = null;
        if (!keepPendingDh)
        {
            _dispatcher.TryRemovePendingDh(_peerUsername, _roomId, out _);
            _dhCtx?.Dispose();
        }
        _dhCtx = null;
        _isDhInitiator = false;
    }

    private void ApplySessionKey(byte[] rawKey, bool verified = false)
    {
        byte[] copy = (byte[])rawKey.Clone();
        if (_sessionKey is not null)
            CryptographicOperations.ZeroMemory(_sessionKey);
        if (_encKey is not null)
            CryptographicOperations.ZeroMemory(_encKey);
        if (_macKey is not null)
            CryptographicOperations.ZeroMemory(_macKey);

        _sessionKey = copy;
        CryptoService.DeriveKeys(copy, _algorithm, out _encKey, out _macKey, _roomId);
        UpdateFingerprint(copy);

        string newFullFp = LocalDatabase.ComputeSafetyFingerprint(copy);
        bool keyChanged = _lastKnownFingerprint is not null &&
                          !string.Equals(_lastKnownFingerprint, newFullFp, StringComparison.Ordinal);
        _lastKnownFingerprint = newFullFp;

        IsFingerprintVerified = !keyChanged && verified;
        SessionStatus = keyChanged
            ? "⚠️ Ключ сессии изменился! Сверьте Safety Number!"
            : (IsFingerprintVerified
                ? $"Защищенный E2E канал активен ({_algorithm}/{_mode})"
                : $"E2E активен ({_algorithm}/{_mode}) · сверьте Safety Number");
        SessionStatusColor = keyChanged ? "#EF4444" : (IsFingerprintVerified ? "#10B981" : "#F59E0B");
        RefreshInspectorMetadata(_algorithm, _mode, _padding, clearPacketTelemetry: false);
    }

    private void UpdateFingerprint(byte[] key)
    {
        byte[] hash = SHA256.HashData(key);
        KeyFingerprint = LocalDatabase.ComputeSafetyFingerprint(key);
        KeyFingerprintEmojis = $"{FingerprintEmojis[hash[0] % 16]} {FingerprintEmojis[hash[1] % 16]} {FingerprintEmojis[hash[2] % 16]} {FingerprintEmojis[hash[3] % 16]}";
    }

    private void RefreshInspectorMetadata(AlgorithmType alg, CipherModeDto mode, PaddingModeDto padding, bool clearPacketTelemetry)
    {
        void Apply()
        {
            InspectorAlgorithm = alg.ToString();
            InspectorMode = mode.ToString();
            InspectorPadding = padding.ToString();
            InspectorBlockSize = alg == AlgorithmType.Rc5 ? "64 бит (8 байт)" : "128 бит (16 байт)";
            InspectorKeySize = alg == AlgorithmType.Rc5 ? "128 бит (16 байт)" : "256 бит (32 байта)";

            if (clearPacketTelemetry)
            {
                InspectorIvHex = "Ожидает сообщения";
                InspectorHmacPreview = "—";
                InspectorCiphertextPreview = "Параметры обновлены — отправьте или получите сообщение";
                InspectorExecutionTime = "—";
            }
        }

        if (Dispatcher.UIThread.CheckAccess())
            Apply();
        else
            Dispatcher.UIThread.InvokeAsync(Apply);
    }

    private void UpdateInspector(AlgorithmType alg, CipherModeDto mode, PaddingModeDto padding, byte[] iv, byte[] ciphertext, string? hmac, double elapsedMs)
    {
        Dispatcher.UIThread.InvokeAsync(() =>
        {
            InspectorAlgorithm = alg.ToString();
            InspectorMode = mode.ToString();
            InspectorPadding = padding.ToString();
            InspectorBlockSize = alg == AlgorithmType.Rc5 ? "64 бит (8 байт)" : "128 бит (16 байт)";
            InspectorKeySize = alg == AlgorithmType.Rc5 ? "128 бит (16 байт)" : "256 бит (32 байта)";
            InspectorIvHex = Convert.ToHexString(iv);

            string ctHex = Convert.ToHexString(ciphertext);
            InspectorCiphertextPreview = ctHex.Length > 32 ? $"{ctHex[..32]}... ({ciphertext.Length} байт)" : ctHex;
            InspectorHmacPreview = string.IsNullOrWhiteSpace(hmac) ? "Отсутствует" : (hmac.Length > 24 ? $"{hmac[..24]}..." : hmac);
            InspectorExecutionTime = $"{elapsedMs:F2} мс";
        });
    }

    public async Task InitSessionAsync()
    {
        try
        {
            var session = await _db.GetSessionAsync(_peerUsername, _roomId);
            if (session is not null &&
                (string.IsNullOrWhiteSpace(_roomId) ||
                 string.Equals(session.RoomId, _roomId, StringComparison.OrdinalIgnoreCase)))
            {
                _algorithm = session.Alg;
                _mode = session.Mode;
                _padding = session.Padding;
                _lastKnownFingerprint = session.VerifiedFingerprint ?? LocalDatabase.ComputeSafetyFingerprint(session.Key);
                ApplySessionKey(session.Key, session.IsFingerprintVerified);
                CryptographicOperations.ZeroMemory(session.Key);
                ChatTitle = $"Чат с {_peerUsername} ({_algorithm}/{_mode}/{_padding})";
                return;
            }

            if (string.IsNullOrWhiteSpace(_roomId))
            {
                SessionStatus = "Ошибка: отсутствует идентификатор комнаты секретного чата.";
                SessionStatusColor = "#EF4444";
                return;
            }

            SessionStatus = "Генерация ключей Диффи–Хеллмана (2048 бит)...";
            SessionStatusColor = "#F59E0B";

            _dhCtx?.Dispose();
            _dhCtx = await Task.Run(() => new DiffieHellmanContext());
            _isDhInitiator = true;
            _dispatcher.RegisterPendingDh(_peerUsername, new PendingDhState(_dhCtx, _algorithm, _mode, _padding, _roomId));

            string pubHex = "0" + _dhCtx.PublicKey.ToString("X");
            SessionStatus = "Согласование защищенного канала с собеседником...";

            await _api.InitDhAsync(new DhInitRequest(
                _peerUsername,
                pubHex,
                _algorithm,
                _mode,
                _padding,
                _roomId));
        }
        catch (Exception ex)
        {
            SessionStatus = $"Ошибка согласования: {ex.Message}";
            SessionStatusColor = "#EF4444";
        }
    }

    private async Task LoadHistoryAsync()
    {
        var msgs = await _db.GetMessagesAsync(_peerUsername, _roomId);
        bool hasUnreadIncoming = false;

        foreach (var m in msgs)
        {
            string display = m.PlainText ?? "";

            if (!m.IsOutgoing && !m.IsRead)
            {
                hasUnreadIncoming = true;
            }

            Messages.Add(new ChatMessageItem(m.IsOutgoing, display, m.SentAt, m.ContentType, m.FilePath, m.IsRead));
        }

        if (hasUnreadIncoming)
        {
            await _db.MarkIncomingAsReadAsync(_peerUsername, _roomId);
            await SendReadReceiptAsync();
        }
    }

    public Task<bool> DeliverEnvelopeAsync(JsonDocument doc) => RouteEnvelopeAsync(doc);

    private async Task<bool> RouteEnvelopeAsync(JsonDocument doc)
    {
        if (!doc.RootElement.TryGetProperty("Type", out var typeProp))
            return true;

        string type = typeProp.GetString() ?? "";
        return type switch
        {
            "DhInit" => await HandleDhInitAsync(doc),
            "DhResponse" => await HandleDhResponseAsync(doc),
            "Message" => await HandleMessageAsync(doc),
            _ => true
        };
    }

    private static BigInteger ParseUnsignedBigInteger(string hex)
    {
        if (string.IsNullOrWhiteSpace(hex))
            return BigInteger.Zero;
        if (!hex.StartsWith("0", StringComparison.Ordinal))
            hex = "0" + hex;
        return BigInteger.Parse(hex, NumberStyles.HexNumber);
    }

    public async Task<bool> HandleDhInitAsync(JsonDocument doc)
    {
        try
        {
            string fromUser = doc.RootElement.GetProperty("From").GetString() ?? "";
            if (!string.Equals(fromUser, _peerUsername, StringComparison.OrdinalIgnoreCase))
                return true;

            var data = doc.RootElement.GetProperty("Data");
            string? incomingRoomId = data.TryGetProperty("RoomId", out var rProp) ? rProp.GetString() : null;
            if (string.IsNullOrWhiteSpace(incomingRoomId) ||
                (!string.IsNullOrWhiteSpace(_roomId) && !string.Equals(incomingRoomId, _roomId, StringComparison.OrdinalIgnoreCase)))
            {
                return true;
            }

            // Разрешение одновременного DhInit без взаимной перезаписи: меньший по алфавиту логин остаётся инициатором
            if (_dhCtx is not null && _isDhInitiator &&
                string.Compare(_myUsername, _peerUsername, StringComparison.OrdinalIgnoreCase) < 0)
            {
                return true;
            }

            if (_dispatcher.TryRemovePendingDh(_peerUsername, _roomId, out var pending))
            {
                if (!ReferenceEquals(pending?.Context, _dhCtx))
                    pending?.Context.Dispose();
            }

            string peerKeyHex = data.GetProperty("PublicKeyHex").GetString() ?? "";
            var peerKey = ParseUnsignedBigInteger(peerKeyHex);

            var incomingAlg = (AlgorithmType)data.GetProperty("Algorithm").GetInt32();
            var incomingMode = (CipherModeDto)data.GetProperty("Mode").GetInt32();
            var incomingPadding = (PaddingModeDto)data.GetProperty("Padding").GetInt32();

            var rooms = await _api.GetChatRoomsAsync();
            ChatRoomDto? authoritativeRoom = null;
            foreach (var r in rooms)
            {
                if (r.IsActive && string.Equals(r.RoomId, incomingRoomId, StringComparison.OrdinalIgnoreCase))
                {
                    authoritativeRoom = r;
                    break;
                }
            }

            if (authoritativeRoom is null ||
                incomingAlg != authoritativeRoom.Algorithm ||
                incomingMode != authoritativeRoom.Mode ||
                incomingPadding != authoritativeRoom.Padding)
            {
                await Dispatcher.UIThread.InvokeAsync(() =>
                {
                    SessionStatus = "⚠️ Отклонён DH-запрос: криптопараметры не совпадают с политикой комнаты на сервере.";
                    SessionStatusColor = "#EF4444";
                });
                return true;
            }

            _algorithm = incomingAlg;
            _mode = incomingMode;
            _padding = incomingPadding;

            _dhCtx?.Dispose();
            _dhCtx = new DiffieHellmanContext();
            _isDhInitiator = false;
            byte[] fullKey = _dhCtx.DeriveSymmetricKey(peerKey, 64);
            string pubHex = "0" + _dhCtx.PublicKey.ToString("X");

            try
            {
                string effectiveRoomId = incomingRoomId ?? _roomId ?? "";
                await _db.SaveSessionAsync(_peerUsername, (byte[])fullKey.Clone(), _algorithm, _mode, _padding, effectiveRoomId);
                await _api.RespondDhAsync(new DhResponseMessage(fromUser, pubHex, effectiveRoomId));

                await Dispatcher.UIThread.InvokeAsync(() =>
                {
                    ApplySessionKey(fullKey, verified: false);
                    RefreshInspectorMetadata(_algorithm, _mode, _padding, clearPacketTelemetry: true);
                    ChatTitle = $"Чат с {_peerUsername} ({_algorithm}/{_mode}/{_padding})";
                });
                return true;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(fullKey);
            }
        }
        catch (Exception ex)
        {
            await Dispatcher.UIThread.InvokeAsync(() =>
            {
                SessionStatus = $"Ошибка DH Init: {ex.Message}";
                SessionStatusColor = "#EF4444";
            });
            return false;
        }
    }

    public async Task<bool> HandleDhResponseAsync(JsonDocument doc)
    {
        try
        {
            string fromUser = doc.RootElement.GetProperty("From").GetString() ?? "";
            if (!string.Equals(fromUser, _peerUsername, StringComparison.OrdinalIgnoreCase))
                return true;

            if (_dhCtx is null)
                return true;

            var data = doc.RootElement.GetProperty("Data");
            string? incomingRoomId = data.TryGetProperty("RoomId", out var rProp) ? rProp.GetString() : null;
            if (string.IsNullOrWhiteSpace(incomingRoomId) ||
                (!string.IsNullOrWhiteSpace(_roomId) && !string.Equals(incomingRoomId, _roomId, StringComparison.OrdinalIgnoreCase)))
            {
                return true;
            }

            _dispatcher.TryRemovePendingDh(_peerUsername, _roomId, out _);
            string peerKeyHex = data.GetProperty("PublicKeyHex").GetString() ?? "";
            var peerKey = ParseUnsignedBigInteger(peerKeyHex);

            byte[] fullKey = _dhCtx.DeriveSymmetricKey(peerKey, 64);
            _isDhInitiator = false;
            try
            {
                string effectiveRoomId = incomingRoomId ?? _roomId ?? "";
                await _db.SaveSessionAsync(_peerUsername, (byte[])fullKey.Clone(), _algorithm, _mode, _padding, effectiveRoomId);

                await Dispatcher.UIThread.InvokeAsync(() =>
                {
                    ApplySessionKey(fullKey, verified: false);
                    RefreshInspectorMetadata(_algorithm, _mode, _padding, clearPacketTelemetry: true);
                    ChatTitle = $"Чат с {_peerUsername} ({_algorithm}/{_mode}/{_padding})";
                });
                return true;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(fullKey);
                _dhCtx?.Dispose();
                _dhCtx = null;
            }
        }
        catch (Exception ex)
        {
            await Dispatcher.UIThread.InvokeAsync(() =>
            {
                SessionStatus = $"Ошибка DH Response: {ex.Message}";
                SessionStatusColor = "#EF4444";
            });
            return false;
        }
    }

    public async Task<bool> HandleMessageAsync(JsonDocument doc)
    {
        if (_sessionKey is null)
        {
            try { await _initTask; } catch { }
        }

        if (_sessionKey is null || _encKey is null || _macKey is null)
            return false;

        var msgData = doc.RootElement.GetProperty("Data");
        var msg = JsonSerializer.Deserialize<EncryptedPayloadMessage>(msgData.GetRawText());
        if (msg is null)
            return true;

        if (!string.IsNullOrWhiteSpace(_roomId) &&
            !string.Equals(msg.RoomId, _roomId, StringComparison.OrdinalIgnoreCase))
        {
            await Dispatcher.UIThread.InvokeAsync(() =>
            {
                SessionStatus = "⚠️ Отброшен пакет с несовпадающим RoomId.";
                SessionStatusColor = "#EF4444";
            });
            return true;
        }

        // Обязательная проверка канонического HMAC на КАЖДОМ сообщении/чанке ДО буферизации!
        if (!CryptoService.VerifyCanonicalHmac(_macKey, msg))
        {
            await Dispatcher.UIThread.InvokeAsync(() =>
            {
                IsReceiving = _activeReceiveCts.Count > 0;
                if (!IsReceiving) ReceiveProgress = 0;
                SessionStatus = "⚠️ Внимание: отсутствует или не совпал HMAC пакета! Отброшено.";
                SessionStatusColor = "#EF4444";
            });
            return true;
        }

        if (msg.ContentType == MessageContentType.TransferAbort)
        {
            if (!string.IsNullOrWhiteSpace(msg.TransferId))
            {
                _chunkTransfers.AbortTransfer(msg.FromUsername, msg.RoomId, msg.TransferId);
                string abortKey = ChunkTransferStore.BuildKey(msg.FromUsername, msg.RoomId, msg.TransferId);
                if (_activeReceiveCts.TryGetValue(abortKey, out var activeCts))
                {
                    try { activeCts.Cancel(); } catch { }
                }

                await Dispatcher.UIThread.InvokeAsync(() =>
                {
                    IsReceiving = _activeReceiveCts.Count > 0;
                    if (!IsReceiving) ReceiveProgress = 0;
                    SessionStatus = "ℹ️ Собеседник отменил передачу файла.";
                    SessionStatusColor = "#F59E0B";
                });
            }
            return true;
        }

        _chunkTransfers.CleanupExpired();

        byte[] ciphertext;
        EncryptedPayloadMessage finalMsg = msg;
        string? completedTransferKey = null;

        if (msg.TotalChunks > 1 && !string.IsNullOrWhiteSpace(msg.TransferId))
        {
            var outcome = _chunkTransfers.TryAddChunk(msg);
            switch (outcome.Status)
            {
                case ChunkAddStatus.Added:
                case ChunkAddStatus.DuplicateIgnored:
                    await Dispatcher.UIThread.InvokeAsync(() =>
                    {
                        IsReceiving = true;
                        ReceiveProgress = 0.5 * ((double)outcome.ReceivedCount / outcome.TotalChunks);
                        ReceiveStatusText = $"Приём фрагмента {outcome.ReceivedCount} из {outcome.TotalChunks}...";
                    });
                    return true;

                case ChunkAddStatus.InvalidParameters:
                    await Dispatcher.UIThread.InvokeAsync(() =>
                    {
                        IsReceiving = _activeReceiveCts.Count > 0;
                        SessionStatus = "⚠️ Некорректный индекс или количество фрагментов. Передача отклонена.";
                        SessionStatusColor = "#EF4444";
                    });
                    return true;

                case ChunkAddStatus.MetadataMismatch:
                    await Dispatcher.UIThread.InvokeAsync(() =>
                    {
                        IsReceiving = _activeReceiveCts.Count > 0;
                        SessionStatus = "⚠️ Несовпадение метаданных фрагментов передачи. Передача отклонена.";
                        SessionStatusColor = "#EF4444";
                    });
                    return true;

                case ChunkAddStatus.SizeLimitExceeded:
                    await Dispatcher.UIThread.InvokeAsync(() =>
                    {
                        IsReceiving = _activeReceiveCts.Count > 0;
                        if (!IsReceiving) ReceiveProgress = 0;
                        SessionStatus = "⚠️ Входящий файл превышает лимит 25 МБ и отклонён.";
                        SessionStatusColor = "#EF4444";
                    });
                    return true;

                case ChunkAddStatus.ConcurrencyLimitExceeded:
                    await Dispatcher.UIThread.InvokeAsync(() =>
                    {
                        SessionStatus = "⚠️ Превышен лимит одновременных передач файлов.";
                        SessionStatusColor = "#EF4444";
                    });
                    return false;

                case ChunkAddStatus.Completed:
                    ciphertext = outcome.AssembledCiphertext!;
                    finalMsg = outcome.FinalMetadata!;
                    completedTransferKey = outcome.TransferKey;
                    break;

                default:
                    return true;
            }
        }
        else
        {
            ciphertext = Convert.FromBase64String(msg.PayloadBase64);
            if (ciphertext.Length > MessageDispatcher.MaxFileSizeBytes)
            {
                await Dispatcher.UIThread.InvokeAsync(() =>
                {
                    SessionStatus = "⚠️ Входящий пакет превышает допустимый размер.";
                    SessionStatusColor = "#EF4444";
                });
                return true;
            }
        }

        byte[] iv;
        byte[]? captionCiphertext = null;
        byte[]? captionIv = null;
        try
        {
            iv = Convert.FromBase64String(finalMsg.IvBase64);
            if (!string.IsNullOrWhiteSpace(finalMsg.EncryptedCaptionBase64))
            {
                if (string.IsNullOrWhiteSpace(finalMsg.CaptionIvBase64))
                {
                    _chunkTransfers.AbortTransferByKey(completedTransferKey);
                    await Dispatcher.UIThread.InvokeAsync(() =>
                    {
                        SessionStatus = "⚠️ Отброшено: у зашифрованной подписи отсутствует CaptionIv.";
                        SessionStatusColor = "#EF4444";
                    });
                    return true;
                }
                captionCiphertext = Convert.FromBase64String(finalMsg.EncryptedCaptionBase64);
                captionIv = Convert.FromBase64String(finalMsg.CaptionIvBase64);
            }
        }
        catch (FormatException)
        {
            _chunkTransfers.AbortTransferByKey(completedTransferKey);
            return true;
        }

        bool isHeavyDecrypt = finalMsg.ContentType is MessageContentType.File or MessageContentType.Image || ciphertext.Length > 16 * 1024;
        string receiveKey = ChunkTransferStore.BuildKey(
            finalMsg.FromUsername,
            finalMsg.RoomId,
            string.IsNullOrWhiteSpace(finalMsg.TransferId) ? $"single:{Guid.NewGuid():N}" : finalMsg.TransferId);

        var cts = new CancellationTokenSource();
        if (_activeReceiveCts.TryRemove(receiveKey, out var staleCts))
        {
            staleCts.Dispose();
        }
        _activeReceiveCts[receiveKey] = cts;

        if (isHeavyDecrypt)
        {
            await Dispatcher.UIThread.InvokeAsync(() =>
            {
                IsReceiving = true;
                ReceiveStatusText = $"Расшифрование ({finalMsg.Algorithm}/{finalMsg.Mode})...";
                if (finalMsg.TotalChunks <= 1)
                    ReceiveProgress = 0;
            });
        }

        double baseProgress = finalMsg.TotalChunks > 1 ? 0.5 : 0.0;
        double spanProgress = finalMsg.TotalChunks > 1 ? 0.5 : 1.0;

        var progressReporter = new Progress<double>(p =>
        {
            if (isHeavyDecrypt)
            {
                ReceiveProgress = baseProgress + p * spanProgress;
            }
        });

        var sw = Stopwatch.StartNew();
        byte[] plainBytes;
        try
        {
            byte[] encKeyCopy = (byte[])_encKey.Clone();
            try
            {
                plainBytes = await Task.Run(() =>
                    CryptoService.Decrypt(
                        encKeyCopy,
                        finalMsg.Algorithm,
                        finalMsg.Mode,
                        finalMsg.Padding,
                        ciphertext,
                        iv,
                        progressReporter,
                        cts.Token,
                        finalMsg.OriginalLength), cts.Token);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(encKeyCopy);
            }
            sw.Stop();
        }
        catch (OperationCanceledException)
        {
            _chunkTransfers.AbortTransferByKey(completedTransferKey);
            await Dispatcher.UIThread.InvokeAsync(() =>
            {
                SessionStatus = "Приём/расшифрование отменено.";
            });
            return true;
        }
        catch (Exception ex)
        {
            _chunkTransfers.AbortTransferByKey(completedTransferKey);
            await Dispatcher.UIThread.InvokeAsync(() =>
            {
                SessionStatus = $"Ошибка расшифрования: {ex.Message}";
                SessionStatusColor = "#EF4444";
            });
            return true;
        }
        finally
        {
            _activeReceiveCts.TryRemove(new KeyValuePair<string, CancellationTokenSource>(receiveKey, cts));
            cts.Dispose();
            if (isHeavyDecrypt)
            {
                await Dispatcher.UIThread.InvokeAsync(() =>
                {
                    IsReceiving = _activeReceiveCts.Count > 0;
                    if (!IsReceiving)
                        ReceiveProgress = 0;
                });
            }
        }

        UpdateInspector(finalMsg.Algorithm, finalMsg.Mode, finalMsg.Padding, iv, ciphertext, finalMsg.HmacBase64, sw.Elapsed.TotalMilliseconds);

        string? caption = null;
        if (captionCiphertext is not null && captionIv is not null && _encKey is not null)
        {
            try
            {
                byte[] plainCaption = CryptoService.Decrypt(_encKey, finalMsg.Algorithm, finalMsg.Mode, finalMsg.Padding, captionCiphertext, captionIv);
                caption = Encoding.UTF8.GetString(plainCaption);
            }
            catch (Exception ex)
            {
                await Dispatcher.UIThread.InvokeAsync(() =>
                {
                    SessionStatus = $"⚠️ Ошибка расшифрования подписи: {ex.Message}";
                    SessionStatusColor = "#F59E0B";
                });
            }
        }

        string? effectiveRoom = string.IsNullOrWhiteSpace(finalMsg.RoomId) ? _roomId : finalMsg.RoomId;

        try
        {
            if (finalMsg.ContentType == MessageContentType.ReadReceipt)
            {
                string marker = Encoding.UTF8.GetString(plainBytes);
                if (marker == "READ")
                {
                    await _db.MarkOutgoingAsReadAsync(_peerUsername, effectiveRoom);
                    await Dispatcher.UIThread.InvokeAsync(() =>
                    {
                        foreach (var m in Messages)
                        {
                            if (m.IsOutgoing && !m.IsRead)
                            {
                                m.IsRead = true;
                            }
                        }
                    });
                }
                _chunkTransfers.CompleteTransfer(completedTransferKey);
                return true;
            }

            if (finalMsg.ContentType == MessageContentType.ClearHistory)
            {
                string marker = Encoding.UTF8.GetString(plainBytes);
                if (marker == "CLEAR")
                {
                    await _db.ClearMessagesAsync(_peerUsername, effectiveRoom);
                    await Dispatcher.UIThread.InvokeAsync(() =>
                    {
                        foreach (var m in Messages) m.Dispose();
                        Messages.Clear();
                        SessionStatus = "История переписки очищена собеседником.";
                    });
                }
                _chunkTransfers.CompleteTransfer(completedTransferKey);
                return true;
            }

            if (finalMsg.ContentType == MessageContentType.Text)
            {
                string display = Encoding.UTF8.GetString(plainBytes);
                await _db.SaveMessageAsync(_peerUsername, false, display, null, MessageContentType.Text, isRead: true, roomId: effectiveRoom);
                _chunkTransfers.CompleteTransfer(completedTransferKey);

                await Dispatcher.UIThread.InvokeAsync(() =>
                {
                    Messages.Add(new ChatMessageItem(false, display, DateTime.Now, MessageContentType.Text, isRead: true));
                });

                await SendReadReceiptAsync();
                return true;
            }
            else
            {
                string outDir = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "Downloads");
                Directory.CreateDirectory(outDir);

                string rawName = finalMsg.FileName ?? "received_file.bin";
                string safeName = Path.GetFileName(rawName);
                if (string.IsNullOrWhiteSpace(safeName))
                    safeName = "received_file.bin";

                string outPath = Path.Combine(outDir, safeName);
                if (File.Exists(outPath))
                {
                    string ext = Path.GetExtension(safeName);
                    string nameWithoutExt = Path.GetFileNameWithoutExtension(safeName);
                    outPath = Path.Combine(outDir, $"{nameWithoutExt}_{DateTime.UtcNow:yyyyMMddHHmmssfff}{ext}");
                }

                await File.WriteAllBytesAsync(outPath, plainBytes);
                try
                {
                    await _db.SaveMessageAsync(_peerUsername, false, caption, outPath, finalMsg.ContentType, isRead: true, roomId: effectiveRoom);
                }
                catch
                {
                    try { File.Delete(outPath); } catch { }
                    throw;
                }
                _chunkTransfers.CompleteTransfer(completedTransferKey);

                await Dispatcher.UIThread.InvokeAsync(() =>
                {
                    Messages.Add(new ChatMessageItem(false, caption ?? "", DateTime.Now, finalMsg.ContentType, outPath, isRead: true));
                });

                await SendReadReceiptAsync();
                return true;
            }
        }
        catch (Exception ex)
        {
            await Dispatcher.UIThread.InvokeAsync(() =>
            {
                SessionStatus = $"⚠️ Ошибка сохранения принятого сообщения: {ex.Message}";
                SessionStatusColor = "#EF4444";
            });
            return false;
        }
    }

    public async Task SendReadReceiptAsync()
    {
        if (_sessionKey is null || _encKey is null || _macKey is null)
            return;

        try
        {
            int blockSize = _algorithm == AlgorithmType.Rc5 ? 8 : 16;
            byte[] iv = RandomNumberGenerator.GetBytes(blockSize);
            byte[] plainBytes = Encoding.UTF8.GetBytes("READ");
            byte[] ciphertext = CryptoService.Encrypt(_encKey, _algorithm, _mode, _padding, plainBytes, iv);

            var msgBase = new EncryptedPayloadMessage(
                _myUsername,
                _peerUsername,
                _algorithm,
                _mode,
                _padding,
                Convert.ToBase64String(iv),
                Convert.ToBase64String(ciphertext),
                MessageContentType.ReadReceipt,
                null,
                null,
                null,
                null,
                0,
                1,
                _roomId,
                null,
                plainBytes.Length);

            string hmac = CryptoService.ComputeCanonicalHmac(_macKey, msgBase);
            await _api.SendMessageAsync(msgBase with { HmacBase64 = hmac });
        }
        catch (Exception ex)
        {
            Debug.WriteLine($"[SendReadReceipt Error]: {ex.Message}");
        }
    }

    [RelayCommand]
    private async Task LeaveRoomAsync()
    {
        if (!string.IsNullOrWhiteSpace(_roomId))
        {
            try
            {
                await _api.LeaveChatRoomAsync(_roomId);
            }
            catch (Exception ex)
            {
                SessionStatus = $"Ошибка отключения от комнаты: {ex.Message}";
            }
        }
        _onBack?.Invoke();
    }

    [RelayCommand]
    private async Task CloseRoomAsync()
    {
        if (!IsRoomActive)
            return;

        if (!string.IsNullOrWhiteSpace(_roomId))
        {
            try
            {
                await _api.CloseChatRoomAsync(_roomId);
            }
            catch (Exception ex)
            {
                SessionStatus = $"Ошибка закрытия комнаты: {ex.Message}";
                SessionStatusColor = "#EF4444";
                return;
            }
        }
        IsRoomActive = false;
        await _db.DeleteSessionAsync(_peerUsername, _roomId);
        await _db.ClearMessagesAsync(_peerUsername, _roomId);
        foreach (var m in Messages)
            m.Dispose();
        Messages.Clear();
        ClearSessionKeys();
        _onRoomClosed?.Invoke();
    }

    [RelayCommand]
    private async Task SendTextAsync()
    {
        if (!IsRoomActive || _sessionKey is null || _encKey is null || _macKey is null)
            return;

        if (HasAttachedFile)
        {
            string filePath = AttachedFilePath!;
            string? caption = string.IsNullOrWhiteSpace(InputText) ? null : InputText.Trim();
            AttachedFilePath = null;
            InputText = "";

            var contentType = IsImageFile(filePath) ? MessageContentType.Image : MessageContentType.File;
            await SendBinaryFileAsync(filePath, contentType, caption);
            return;
        }

        if (string.IsNullOrWhiteSpace(InputText))
            return;

        string currentText = InputText.Trim();
        InputText = "";

        try
        {
            int blockSize = _algorithm == AlgorithmType.Rc5 ? 8 : 16;
            byte[] iv = RandomNumberGenerator.GetBytes(blockSize);
            byte[] plainBytes = Encoding.UTF8.GetBytes(currentText);

            var sw = Stopwatch.StartNew();
            byte[] ciphertext = CryptoService.Encrypt(_encKey, _algorithm, _mode, _padding, plainBytes, iv);
            sw.Stop();

            var msgBase = new EncryptedPayloadMessage(
                _myUsername,
                _peerUsername,
                _algorithm,
                _mode,
                _padding,
                Convert.ToBase64String(iv),
                Convert.ToBase64String(ciphertext),
                MessageContentType.Text,
                null,
                null,
                null,
                null,
                0,
                1,
                _roomId,
                null,
                plainBytes.Length);

            string hmac = CryptoService.ComputeCanonicalHmac(_macKey, msgBase);
            UpdateInspector(_algorithm, _mode, _padding, iv, ciphertext, hmac, sw.Elapsed.TotalMilliseconds);

            await _api.SendMessageAsync(msgBase with { HmacBase64 = hmac });
            await _db.SaveMessageAsync(_peerUsername, true, currentText, null, MessageContentType.Text, isRead: false, roomId: _roomId);

            Messages.Add(new ChatMessageItem(true, currentText, DateTime.Now, MessageContentType.Text, null, isRead: false));
        }
        catch (Exception ex)
        {
            SessionStatus = $"Ошибка отправки: {ex.Message}";
            SessionStatusColor = "#EF4444";
        }
    }

    public async Task SendBinaryFileAsync(string filePath, MessageContentType contentType, string? caption = null)
    {
        if (!IsRoomActive || _sessionKey is null || _encKey is null || _macKey is null || !File.Exists(filePath))
            return;

        var info = new FileInfo(filePath);
        if (info.Length > MessageDispatcher.MaxFileSizeBytes)
        {
            SessionStatus = $"Файл превышает максимальный размер {MessageDispatcher.MaxFileSizeBytes / (1024 * 1024)} МБ.";
            SessionStatusColor = "#EF4444";
            return;
        }

        IsSending = true;
        Progress = 0;
        SendStatusText = "Шифрование файла...";
        var sendCts = new CancellationTokenSource();
        var prevSend = Interlocked.Exchange(ref _sendCts, sendCts);
        prevSend?.Cancel();
        prevSend?.Dispose();

        try
        {
            byte[] plainBytes = await File.ReadAllBytesAsync(filePath, sendCts.Token);
            int blockSize = _algorithm == AlgorithmType.Rc5 ? 8 : 16;
            byte[] iv = RandomNumberGenerator.GetBytes(blockSize);

            var progressReporter = new Progress<double>(p => Progress = p * 0.5);
            var sw = Stopwatch.StartNew();

            byte[] ciphertext = await Task.Run(() =>
                CryptoService.Encrypt(
                    _encKey,
                    _algorithm,
                    _mode,
                    _padding,
                    plainBytes,
                    iv,
                    progressReporter,
                    sendCts.Token), sendCts.Token);
            sw.Stop();

            byte[]? captionCiphertext = null;
            string? encCaptionBase64 = null;
            string? captionIvBase64 = null;
            if (!string.IsNullOrWhiteSpace(caption))
            {
                byte[] captionIv = RandomNumberGenerator.GetBytes(blockSize);
                byte[] captionBytes = Encoding.UTF8.GetBytes(caption);
                captionCiphertext = CryptoService.Encrypt(
                    _encKey,
                    _algorithm,
                    _mode,
                    _padding,
                    captionBytes,
                    captionIv);
                encCaptionBase64 = Convert.ToBase64String(captionCiphertext);
                captionIvBase64 = Convert.ToBase64String(captionIv);
            }

            string fileName = Path.GetFileName(filePath);
            string ivBase64 = Convert.ToBase64String(iv);

            int totalChunks = Math.Max(1, (ciphertext.Length + ChunkSizeBytes - 1) / ChunkSizeBytes);
            string? transferId = totalChunks > 1 ? Guid.NewGuid().ToString("N") : null;
            _activeSendTransferId = transferId;
            string lastHmac = "";

            for (int chunkIdx = 0; chunkIdx < totalChunks; chunkIdx++)
            {
                sendCts.Token.ThrowIfCancellationRequested();

                int offset = chunkIdx * ChunkSizeBytes;
                int len = Math.Min(ChunkSizeBytes, ciphertext.Length - offset);
                string chunkBase64 = Convert.ToBase64String(ciphertext, offset, len);

                bool isLast = chunkIdx == totalChunks - 1;
                SendStatusText = totalChunks > 1
                    ? $"Передача фрагмента {chunkIdx + 1}/{totalChunks} в RabbitMQ..."
                    : "Передача в RabbitMQ...";

                var msgBase = new EncryptedPayloadMessage(
                    _myUsername,
                    _peerUsername,
                    _algorithm,
                    _mode,
                    _padding,
                    ivBase64,
                    chunkBase64,
                    contentType,
                    fileName,
                    null,
                    isLast ? encCaptionBase64 : null,
                    transferId,
                    chunkIdx,
                    totalChunks,
                    _roomId,
                    isLast ? captionIvBase64 : null,
                    plainBytes.Length);

                lastHmac = CryptoService.ComputeCanonicalHmac(_macKey, msgBase);
                await _api.SendMessageAsync(msgBase with { HmacBase64 = lastHmac }, sendCts.Token);
                Progress = 0.5 + 0.5 * ((double)(chunkIdx + 1) / totalChunks);
            }

            UpdateInspector(_algorithm, _mode, _padding, iv, ciphertext, lastHmac, sw.Elapsed.TotalMilliseconds);

            await _db.SaveMessageAsync(_peerUsername, true, caption, filePath, contentType, isRead: false, roomId: _roomId);
            Messages.Add(new ChatMessageItem(true, caption ?? "", DateTime.Now, contentType, filePath, isRead: false));
        }
        catch (OperationCanceledException)
        {
            if (!string.IsNullOrWhiteSpace(_activeSendTransferId))
            {
                await SendTransferAbortAsync(_activeSendTransferId);
            }
            SessionStatus = "Шифрование / отправка файла отменены.";
        }
        catch (Exception ex)
        {
            SessionStatus = $"Ошибка отправки файла: {ex.Message}";
            SessionStatusColor = "#EF4444";
        }
        finally
        {
            _activeSendTransferId = null;
            IsSending = false;
            Progress = 0;
            if (ReferenceEquals(_sendCts, sendCts))
                _sendCts = null;
            sendCts.Dispose();
        }
    }

    private async Task SendTransferAbortAsync(string transferId)
    {
        if (_encKey is null || _macKey is null || string.IsNullOrWhiteSpace(_roomId))
            return;

        try
        {
            int blockSize = _algorithm == AlgorithmType.Rc5 ? 8 : 16;
            byte[] iv = RandomNumberGenerator.GetBytes(blockSize);
            byte[] abortBytes = Encoding.UTF8.GetBytes("ABORT");
            byte[] ct = CryptoService.Encrypt(_encKey, _algorithm, _mode, _padding, abortBytes, iv);

            var abortBase = new EncryptedPayloadMessage(
                _myUsername,
                _peerUsername,
                _algorithm,
                _mode,
                _padding,
                Convert.ToBase64String(iv),
                Convert.ToBase64String(ct),
                MessageContentType.TransferAbort,
                null,
                null,
                null,
                transferId,
                0,
                1,
                _roomId,
                null,
                abortBytes.Length);

            string hmac = CryptoService.ComputeCanonicalHmac(_macKey, abortBase);
            await _api.SendMessageAsync(abortBase with { HmacBase64 = hmac });
        }
        catch (Exception ex)
        {
            Debug.WriteLine($"[SendTransferAbort Error]: {ex.Message}");
        }
    }

    [RelayCommand]
    private void CancelSending()
    {
        _sendCts?.Cancel();
    }

    [RelayCommand]
    private void CancelReceiving()
    {
        foreach (var kv in _activeReceiveCts)
        {
            try { kv.Value.Cancel(); } catch { }
        }
        _chunkTransfers.AbortTransfersForPeer(_peerUsername, _roomId);
        IsReceiving = false;
        ReceiveProgress = 0;
        SessionStatus = "Приём / расшифрование отменено пользователем.";
    }

    public async Task ChangeCipherAsync(AlgorithmType newAlg, CipherModeDto newMode, PaddingModeDto newPadding)
    {
        if (!IsRoomActive)
            return;
        try
        {
            _algorithm = newAlg;
            _mode = newMode;
            _padding = newPadding;

            ChatTitle = $"Чат с {_peerUsername} ({_algorithm}/{_mode}/{_padding})";
            SessionStatus = $"Смена шифра на {_algorithm}/{_mode}... Выработка ключей...";
            SessionStatusColor = "#F59E0B";
            RefreshInspectorMetadata(_algorithm, _mode, _padding, clearPacketTelemetry: true);

            await _db.DeleteSessionAsync(_peerUsername, _roomId);
            ClearSessionKeys();
            _lastKnownFingerprint = null;
            IsFingerprintVerified = false;

            _dhCtx = await Task.Run(() => new DiffieHellmanContext());
            _isDhInitiator = true;
            _dispatcher.RegisterPendingDh(_peerUsername, new PendingDhState(_dhCtx, _algorithm, _mode, _padding, _roomId));

            string pubHex = "0" + _dhCtx.PublicKey.ToString("X");
            SessionStatus = $"Согласование нового шифра ({_algorithm}/{_mode})...";

            await _api.CreateChatRoomAsync(new CreateChatRoomRequest(
                _peerUsername,
                _algorithm,
                _mode,
                _padding));

            await _api.InitDhAsync(new DhInitRequest(
                _peerUsername,
                pubHex,
                _algorithm,
                _mode,
                _padding,
                _roomId));
        }
        catch (Exception ex)
        {
            SessionStatus = $"Ошибка смены шифра: {ex.Message}";
            SessionStatusColor = "#EF4444";
        }
    }

    [RelayCommand]
    private async Task ResetSessionAsync()
    {
        await _db.DeleteSessionAsync(_peerUsername, _roomId);
        ClearSessionKeys();
        IsFingerprintVerified = false;
        SessionStatus = "Сессия сброшена. Повторное согласование ключей...";
        SessionStatusColor = "#F59E0B";
        await InitSessionAsync();
    }

    [RelayCommand]
    private async Task ClearHistoryAsync()
    {
        if (!IsRoomActive)
            return;

        await _db.ClearMessagesAsync(_peerUsername, _roomId);
        foreach (var m in Messages)
            m.Dispose();
        Messages.Clear();

        if (_encKey is not null && _macKey is not null)
        {
            try
            {
                int blockSize = _algorithm == AlgorithmType.Rc5 ? 8 : 16;
                byte[] iv = RandomNumberGenerator.GetBytes(blockSize);
                byte[] dummy = Encoding.UTF8.GetBytes("CLEAR");
                byte[] ciphertext = CryptoService.Encrypt(
                    _encKey,
                    _algorithm,
                    _mode,
                    _padding,
                    dummy,
                    iv);

                var msgBase = new EncryptedPayloadMessage(
                    _myUsername,
                    _peerUsername,
                    _algorithm,
                    _mode,
                    _padding,
                    Convert.ToBase64String(iv),
                    Convert.ToBase64String(ciphertext),
                    MessageContentType.ClearHistory,
                    null,
                    null,
                    null,
                    null,
                    0,
                    1,
                    _roomId,
                    null,
                    dummy.Length);

                string hmac = CryptoService.ComputeCanonicalHmac(_macKey, msgBase);
                await _api.SendMessageAsync(msgBase with { HmacBase64 = hmac });
            }
            catch (Exception ex)
            {
                SessionStatus = $"История удалена локально; ошибка уведомления собеседника: {ex.Message}";
            }
        }
    }

    public void Dispose()
    {
        _dispatcher.UnregisterChat(_peerUsername);
        _sendCts?.Cancel();
        _sendCts?.Dispose();
        foreach (var kv in _activeReceiveCts)
        {
            try { kv.Value.Cancel(); } catch { }
            kv.Value.Dispose();
        }
        _activeReceiveCts.Clear();
        ClearSessionKeys(keepPendingDh: _dispatcher.HasPendingDh(_peerUsername, _roomId));
        foreach (var m in Messages)
        {
            m.Dispose();
        }
    }
}

public sealed partial class ChatMessageItem : ObservableObject, IDisposable
{
    public bool IsOutgoing { get; }
    public string Text { get; }
    public DateTime Time { get; }
    public MessageContentType ContentType { get; }
    public string? FilePath { get; }
    public Bitmap? ImageBitmap { get; }
    public bool HasImage => ImageBitmap is not null;
    public bool IsFile => ContentType == MessageContentType.File && !string.IsNullOrWhiteSpace(FilePath);
    public string FileNameOnly => !string.IsNullOrWhiteSpace(FilePath) ? Path.GetFileName(FilePath) : Text;

    public bool HasCaption
    {
        get
        {
            if (string.IsNullOrWhiteSpace(Text))
                return false;

            if (ContentType == MessageContentType.Image)
            {
                string fn = FileNameOnly;
                string trimmed = Text.Trim();
                if (string.Equals(trimmed, fn, StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(trimmed, $"📷 {fn}", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(trimmed, "📷 Изображение", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(trimmed, "📷", StringComparison.OrdinalIgnoreCase))
                {
                    return false;
                }
            }
            else if (ContentType == MessageContentType.File)
            {
                string fn = FileNameOnly;
                string trimmed = Text.Trim();
                if (string.Equals(trimmed, fn, StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(trimmed, $"📁 {fn}", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(trimmed, $"📁 [Файл: {fn}]: {FilePath}", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(trimmed, $"📁 [Отправлен файл {fn}]", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(trimmed, $"📁 [Получен файл {fn}]: {FilePath}", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(trimmed, "📁 Файл", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(trimmed, "📁", StringComparison.OrdinalIgnoreCase))
                {
                    return false;
                }
            }

            return true;
        }
    }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(StatusIcon))]
    private bool _isRead;

    public string StatusIcon => IsOutgoing ? (IsRead ? "✓✓" : "✓") : "";

    public ChatMessageItem(
        bool isOutgoing,
        string text,
        DateTime time,
        MessageContentType contentType = MessageContentType.Text,
        string? filePath = null,
        bool isRead = false)
    {
        IsOutgoing = isOutgoing;
        Text = text;
        Time = time;
        ContentType = contentType;
        FilePath = filePath;
        _isRead = isRead;

        if (contentType == MessageContentType.Image && !string.IsNullOrWhiteSpace(filePath) && File.Exists(filePath))
        {
            try
            {
                ImageBitmap = new Bitmap(filePath);
            }
            catch { }
        }
    }

    public void Dispose()
    {
        ImageBitmap?.Dispose();
    }
}

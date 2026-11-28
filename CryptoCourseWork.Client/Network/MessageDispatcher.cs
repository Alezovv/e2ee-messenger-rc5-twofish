using System;
using System.Collections.Concurrent;
using System.Globalization;
using System.IO;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using CryptoCourseWork.Client.Crypto;
using CryptoCourseWork.Client.Data;
using CryptoCourseWork.Client.ViewModels;
using CryptoCourseWork.Contracts.DiffieHellman;
using CryptoCourseWork.Contracts.Enums;
using CryptoCourseWork.Contracts.Messaging;
using CryptoCourseWork.Core.DiffieHellman;

namespace CryptoCourseWork.Client.Network;

public sealed record PendingDhState(
    DiffieHellmanContext Context,
    AlgorithmType Algorithm,
    CipherModeDto Mode,
    PaddingModeDto Padding,
    string? RoomId);

public sealed class MessageDispatcher : IDisposable
{
    public const int MaxFileSizeBytes = ChunkTransferStore.MaxFileSizeBytes;
    public const int MaxChunksPerTransfer = ChunkTransferStore.MaxChunksPerTransfer;
    public const int MaxConcurrentTransfers = ChunkTransferStore.MaxConcurrentTransfers;

    private readonly ServerApiClient _api;
    private readonly LocalDatabase _db;
    private readonly string _myUsername;
    private readonly Func<string, Task> _openChatAction;
    private readonly CancellationTokenSource _cts = new();
    private int _consecutivePollErrors;
    private bool _reportedDegradedMode;

    private readonly ConcurrentDictionary<string, ChatViewModel> _activeChats =
        new(StringComparer.OrdinalIgnoreCase);

    private readonly ConcurrentDictionary<string, PendingDhState> _pendingDhRequests =
        new(StringComparer.OrdinalIgnoreCase);

    private readonly ChunkTransferStore _chunkTransfers = new();
    public ChunkTransferStore ChunkTransfers => _chunkTransfers;

    public event Action<string>? OnNotification;
    public event Action<string, string>? OnPeerNotification;
    public event Action? OnContactsOrRoomsChanged;
    public event Action<string, string>? OnChatRoomClosed;

    public MessageDispatcher(
        ServerApiClient api,
        LocalDatabase db,
        string myUsername,
        Func<string, Task> openChatAction)
    {
        _api = api;
        _db = db;
        _myUsername = myUsername;
        _openChatAction = openChatAction;

        _ = Task.Run(() => PollingLoopAsync(_cts.Token));
    }

    private static string BuildPendingDhKey(string peer, string? roomId) =>
        $"{peer.Trim().ToLowerInvariant()}@{(roomId ?? "").Trim().ToUpperInvariant()}";

    public void RegisterChat(string peer, ChatViewModel chatVm) =>
        _activeChats[peer.Trim()] = chatVm;

    public void UnregisterChat(string peer) =>
        _activeChats.TryRemove(peer.Trim(), out _);

    public bool IsChatOpen(string peer) => _activeChats.ContainsKey(peer.Trim());

    public void RegisterPendingDh(string peer, PendingDhState state) =>
        _pendingDhRequests[BuildPendingDhKey(peer, state.RoomId)] = state;

    public bool HasPendingDh(string peer, string? roomId = null) =>
        _pendingDhRequests.ContainsKey(BuildPendingDhKey(peer, roomId));

    public bool TryRemovePendingDh(string peer, string? roomId, out PendingDhState? state) =>
        _pendingDhRequests.TryRemove(BuildPendingDhKey(peer, roomId), out state);

    private async Task PollingLoopAsync(CancellationToken ct)
    {
        int consecutiveHandleFailures = 0;

        while (!ct.IsCancellationRequested)
        {
            _chunkTransfers.CleanupExpired();

            try
            {
                var poll = await _api.PollAsync(ct);
                if (_consecutivePollErrors > 0)
                {
                    _consecutivePollErrors = 0;
                    OnNotification?.Invoke("🟢 Связь с сервером восстановлена.");
                }

                if (poll is not null && !string.IsNullOrWhiteSpace(poll.EnvelopeJson))
                {
                    if (poll.IsDegradedInMemory && !_reportedDegradedMode)
                    {
                        _reportedDegradedMode = true;
                        OnNotification?.Invoke("⚠️ Сервер работает в резервном In-Memory режиме (брокер RabbitMQ недоступен).");
                    }
                    else if (!poll.IsDegradedInMemory && _reportedDegradedMode)
                    {
                        _reportedDegradedMode = false;
                        OnNotification?.Invoke("🟢 Брокер RabbitMQ подключён в штатном режиме.");
                    }

                    bool handled = await DispatchEnvelopeAsync(poll.EnvelopeJson);
                    if (!string.IsNullOrWhiteSpace(poll.DeliveryId))
                    {
                        await _api.AckMessageAsync(poll.DeliveryId, requeue: !handled, ct);
                    }

                    if (handled)
                    {
                        consecutiveHandleFailures = 0;
                        continue;
                    }

                    consecutiveHandleFailures++;
                    int backoffMs = Math.Min(3000, 300 * (1 << Math.Min(consecutiveHandleFailures - 1, 4)));
                    await Task.Delay(backoffMs, ct);
                    continue;
                }

                consecutiveHandleFailures = 0;
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                _consecutivePollErrors++;
                if (_consecutivePollErrors == 1 || _consecutivePollErrors % 10 == 0)
                {
                    OnNotification?.Invoke($"⚠️ Ошибка связи при опросе сервера: {ex.Message}");
                }
            }

            int delayMs = _consecutivePollErrors > 0
                ? Math.Min(5000, 350 * (1 << Math.Min(_consecutivePollErrors, 4)))
                : 350;
            await Task.Delay(delayMs, ct);
        }
    }

    private async Task<bool> DispatchEnvelopeAsync(string json)
    {
        try
        {
            using var doc = JsonDocument.Parse(json);
            if (doc.RootElement.ValueKind == JsonValueKind.String)
            {
                string inner = doc.RootElement.GetString() ?? "";
                if (!string.IsNullOrWhiteSpace(inner))
                {
                    using var innerDoc = JsonDocument.Parse(inner);
                    return await ProcessDocAsync(innerDoc);
                }
                return true;
            }

            return await ProcessDocAsync(doc);
        }
        catch (Exception ex)
        {
            System.Diagnostics.Debug.WriteLine($"[MessageDispatcher Error]: {ex.Message}");
            OnNotification?.Invoke($"⚠️ Ошибка обработки входящего пакета: {ex.Message}");
            return false;
        }
    }

    private async Task<bool> ProcessDocAsync(JsonDocument doc)
    {
        if (!doc.RootElement.TryGetProperty("Type", out var typeProp))
            return true;

        string type = typeProp.GetString() ?? "";
        switch (type)
        {
            case "DhInit":
                return await HandleDhInitAsync(doc);
            case "DhResponse":
                return await HandleDhResponseAsync(doc);
            case "Message":
                return await HandleMessageAsync(doc);
            case "FriendRequestReceived":
            {
                string from = doc.RootElement.GetProperty("From").GetString() ?? "";
                OnNotification?.Invoke($"👤 Новая заявка в контакты от {from}");
                OnContactsOrRoomsChanged?.Invoke();
                return true;
            }
            case "FriendRequestResponded":
            {
                string from = doc.RootElement.GetProperty("From").GetString() ?? "";
                bool accepted = doc.RootElement.TryGetProperty("Accepted", out var accProp) && accProp.GetBoolean();
                OnNotification?.Invoke(accepted
                    ? $"🤝 Пользователь {from} принял вашу заявку в контакты!"
                    : $"🚫 Пользователь {from} отклонил заявку в контакты.");
                OnContactsOrRoomsChanged?.Invoke();
                return true;
            }
            case "FriendRemoved":
            {
                string from = doc.RootElement.GetProperty("From").GetString() ?? "";
                OnNotification?.Invoke($"ℹ️ Пользователь {from} удалил вас из списка контактов.");
                OnContactsOrRoomsChanged?.Invoke();
                return true;
            }
            case "ChatRoomCreated":
            {
                string from = doc.RootElement.GetProperty("From").GetString() ?? "";
                OnNotification?.Invoke($"🔐 Пользователь {from} создал секретный чат. Нажмите «Подключиться» в списке комнат!");
                OnContactsOrRoomsChanged?.Invoke();
                return true;
            }
            case "ChatRoomJoined":
            {
                string from = doc.RootElement.GetProperty("From").GetString() ?? "";
                string roomId = doc.RootElement.TryGetProperty("RoomId", out var rProp) ? (rProp.GetString() ?? "") : "";
                if (_activeChats.TryGetValue(from, out var chat))
                {
                    chat.NotifyPeerConnectionChanged(true, roomId);
                }
                OnContactsOrRoomsChanged?.Invoke();
                return true;
            }
            case "ChatRoomLeft":
            {
                string from = doc.RootElement.GetProperty("From").GetString() ?? "";
                string roomId = doc.RootElement.TryGetProperty("RoomId", out var rProp) ? (rProp.GetString() ?? "") : "";
                if (_activeChats.TryGetValue(from, out var chat))
                {
                    chat.NotifyPeerConnectionChanged(false, roomId);
                }
                OnContactsOrRoomsChanged?.Invoke();
                return true;
            }
            case "ChatRoomClosed":
            {
                string from = doc.RootElement.GetProperty("From").GetString() ?? "";
                string roomId = doc.RootElement.TryGetProperty("RoomId", out var rProp) ? (rProp.GetString() ?? "") : "";
                string? roomScope = string.IsNullOrWhiteSpace(roomId) ? null : roomId;

                await _db.DeleteSessionAsync(from, roomScope);
                await _db.ClearMessagesAsync(from, roomScope);

                if (_activeChats.TryGetValue(from, out var chat))
                {
                    chat.NotifyRoomClosedByPeer(roomScope);
                }
                OnNotification?.Invoke($"🔒 Собеседник {from} закрыл секретный чат (ключи и переписка удалены).");
                OnChatRoomClosed?.Invoke(from, roomId);
                OnContactsOrRoomsChanged?.Invoke();
                return true;
            }
            default:
                return true;
        }
    }

    private async Task<bool> HandleDhInitAsync(JsonDocument doc)
    {
        string fromUser = doc.RootElement.GetProperty("From").GetString() ?? "";
        if (string.IsNullOrWhiteSpace(fromUser))
            return true;

        if (_activeChats.TryGetValue(fromUser, out var activeChat))
        {
            return await activeChat.DeliverEnvelopeAsync(doc);
        }

        var data = doc.RootElement.GetProperty("Data");
        string? roomId = data.TryGetProperty("RoomId", out var rProp) ? rProp.GetString() : null;
        if (string.IsNullOrWhiteSpace(roomId))
        {
            OnNotification?.Invoke($"⚠️ Отброшен запрос DH Init от {fromUser} без RoomId.");
            return true;
        }

        string pendingKey = BuildPendingDhKey(fromUser, roomId);
        if (_pendingDhRequests.ContainsKey(pendingKey) &&
            string.Compare(_myUsername, fromUser, StringComparison.OrdinalIgnoreCase) < 0)
        {
            return true;
        }

        if (_pendingDhRequests.TryRemove(pendingKey, out var yieldedPending))
        {
            yieldedPending.Context.Dispose();
        }

        string peerKeyHex = data.GetProperty("PublicKeyHex").GetString() ?? "";
        var peerKey = ParseUnsignedBigInteger(peerKeyHex);
        var alg = (AlgorithmType)data.GetProperty("Algorithm").GetInt32();
        var mode = (CipherModeDto)data.GetProperty("Mode").GetInt32();
        var padding = (PaddingModeDto)data.GetProperty("Padding").GetInt32();

        var rooms = await _api.GetChatRoomsAsync();
        ChatRoomDto? authoritativeRoom = null;
        foreach (var r in rooms)
        {
            if (r.IsActive && string.Equals(r.RoomId, roomId, StringComparison.OrdinalIgnoreCase))
            {
                authoritativeRoom = r;
                break;
            }
        }

        if (authoritativeRoom is null ||
            alg != authoritativeRoom.Algorithm ||
            mode != authoritativeRoom.Mode ||
            padding != authoritativeRoom.Padding)
        {
            OnNotification?.Invoke($"⚠️ Отклонён DH Init от {fromUser}: параметры не соответствуют политике комнаты.");
            return true;
        }

        using var dhCtx = new DiffieHellmanContext();
        byte[] sessionKey = dhCtx.DeriveSymmetricKey(peerKey, 64);

        try
        {
            await _db.SaveSessionAsync(fromUser, sessionKey, alg, mode, padding, roomId);
            await _api.RespondDhAsync(new DhResponseMessage(fromUser, "0" + dhCtx.PublicKey.ToString("X"), roomId));

            OnNotification?.Invoke($"🔒 Защищенный чат с {fromUser} ({alg}/{mode}) согласован!");
            OnPeerNotification?.Invoke(fromUser, $"🔒 Чат согласован ({alg}/{mode})");
            OnContactsOrRoomsChanged?.Invoke();
            return true;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(sessionKey);
        }
    }

    private async Task<bool> HandleDhResponseAsync(JsonDocument doc)
    {
        string fromUser = doc.RootElement.GetProperty("From").GetString() ?? "";
        if (string.IsNullOrWhiteSpace(fromUser))
            return true;

        if (_activeChats.TryGetValue(fromUser, out var activeChat))
        {
            return await activeChat.DeliverEnvelopeAsync(doc);
        }

        var data = doc.RootElement.GetProperty("Data");
        string peerKeyHex = data.GetProperty("PublicKeyHex").GetString() ?? "";
        var peerKey = ParseUnsignedBigInteger(peerKeyHex);
        string? roomId = data.TryGetProperty("RoomId", out var rProp) ? rProp.GetString() : null;
        if (string.IsNullOrWhiteSpace(roomId))
            return true;

        if (TryRemovePendingDh(fromUser, roomId, out var pending) && pending is not null)
        {
            byte[] sessionKey = pending.Context.DeriveSymmetricKey(peerKey, 64);
            try
            {
                await _db.SaveSessionAsync(fromUser, sessionKey, pending.Algorithm, pending.Mode, pending.Padding, roomId);
                OnNotification?.Invoke($"🔒 Защищенный канал с {fromUser} успешно согласован!");
                OnPeerNotification?.Invoke(fromUser, $"🔒 Чат согласован ({pending.Algorithm}/{pending.Mode})");
                OnContactsOrRoomsChanged?.Invoke();
            }
            finally
            {
                CryptographicOperations.ZeroMemory(sessionKey);
                pending.Context.Dispose();
            }
        }

        return true;
    }

    private async Task<bool> HandleMessageAsync(JsonDocument doc)
    {
        var msgData = doc.RootElement.GetProperty("Data");
        var msg = JsonSerializer.Deserialize<EncryptedPayloadMessage>(msgData.GetRawText());
        if (msg is null || string.IsNullOrWhiteSpace(msg.FromUsername))
            return true;

        string fromUser = msg.FromUsername;

        if (_activeChats.TryGetValue(fromUser, out var activeChat))
        {
            return await activeChat.DeliverEnvelopeAsync(doc);
        }

        if (string.IsNullOrWhiteSpace(msg.RoomId))
        {
            OnNotification?.Invoke($"⚠️ Сообщение от {fromUser} без RoomId отброшено.");
            return true;
        }

        // Жёсткая привязка поиска сеансового ключа к (PeerUsername, RoomId)
        var session = await _db.GetSessionAsync(fromUser, msg.RoomId);
        if (session is null)
            return false; // Сессия для новой комнаты возможно ещё досохраняется - requeue

        if (!string.Equals(msg.RoomId, session.RoomId, StringComparison.OrdinalIgnoreCase))
        {
            OnNotification?.Invoke($"⚠️ Сообщение от {fromUser} с неверным RoomId отброшено.");
            return true;
        }

        CryptoService.DeriveKeys(session.Key, session.Alg, out byte[] encKey, out byte[] macKey, session.RoomId);
        try
        {
            // Обязательная проверка канонического HMAC до любой обработки/буферизации
            if (!CryptoService.VerifyCanonicalHmac(macKey, msg))
            {
                OnNotification?.Invoke($"⚠️ Внимание: подпись HMAC от {fromUser} отсутствует или не совпала! Пакет отброшен.");
                return true;
            }

            if (msg.ContentType == MessageContentType.TransferAbort)
            {
                if (!string.IsNullOrWhiteSpace(msg.TransferId))
                {
                    _chunkTransfers.AbortTransfer(fromUser, msg.RoomId, msg.TransferId);
                    OnNotification?.Invoke($"ℹ️ Собеседник {fromUser} отменил передачу файла.");
                }
                return true;
            }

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
                        return true;
                    case ChunkAddStatus.InvalidParameters:
                    case ChunkAddStatus.MetadataMismatch:
                        OnNotification?.Invoke($"⚠️ Некорректные или противоречивые метаданные фрагмента от {fromUser}. Передача отброшена.");
                        return true;
                    case ChunkAddStatus.SizeLimitExceeded:
                        OnNotification?.Invoke($"⚠️ Файл от {fromUser} превышает лимит {MaxFileSizeBytes / (1024 * 1024)} МБ.");
                        return true;
                    case ChunkAddStatus.ConcurrencyLimitExceeded:
                        OnNotification?.Invoke($"⚠️ Превышен лимит одновременных передач от {fromUser}.");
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
                if (ciphertext.Length > MaxFileSizeBytes)
                {
                    OnNotification?.Invoke($"⚠️ Сообщение от {fromUser} превышает допустимый размер.");
                    return true;
                }
            }

            byte[] iv;
            try
            {
                iv = Convert.FromBase64String(finalMsg.IvBase64);
            }
            catch (FormatException)
            {
                _chunkTransfers.AbortTransferByKey(completedTransferKey);
                return true;
            }
            var ct = finalMsg.ContentType;

            byte[] plainBytes;
            try
            {
                plainBytes = CryptoService.Decrypt(
                    encKey,
                    finalMsg.Algorithm,
                    finalMsg.Mode,
                    finalMsg.Padding,
                    ciphertext,
                    iv,
                    originalLength: finalMsg.OriginalLength);
            }
            catch (Exception ex)
            {
                _chunkTransfers.AbortTransferByKey(completedTransferKey);
                OnNotification?.Invoke($"⚠️ Ошибка расшифрования от {fromUser}: {ex.Message}");
                return true;
            }

            string? caption = null;
            if (!string.IsNullOrWhiteSpace(finalMsg.EncryptedCaptionBase64))
            {
                if (string.IsNullOrWhiteSpace(finalMsg.CaptionIvBase64))
                {
                    _chunkTransfers.AbortTransferByKey(completedTransferKey);
                    OnNotification?.Invoke($"⚠️ Подпись файла от {fromUser} не содержит отдельный CaptionIv.");
                    return true;
                }
                try
                {
                    byte[] captionIv = Convert.FromBase64String(finalMsg.CaptionIvBase64);
                    byte[] captionCiphertext = Convert.FromBase64String(finalMsg.EncryptedCaptionBase64);
                    byte[] plainCaption = CryptoService.Decrypt(encKey, finalMsg.Algorithm, finalMsg.Mode, finalMsg.Padding, captionCiphertext, captionIv);
                    caption = Encoding.UTF8.GetString(plainCaption);
                }
                catch (Exception ex)
                {
                    OnNotification?.Invoke($"⚠️ Не удалось расшифровать подпись файла от {fromUser}: {ex.Message}");
                }
            }

            if (ct == MessageContentType.ReadReceipt)
            {
                await _db.MarkOutgoingAsReadAsync(fromUser, msg.RoomId);
                _chunkTransfers.CompleteTransfer(completedTransferKey);
                return true;
            }

            if (ct == MessageContentType.ClearHistory)
            {
                string marker = Encoding.UTF8.GetString(plainBytes);
                if (marker == "CLEAR")
                {
                    await _db.ClearMessagesAsync(fromUser, msg.RoomId);
                    OnNotification?.Invoke($"🗑️ Собеседник {fromUser} очистил историю переписки.");
                }
                _chunkTransfers.CompleteTransfer(completedTransferKey);
                return true;
            }

            string preview;
            if (ct == MessageContentType.Text)
            {
                preview = Encoding.UTF8.GetString(plainBytes);
                await _db.SaveMessageAsync(fromUser, false, preview, null, MessageContentType.Text, isRead: false, roomId: msg.RoomId);
                _chunkTransfers.CompleteTransfer(completedTransferKey);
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
                    string nameWithoutExt = Path.GetFileNameWithoutExtension(safeName);
                    string ext = Path.GetExtension(safeName);
                    safeName = $"{nameWithoutExt}_{DateTime.Now:yyyyMMdd_HHmmssfff}{ext}";
                    outPath = Path.Combine(outDir, safeName);
                }

                await File.WriteAllBytesAsync(outPath, plainBytes);
                try
                {
                    await _db.SaveMessageAsync(fromUser, false, caption, outPath, ct, isRead: false, roomId: msg.RoomId);
                }
                catch
                {
                    try { File.Delete(outPath); } catch { }
                    throw;
                }
                _chunkTransfers.CompleteTransfer(completedTransferKey);

                preview = ct == MessageContentType.Image
                    ? (!string.IsNullOrWhiteSpace(caption) ? $"📷 {caption}" : "📷 Изображение")
                    : (!string.IsNullOrWhiteSpace(caption) ? $"📁 {safeName}: {caption}" : $"📁 {safeName}");
            }

            OnNotification?.Invoke($"💬 {fromUser}: {preview}");
            OnPeerNotification?.Invoke(fromUser, $"💬 {preview}");
            return true;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(session.Key);
            CryptographicOperations.ZeroMemory(encKey);
            CryptographicOperations.ZeroMemory(macKey);
        }
    }

    public static BigInteger ParseUnsignedBigInteger(string hex)
    {
        if (string.IsNullOrWhiteSpace(hex))
            return BigInteger.Zero;
        if (!hex.StartsWith("0", StringComparison.Ordinal))
            hex = "0" + hex;
        return BigInteger.Parse(hex, NumberStyles.HexNumber);
    }

    public void Dispose()
    {
        _cts.Cancel();
        _cts.Dispose();
    }
}

using System;
using System.Collections.Concurrent;
using CryptoCourseWork.Contracts.Enums;
using CryptoCourseWork.Contracts.Messaging;

namespace CryptoCourseWork.Client.Network;

public enum ChunkAddStatus
{
    Added,
    DuplicateIgnored,
    Completed,
    InvalidParameters,
    MetadataMismatch,
    SizeLimitExceeded,
    ConcurrencyLimitExceeded
}

internal sealed class ChunkBuffer
{
    public required int TotalChunks { get; init; }
    public required byte[][] Chunks { get; init; }
    public required AlgorithmType Algorithm { get; init; }
    public required CipherModeDto Mode { get; init; }
    public required PaddingModeDto Padding { get; init; }
    public required string IvBase64 { get; init; }
    public required MessageContentType ContentType { get; init; }
    public required string FileName { get; init; }
    public required int? OriginalLength { get; init; }

    public int ReceivedCount;
    public int TotalBytes;
    public DateTimeOffset CreatedAtUtc { get; } = DateTimeOffset.UtcNow;
    public EncryptedPayloadMessage? LastChunkMeta;
}

public readonly record struct ChunkAddOutcome(
    ChunkAddStatus Status,
    int ReceivedCount,
    int TotalChunks,
    byte[]? AssembledCiphertext,
    EncryptedPayloadMessage? FinalMetadata,
    string? TransferKey = null);

/// <summary>
/// Потокобезопасное хранилище фрагментов файловых передач, индексируемое по составному ключу (Sender, RoomId, TransferId)
/// с обязательной проверкой согласованности всех криптографических метаданных между фрагментами.
/// </summary>
public sealed class ChunkTransferStore
{
    public const int MaxFileSizeBytes = 25 * 1024 * 1024;
    public const int MaxChunksPerTransfer = 1024;
    public const int MaxConcurrentTransfers = 8;
    private static readonly TimeSpan TransferTimeout = TimeSpan.FromMinutes(3);

    private readonly ConcurrentDictionary<string, ChunkBuffer> _transfers = new(StringComparer.OrdinalIgnoreCase);

    public static string BuildKey(string sender, string? roomId, string transferId) =>
        $"{sender.Trim().ToLowerInvariant()}|{(roomId ?? "").Trim().ToUpperInvariant()}|{transferId.Trim()}";

    public ChunkAddOutcome TryAddChunk(EncryptedPayloadMessage msg)
    {
        CleanupExpired();

        if (string.IsNullOrWhiteSpace(msg.TransferId) ||
            msg.TotalChunks <= 1 ||
            msg.TotalChunks > MaxChunksPerTransfer ||
            msg.ChunkIndex < 0 ||
            msg.ChunkIndex >= msg.TotalChunks)
        {
            return new ChunkAddOutcome(ChunkAddStatus.InvalidParameters, 0, msg.TotalChunks, null, null);
        }

        string key = BuildKey(msg.FromUsername, msg.RoomId, msg.TransferId);
        if (!_transfers.ContainsKey(key) && _transfers.Count >= MaxConcurrentTransfers)
        {
            return new ChunkAddOutcome(ChunkAddStatus.ConcurrencyLimitExceeded, 0, msg.TotalChunks, null, null);
        }

        byte[] chunkBytes;
        try
        {
            chunkBytes = Convert.FromBase64String(msg.PayloadBase64);
        }
        catch (FormatException)
        {
            return new ChunkAddOutcome(ChunkAddStatus.InvalidParameters, 0, msg.TotalChunks, null, null);
        }

        string cleanFileName = msg.FileName ?? "";
        var buf = _transfers.GetOrAdd(key, _ => new ChunkBuffer
        {
            TotalChunks = msg.TotalChunks,
            Chunks = new byte[msg.TotalChunks][],
            Algorithm = msg.Algorithm,
            Mode = msg.Mode,
            Padding = msg.Padding,
            IvBase64 = msg.IvBase64,
            ContentType = msg.ContentType,
            FileName = cleanFileName,
            OriginalLength = msg.OriginalLength
        });

        int receivedCount;
        int totalChunks = buf.TotalChunks;
        bool complete = false;
        byte[]? assembled = null;
        EncryptedPayloadMessage? lastMeta = null;

        lock (buf)
        {
            bool metadataMatches =
                buf.TotalChunks == msg.TotalChunks &&
                buf.Algorithm == msg.Algorithm &&
                buf.Mode == msg.Mode &&
                buf.Padding == msg.Padding &&
                string.Equals(buf.IvBase64, msg.IvBase64, StringComparison.Ordinal) &&
                buf.ContentType == msg.ContentType &&
                string.Equals(buf.FileName, cleanFileName, StringComparison.Ordinal) &&
                buf.OriginalLength == msg.OriginalLength;

            if (!metadataMatches)
            {
                _transfers.TryRemove(key, out _);
                return new ChunkAddOutcome(ChunkAddStatus.MetadataMismatch, 0, totalChunks, null, null, key);
            }

            if (buf.Chunks[msg.ChunkIndex] is not null)
            {
                receivedCount = buf.ReceivedCount;
                if (buf.ReceivedCount == buf.TotalChunks && buf.LastChunkMeta is not null)
                {
                    complete = true;
                    lastMeta = buf.LastChunkMeta;
                    assembled = AssembleLocked(buf);
                }
                else
                {
                    return new ChunkAddOutcome(ChunkAddStatus.DuplicateIgnored, receivedCount, totalChunks, null, null, key);
                }
            }
            else
            {
                if (buf.TotalBytes + chunkBytes.Length > MaxFileSizeBytes)
                {
                    _transfers.TryRemove(key, out _);
                    return new ChunkAddOutcome(ChunkAddStatus.SizeLimitExceeded, buf.ReceivedCount, totalChunks, null, null, key);
                }

                buf.Chunks[msg.ChunkIndex] = chunkBytes;
                buf.TotalBytes += chunkBytes.Length;
                buf.ReceivedCount++;

                if (msg.ChunkIndex == buf.TotalChunks - 1)
                {
                    buf.LastChunkMeta = msg;
                }

                receivedCount = buf.ReceivedCount;
                if (buf.ReceivedCount == buf.TotalChunks && buf.LastChunkMeta is not null)
                {
                    complete = true;
                    lastMeta = buf.LastChunkMeta;
                    assembled = AssembleLocked(buf);
                }
            }
        }

        if (!complete)
        {
            return new ChunkAddOutcome(ChunkAddStatus.Added, receivedCount, totalChunks, null, null, key);
        }

        // Не удаляем запись из _transfers до явного вызова CompleteTransfer(key)
        // после расшифрования, записи файла и сохранения сообщения в SQLite.
        return new ChunkAddOutcome(ChunkAddStatus.Completed, receivedCount, totalChunks, assembled, lastMeta, key);
    }

    private static byte[] AssembleLocked(ChunkBuffer buf)
    {
        byte[] assembled = new byte[buf.TotalBytes];
        int offset = 0;
        for (int i = 0; i < buf.TotalChunks; i++)
        {
            Buffer.BlockCopy(buf.Chunks[i], 0, assembled, offset, buf.Chunks[i].Length);
            offset += buf.Chunks[i].Length;
        }
        return assembled;
    }

    public bool CompleteTransfer(string? transferKey)
    {
        if (string.IsNullOrWhiteSpace(transferKey))
            return false;

        return _transfers.TryRemove(transferKey, out _);
    }

    public bool AbortTransferByKey(string? transferKey)
    {
        if (string.IsNullOrWhiteSpace(transferKey))
            return false;

        return _transfers.TryRemove(transferKey, out _);
    }

    public int AbortTransfersForPeer(string sender, string? roomId)
    {
        string prefix = $"{sender.Trim().ToLowerInvariant()}|{(roomId ?? "").Trim().ToUpperInvariant()}|";
        int removed = 0;
        foreach (var kv in _transfers)
        {
            if (kv.Key.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) && _transfers.TryRemove(kv.Key, out _))
            {
                removed++;
            }
        }
        return removed;
    }

    public bool AbortTransfer(string sender, string? roomId, string transferId)
    {
        if (string.IsNullOrWhiteSpace(transferId))
            return false;

        string key = BuildKey(sender, roomId, transferId);
        return _transfers.TryRemove(key, out _);
    }

    public void Clear() => _transfers.Clear();

    public void CleanupExpired()
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        foreach (var kv in _transfers)
        {
            if (now - kv.Value.CreatedAtUtc > TransferTimeout)
            {
                _transfers.TryRemove(kv.Key, out _);
            }
        }
    }
}

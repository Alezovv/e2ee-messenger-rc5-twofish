using System;
using System.Collections.Concurrent;
using CryptoCourseWork.Contracts.DiffieHellman;

namespace CryptoCourseWork.Server.Messaging;

public sealed class DhSessionStore
{
    public sealed record PendingEntry(DhInitRequest Init, DateTimeOffset CreatedAtUtc);

    private static readonly TimeSpan EntryTtl = TimeSpan.FromMinutes(5);
    private readonly ConcurrentDictionary<string, PendingEntry> _pending = new(StringComparer.OrdinalIgnoreCase);

    private static string BuildKey(string initiator, string responder, string roomId) =>
        $"{initiator.Trim()}→{responder.Trim()}@{roomId.Trim().ToUpperInvariant()}";

    public void StorePending(string initiator, string responder, DhInitRequest req)
    {
        if (string.IsNullOrWhiteSpace(req.RoomId))
            throw new ArgumentException("RoomId is required for DH session binding.", nameof(req));

        PruneExpired();
        string key = BuildKey(initiator, responder, req.RoomId);
        _pending[key] = new PendingEntry(req, DateTimeOffset.UtcNow);
    }

    public PendingEntry? TryTakePending(string initiator, string responder, string roomId)
    {
        PruneExpired();
        if (string.IsNullOrWhiteSpace(roomId))
            return null;

        string key = BuildKey(initiator, responder, roomId);
        if (_pending.TryRemove(key, out var entry) &&
            DateTimeOffset.UtcNow - entry.CreatedAtUtc < EntryTtl)
        {
            return entry;
        }

        return null;
    }

    public void RestorePending(string initiator, string responder, PendingEntry entry)
    {
        if (string.IsNullOrWhiteSpace(entry.Init.RoomId))
            return;
        if (DateTimeOffset.UtcNow - entry.CreatedAtUtc >= EntryTtl)
            return;

        string key = BuildKey(initiator, responder, entry.Init.RoomId);
        _pending.TryAdd(key, entry);
    }

    public DhInitRequest? TakePending(string initiator, string responder, string roomId) =>
        TryTakePending(initiator, responder, roomId)?.Init;

    public int PruneExpired()
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        int removed = 0;
        foreach (var kv in _pending)
        {
            if (now - kv.Value.CreatedAtUtc >= EntryTtl && _pending.TryRemove(kv.Key, out _))
            {
                removed++;
            }
        }
        return removed;
    }
}

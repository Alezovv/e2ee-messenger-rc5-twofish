using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using CryptoCourseWork.Contracts.Enums;
using CryptoCourseWork.Contracts.Messaging;
using Microsoft.Data.Sqlite;

namespace CryptoCourseWork.Client.Data;

public sealed record StoredSessionRecord(
    byte[] Key,
    AlgorithmType Alg,
    CipherModeDto Mode,
    PaddingModeDto Padding,
    string? RoomId,
    bool IsFingerprintVerified,
    string? VerifiedFingerprint);

public sealed class LocalDatabase : IDisposable
{
    private const int CurrentSchemaVersion = 3;

    private readonly string _dbPath;
    private readonly SqliteConnection _conn;
    private readonly LocalSecretProtector _protector;
    private readonly SemaphoreSlim _lock = new(1, 1);

    public LocalDatabase(string path, string? secretKeyPath = null)
    {
        _dbPath = path;
        bool existedBefore = File.Exists(path);
        _protector = new LocalSecretProtector(secretKeyPath);

        try
        {
            _conn = new SqliteConnection($"Data Source={path}");
            _conn.Open();
            InitAndMigrateSchema(existedBefore);
        }
        catch (SqliteException ex)
        {
            _protector.Dispose();
            throw new InvalidOperationException(
                $"Локальная база данных '{path}' повреждена или недоступна: {ex.Message}. Существующий файл не удалён.", ex);
        }
    }

    private void InitAndMigrateSchema(bool existedBefore)
    {
        string? backupPath = null;
        int version = GetUserVersion();
        if (existedBefore && version < CurrentSchemaVersion && _dbPath != ":memory:")
        {
            backupPath = $"{_dbPath}.bak_{DateTime.UtcNow:yyyyMMdd_HHmmss}";
            File.Copy(_dbPath, backupPath, overwrite: true);
        }

        using var tx = _conn.BeginTransaction();
        using (var cmd = _conn.CreateCommand())
        {
            cmd.Transaction = tx;
            cmd.CommandText = """
                CREATE TABLE IF NOT EXISTS Contacts (
                    Id       INTEGER PRIMARY KEY AUTOINCREMENT,
                    Username TEXT NOT NULL COLLATE NOCASE UNIQUE
                );
                CREATE TABLE IF NOT EXISTS Sessions (
                    Id                    INTEGER PRIMARY KEY AUTOINCREMENT,
                    PeerUsername          TEXT NOT NULL COLLATE NOCASE,
                    SharedKeyHex          TEXT NOT NULL,
                    Algorithm             INTEGER NOT NULL,
                    Mode                  INTEGER NOT NULL,
                    Padding               INTEGER NOT NULL,
                    CreatedAt             TEXT NOT NULL,
                    RoomId                TEXT NOT NULL DEFAULT '',
                    IsFingerprintVerified INTEGER NOT NULL DEFAULT 0,
                    VerifiedFingerprint   TEXT,
                    UNIQUE (PeerUsername, RoomId)
                );
                CREATE TABLE IF NOT EXISTS Messages (
                    Id           INTEGER PRIMARY KEY AUTOINCREMENT,
                    PeerUsername TEXT NOT NULL COLLATE NOCASE,
                    RoomId       TEXT NOT NULL DEFAULT '',
                    IsOutgoing   INTEGER NOT NULL,
                    ContentType  INTEGER NOT NULL,
                    PlainText    TEXT,
                    FilePath     TEXT,
                    SentAt       TEXT NOT NULL,
                    IsRead       INTEGER NOT NULL DEFAULT 0
                );
                """;
            cmd.ExecuteNonQuery();
        }

        EnsureColumnExists(tx, "Messages", "IsRead", "INTEGER NOT NULL DEFAULT 0");
        EnsureColumnExists(tx, "Messages", "RoomId", "TEXT NOT NULL DEFAULT ''");
        EnsureColumnExists(tx, "Sessions", "RoomId", "TEXT NOT NULL DEFAULT ''");
        EnsureColumnExists(tx, "Sessions", "IsFingerprintVerified", "INTEGER NOT NULL DEFAULT 0");
        EnsureColumnExists(tx, "Sessions", "VerifiedFingerprint", "TEXT");

        if (version < CurrentSchemaVersion)
        {
            MigrateSessionsToCompositeKeyAndProtectSecrets(tx);
            ProtectPlaintextMessagesInPlace(tx);
        }

        using var verCmd = _conn.CreateCommand();
        verCmd.Transaction = tx;
        verCmd.CommandText = $"PRAGMA user_version = {CurrentSchemaVersion};";
        verCmd.ExecuteNonQuery();

        tx.Commit();

        if (!string.IsNullOrEmpty(backupPath) && File.Exists(backupPath))
        {
            try { File.Delete(backupPath); } catch { }
        }
    }

    private void MigrateSessionsToCompositeKeyAndProtectSecrets(SqliteTransaction tx)
    {
        var existingRows = new List<(string Peer, string ProtectedKey, int Alg, int Mode, int Pad, string CreatedAt, string RoomId, int Verified, string? VerifiedFp)>();
        using (var readCmd = _conn.CreateCommand())
        {
            readCmd.Transaction = tx;
            readCmd.CommandText = """
                SELECT PeerUsername, SharedKeyHex, Algorithm, Mode, Padding, CreatedAt,
                       COALESCE(RoomId, ''), IsFingerprintVerified, VerifiedFingerprint
                FROM Sessions
                ORDER BY Id
                """;
            using var r = readCmd.ExecuteReader();
            while (r.Read())
            {
                string peer = r.GetString(0);
                string rawOrProtected = r.GetString(1);
                string protectedKey = LocalSecretProtector.IsProtectedFormat(rawOrProtected)
                    ? rawOrProtected
                    : _protector.ProtectString(rawOrProtected, $"session:{peer.Trim().ToLowerInvariant()}");

                existingRows.Add((
                    peer,
                    protectedKey,
                    r.GetInt32(2),
                    r.GetInt32(3),
                    r.GetInt32(4),
                    r.GetString(5),
                    r.GetString(6).Trim(),
                    r.GetInt32(7),
                    r.IsDBNull(8) ? null : r.GetString(8)));
            }
        }

        using (var rebuildCmd = _conn.CreateCommand())
        {
            rebuildCmd.Transaction = tx;
            rebuildCmd.CommandText = """
                DROP TABLE Sessions;
                CREATE TABLE Sessions (
                    Id                    INTEGER PRIMARY KEY AUTOINCREMENT,
                    PeerUsername          TEXT NOT NULL COLLATE NOCASE,
                    SharedKeyHex          TEXT NOT NULL,
                    Algorithm             INTEGER NOT NULL,
                    Mode                  INTEGER NOT NULL,
                    Padding               INTEGER NOT NULL,
                    CreatedAt             TEXT NOT NULL,
                    RoomId                TEXT NOT NULL DEFAULT '',
                    IsFingerprintVerified INTEGER NOT NULL DEFAULT 0,
                    VerifiedFingerprint   TEXT,
                    UNIQUE (PeerUsername, RoomId)
                );
                """;
            rebuildCmd.ExecuteNonQuery();
        }

        foreach (var row in existingRows)
        {
            using var ins = _conn.CreateCommand();
            ins.Transaction = tx;
            ins.CommandText = """
                INSERT OR REPLACE INTO Sessions
                (PeerUsername, SharedKeyHex, Algorithm, Mode, Padding, CreatedAt, RoomId, IsFingerprintVerified, VerifiedFingerprint)
                VALUES ($p, $k, $a, $m, $pad, $t, $rid, $ver, $vfp)
                """;
            ins.Parameters.AddWithValue("$p", row.Peer);
            ins.Parameters.AddWithValue("$k", row.ProtectedKey);
            ins.Parameters.AddWithValue("$a", row.Alg);
            ins.Parameters.AddWithValue("$m", row.Mode);
            ins.Parameters.AddWithValue("$pad", row.Pad);
            ins.Parameters.AddWithValue("$t", row.CreatedAt);
            ins.Parameters.AddWithValue("$rid", row.RoomId);
            ins.Parameters.AddWithValue("$ver", row.Verified);
            ins.Parameters.AddWithValue("$vfp", (object?)row.VerifiedFp ?? DBNull.Value);
            ins.ExecuteNonQuery();
        }
    }

    private void ProtectPlaintextMessagesInPlace(SqliteTransaction tx)
    {
        var pendingUpdates = new List<(long Id, string ProtectedText)>();
        using (var readCmd = _conn.CreateCommand())
        {
            readCmd.Transaction = tx;
            readCmd.CommandText = "SELECT Id, PeerUsername, PlainText FROM Messages WHERE PlainText IS NOT NULL";
            using var r = readCmd.ExecuteReader();
            while (r.Read())
            {
                long id = r.GetInt64(0);
                string peer = r.GetString(1);
                string text = r.GetString(2);
                if (!LocalSecretProtector.IsProtectedFormat(text))
                {
                    pendingUpdates.Add((id, _protector.ProtectString(text, $"msg:{peer.Trim().ToLowerInvariant()}")));
                }
            }
        }

        foreach (var (id, protectedText) in pendingUpdates)
        {
            using var upd = _conn.CreateCommand();
            upd.Transaction = tx;
            upd.CommandText = "UPDATE Messages SET PlainText = $t WHERE Id = $id";
            upd.Parameters.AddWithValue("$t", protectedText);
            upd.Parameters.AddWithValue("$id", id);
            upd.ExecuteNonQuery();
        }
    }

    private int GetUserVersion()
    {
        using var cmd = _conn.CreateCommand();
        cmd.CommandText = "PRAGMA user_version;";
        object? res = cmd.ExecuteScalar();
        return res is null or DBNull ? 0 : Convert.ToInt32(res);
    }

    private void EnsureColumnExists(SqliteTransaction tx, string tableName, string columnName, string definition)
    {
        var cols = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        using (var pragma = _conn.CreateCommand())
        {
            pragma.Transaction = tx;
            pragma.CommandText = $"PRAGMA table_info({tableName});";
            using var reader = pragma.ExecuteReader();
            while (reader.Read())
            {
                cols.Add(reader.GetString(1));
            }
        }

        if (!cols.Contains(columnName))
        {
            using var alter = _conn.CreateCommand();
            alter.Transaction = tx;
            alter.CommandText = $"ALTER TABLE {tableName} ADD COLUMN {columnName} {definition};";
            alter.ExecuteNonQuery();
        }
    }

    /// <summary>
    /// 128-битный Safety Number (32 hex-символа группами по 4).
    /// </summary>
    public static string ComputeSafetyFingerprint(byte[] key)
    {
        byte[] hash = SHA256.HashData(key);
        string hex = Convert.ToHexString(hash);
        return string.Join(" ", Enumerable.Range(0, 8).Select(i => hex.Substring(i * 4, 4)));
    }

    private static string NormalizeRoomKey(string? roomId) =>
        string.IsNullOrWhiteSpace(roomId) ? "" : roomId.Trim().ToUpperInvariant();

    public async Task SaveSessionAsync(
        string peer,
        byte[] sharedKey,
        AlgorithmType alg,
        CipherModeDto mode,
        PaddingModeDto padding,
        string? roomId = null,
        bool? isVerifiedOverride = null)
    {
        string normalizedRoom = NormalizeRoomKey(roomId);
        await _lock.WaitAsync();
        try
        {
            string newFingerprint = ComputeSafetyFingerprint(sharedKey);
            bool verified = false;
            string? verifiedFp = null;

            using (var prevCmd = _conn.CreateCommand())
            {
                prevCmd.CommandText = """
                    SELECT IsFingerprintVerified, VerifiedFingerprint
                    FROM Sessions
                    WHERE PeerUsername = $p COLLATE NOCASE AND RoomId = $rid COLLATE NOCASE
                    LIMIT 1
                    """;
                prevCmd.Parameters.AddWithValue("$p", peer.Trim());
                prevCmd.Parameters.AddWithValue("$rid", normalizedRoom);
                using var r = await prevCmd.ExecuteReaderAsync();
                if (await r.ReadAsync())
                {
                    bool prevVerified = r.GetInt32(0) == 1;
                    string? prevFp = r.IsDBNull(1) ? null : r.GetString(1);
                    if (isVerifiedOverride.HasValue)
                    {
                        verified = isVerifiedOverride.Value;
                        verifiedFp = verified ? newFingerprint : null;
                    }
                    else if (prevVerified && string.Equals(prevFp, newFingerprint, StringComparison.Ordinal))
                    {
                        verified = true;
                        verifiedFp = prevFp;
                    }
                }
                else if (isVerifiedOverride == true)
                {
                    verified = true;
                    verifiedFp = newFingerprint;
                }
            }

            string protectedKey = _protector.ProtectString(Convert.ToHexString(sharedKey), $"session:{peer.Trim().ToLowerInvariant()}");

            using var cmd = _conn.CreateCommand();
            cmd.CommandText = """
                INSERT OR REPLACE INTO Sessions
                (PeerUsername, SharedKeyHex, Algorithm, Mode, Padding, CreatedAt, RoomId, IsFingerprintVerified, VerifiedFingerprint)
                VALUES ($p, $k, $a, $m, $pad, $t, $rid, $ver, $vfp)
                """;
            cmd.Parameters.AddWithValue("$p", peer.Trim());
            cmd.Parameters.AddWithValue("$k", protectedKey);
            cmd.Parameters.AddWithValue("$a", (int)alg);
            cmd.Parameters.AddWithValue("$m", (int)mode);
            cmd.Parameters.AddWithValue("$pad", (int)padding);
            cmd.Parameters.AddWithValue("$t", DateTime.UtcNow.ToString("O"));
            cmd.Parameters.AddWithValue("$rid", normalizedRoom);
            cmd.Parameters.AddWithValue("$ver", verified ? 1 : 0);
            cmd.Parameters.AddWithValue("$vfp", (object?)verifiedFp ?? DBNull.Value);
            await cmd.ExecuteNonQueryAsync();
        }
        finally
        {
            _lock.Release();
        }
    }

    public async Task SetSessionVerifiedAsync(string peer, string fingerprint, bool verified, string? roomId = null)
    {
        await _lock.WaitAsync();
        try
        {
            using var cmd = _conn.CreateCommand();
            if (!string.IsNullOrWhiteSpace(roomId))
            {
                cmd.CommandText = """
                    UPDATE Sessions
                    SET IsFingerprintVerified = $v, VerifiedFingerprint = $fp
                    WHERE PeerUsername = $p COLLATE NOCASE AND RoomId = $rid COLLATE NOCASE
                    """;
                cmd.Parameters.AddWithValue("$rid", NormalizeRoomKey(roomId));
            }
            else
            {
                cmd.CommandText = "UPDATE Sessions SET IsFingerprintVerified = $v, VerifiedFingerprint = $fp WHERE PeerUsername = $p COLLATE NOCASE";
            }
            cmd.Parameters.AddWithValue("$v", verified ? 1 : 0);
            cmd.Parameters.AddWithValue("$fp", verified ? fingerprint : DBNull.Value);
            cmd.Parameters.AddWithValue("$p", peer.Trim());
            await cmd.ExecuteNonQueryAsync();
        }
        finally
        {
            _lock.Release();
        }
    }

    public async Task<StoredSessionRecord?> GetSessionAsync(string peer, string? roomId = null)
    {
        await _lock.WaitAsync();
        try
        {
            using var cmd = _conn.CreateCommand();
            if (!string.IsNullOrWhiteSpace(roomId))
            {
                cmd.CommandText = """
                    SELECT SharedKeyHex, Algorithm, Mode, Padding, RoomId, IsFingerprintVerified, VerifiedFingerprint
                    FROM Sessions
                    WHERE PeerUsername = $p COLLATE NOCASE AND RoomId = $rid COLLATE NOCASE
                    LIMIT 1
                    """;
                cmd.Parameters.AddWithValue("$rid", NormalizeRoomKey(roomId));
            }
            else
            {
                cmd.CommandText = """
                    SELECT SharedKeyHex, Algorithm, Mode, Padding, RoomId, IsFingerprintVerified, VerifiedFingerprint
                    FROM Sessions
                    WHERE PeerUsername = $p COLLATE NOCASE
                    ORDER BY CreatedAt DESC, Id DESC
                    LIMIT 1
                    """;
            }
            cmd.Parameters.AddWithValue("$p", peer.Trim());
            using var r = await cmd.ExecuteReaderAsync();
            if (!await r.ReadAsync())
                return null;

            string rawKeyHex = _protector.UnprotectString(r.GetString(0), $"session:{peer.Trim().ToLowerInvariant()}");
            string storedRoom = r.IsDBNull(4) ? "" : r.GetString(4);
            return new StoredSessionRecord(
                Convert.FromHexString(rawKeyHex),
                (AlgorithmType)r.GetInt32(1),
                (CipherModeDto)r.GetInt32(2),
                (PaddingModeDto)r.GetInt32(3),
                string.IsNullOrWhiteSpace(storedRoom) ? null : storedRoom,
                r.GetInt32(5) == 1,
                r.IsDBNull(6) ? null : r.GetString(6)
            );
        }
        finally
        {
            _lock.Release();
        }
    }

    public async Task SaveMessageAsync(
        string peer,
        bool isOutgoing,
        string? text,
        string? filePath,
        MessageContentType ct,
        bool isRead = false,
        string? roomId = null)
    {
        string normalizedRoom = NormalizeRoomKey(roomId);
        await _lock.WaitAsync();
        try
        {
            string? protectedText = text is null
                ? null
                : _protector.ProtectString(text, $"msg:{peer.Trim().ToLowerInvariant()}");

            using var cmd = _conn.CreateCommand();
            cmd.CommandText = """
                INSERT INTO Messages (PeerUsername, RoomId, IsOutgoing, ContentType, PlainText, FilePath, SentAt, IsRead)
                VALUES ($p, $rid, $o, $ct, $t, $f, $s, $r)
                """;
            cmd.Parameters.AddWithValue("$p", peer.Trim());
            cmd.Parameters.AddWithValue("$rid", normalizedRoom);
            cmd.Parameters.AddWithValue("$o", isOutgoing ? 1 : 0);
            cmd.Parameters.AddWithValue("$ct", (int)ct);
            cmd.Parameters.AddWithValue("$t", (object?)protectedText ?? DBNull.Value);
            cmd.Parameters.AddWithValue("$f", (object?)filePath ?? DBNull.Value);
            cmd.Parameters.AddWithValue("$s", DateTime.UtcNow.ToString("O"));
            cmd.Parameters.AddWithValue("$r", isRead ? 1 : 0);
            await cmd.ExecuteNonQueryAsync();
        }
        finally
        {
            _lock.Release();
        }
    }

    public async Task<IReadOnlyList<MessageRecord>> GetMessagesAsync(string peer, string? roomId = null)
    {
        await _lock.WaitAsync();
        try
        {
            var list = new List<MessageRecord>();
            using var cmd = _conn.CreateCommand();
            if (!string.IsNullOrWhiteSpace(roomId))
            {
                cmd.CommandText = """
                    SELECT IsOutgoing, ContentType, PlainText, FilePath, SentAt, IsRead
                    FROM Messages
                    WHERE PeerUsername = $p COLLATE NOCASE AND RoomId = $rid COLLATE NOCASE
                    ORDER BY Id
                    """;
                cmd.Parameters.AddWithValue("$rid", NormalizeRoomKey(roomId));
            }
            else
            {
                cmd.CommandText = """
                    SELECT IsOutgoing, ContentType, PlainText, FilePath, SentAt, IsRead
                    FROM Messages
                    WHERE PeerUsername = $p COLLATE NOCASE
                    ORDER BY Id
                    """;
            }
            cmd.Parameters.AddWithValue("$p", peer.Trim());
            using var r = await cmd.ExecuteReaderAsync();
            while (await r.ReadAsync())
            {
                string? plainText = r.IsDBNull(2)
                    ? null
                    : _protector.UnprotectString(r.GetString(2), $"msg:{peer.Trim().ToLowerInvariant()}");

                list.Add(new MessageRecord(
                    r.GetBoolean(0),
                    (MessageContentType)r.GetInt32(1),
                    plainText,
                    r.IsDBNull(3) ? null : r.GetString(3),
                    DateTime.Parse(r.GetString(4)),
                    r.GetBoolean(5)));
            }
            return list;
        }
        finally
        {
            _lock.Release();
        }
    }

    public async Task MarkOutgoingAsReadAsync(string peer, string? roomId = null)
    {
        await _lock.WaitAsync();
        try
        {
            using var cmd = _conn.CreateCommand();
            if (!string.IsNullOrWhiteSpace(roomId))
            {
                cmd.CommandText = "UPDATE Messages SET IsRead = 1 WHERE PeerUsername = $p COLLATE NOCASE AND RoomId = $rid COLLATE NOCASE AND IsOutgoing = 1";
                cmd.Parameters.AddWithValue("$rid", NormalizeRoomKey(roomId));
            }
            else
            {
                cmd.CommandText = "UPDATE Messages SET IsRead = 1 WHERE PeerUsername = $p COLLATE NOCASE AND IsOutgoing = 1";
            }
            cmd.Parameters.AddWithValue("$p", peer.Trim());
            await cmd.ExecuteNonQueryAsync();
        }
        finally
        {
            _lock.Release();
        }
    }

    public async Task MarkIncomingAsReadAsync(string peer, string? roomId = null)
    {
        await _lock.WaitAsync();
        try
        {
            using var cmd = _conn.CreateCommand();
            if (!string.IsNullOrWhiteSpace(roomId))
            {
                cmd.CommandText = "UPDATE Messages SET IsRead = 1 WHERE PeerUsername = $p COLLATE NOCASE AND RoomId = $rid COLLATE NOCASE AND IsOutgoing = 0";
                cmd.Parameters.AddWithValue("$rid", NormalizeRoomKey(roomId));
            }
            else
            {
                cmd.CommandText = "UPDATE Messages SET IsRead = 1 WHERE PeerUsername = $p COLLATE NOCASE AND IsOutgoing = 0";
            }
            cmd.Parameters.AddWithValue("$p", peer.Trim());
            await cmd.ExecuteNonQueryAsync();
        }
        finally
        {
            _lock.Release();
        }
    }

    public async Task DeleteSessionAsync(string peer, string? roomId = null)
    {
        await _lock.WaitAsync();
        try
        {
            using var cmd = _conn.CreateCommand();
            if (!string.IsNullOrWhiteSpace(roomId))
            {
                cmd.CommandText = "DELETE FROM Sessions WHERE PeerUsername = $p COLLATE NOCASE AND RoomId = $rid COLLATE NOCASE";
                cmd.Parameters.AddWithValue("$rid", NormalizeRoomKey(roomId));
            }
            else
            {
                cmd.CommandText = "DELETE FROM Sessions WHERE PeerUsername = $p COLLATE NOCASE";
            }
            cmd.Parameters.AddWithValue("$p", peer.Trim());
            await cmd.ExecuteNonQueryAsync();
        }
        finally
        {
            _lock.Release();
        }
    }

    public async Task ClearMessagesAsync(string peer, string? roomId = null)
    {
        await _lock.WaitAsync();
        try
        {
            using var cmd = _conn.CreateCommand();
            if (!string.IsNullOrWhiteSpace(roomId))
            {
                cmd.CommandText = "DELETE FROM Messages WHERE PeerUsername = $p COLLATE NOCASE AND RoomId = $rid COLLATE NOCASE";
                cmd.Parameters.AddWithValue("$rid", NormalizeRoomKey(roomId));
            }
            else
            {
                cmd.CommandText = "DELETE FROM Messages WHERE PeerUsername = $p COLLATE NOCASE";
            }
            cmd.Parameters.AddWithValue("$p", peer.Trim());
            await cmd.ExecuteNonQueryAsync();
        }
        finally
        {
            _lock.Release();
        }
    }

    public void Dispose()
    {
        _protector.Dispose();
        _lock.Dispose();
        _conn.Dispose();
    }
}

public sealed record MessageRecord(
    bool IsOutgoing,
    MessageContentType ContentType,
    string? PlainText,
    string? FilePath,
    DateTime SentAt,
    bool IsRead = false);

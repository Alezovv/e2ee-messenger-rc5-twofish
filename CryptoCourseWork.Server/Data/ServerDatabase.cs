using System;
using System.Collections.Generic;
using CryptoCourseWork.Contracts.Enums;
using CryptoCourseWork.Contracts.Friends;
using CryptoCourseWork.Contracts.Messaging;
using Microsoft.Data.Sqlite;

namespace CryptoCourseWork.Server.Data;

public sealed record RoomAccessStatus(
    bool Exists,
    bool IsClosed,
    bool IsMember,
    bool SenderConnected,
    bool ReceiverConnected,
    AlgorithmType Algorithm = default,
    CipherModeDto Mode = default,
    PaddingModeDto Padding = default);

public sealed record UserAccountRecord(
    int Id,
    string Username,
    string Hash,
    string Salt);

public sealed class ServerDatabase : IDisposable
{
    private readonly SqliteConnection _conn;
    private readonly object _lock = new();

    public ServerDatabase(string dbPath)
    {
        _conn = new SqliteConnection($"Data Source={dbPath}");
        _conn.Open();
        InitSchema();
    }

    private void InitSchema()
    {
        lock (_lock)
        {
            using (var cmd = _conn.CreateCommand())
            {
                cmd.CommandText = """
                    CREATE TABLE IF NOT EXISTS Users (
                        Id       INTEGER PRIMARY KEY AUTOINCREMENT,
                        Username TEXT    NOT NULL COLLATE NOCASE UNIQUE,
                        PwdHash  TEXT    NOT NULL,
                        PwdSalt  TEXT    NOT NULL
                    );
                    CREATE TABLE IF NOT EXISTS Friends (
                        UserId   INTEGER NOT NULL REFERENCES Users(Id),
                        FriendId INTEGER NOT NULL REFERENCES Users(Id),
                        PRIMARY KEY (UserId, FriendId)
                    );
                    CREATE TABLE IF NOT EXISTS FriendRequests (
                        Id         INTEGER PRIMARY KEY AUTOINCREMENT,
                        FromUserId INTEGER NOT NULL REFERENCES Users(Id),
                        ToUserId   INTEGER NOT NULL REFERENCES Users(Id),
                        CreatedAt  TEXT    NOT NULL,
                        UNIQUE (FromUserId, ToUserId)
                    );
                    CREATE TABLE IF NOT EXISTS SecretChats (
                        RoomId          TEXT    PRIMARY KEY,
                        User1Id         INTEGER NOT NULL REFERENCES Users(Id),
                        User2Id         INTEGER NOT NULL REFERENCES Users(Id),
                        CreatorUsername TEXT    NOT NULL,
                        Algorithm       INTEGER NOT NULL,
                        Mode            INTEGER NOT NULL,
                        Padding         INTEGER NOT NULL,
                        User1Connected  INTEGER NOT NULL DEFAULT 0,
                        User2Connected  INTEGER NOT NULL DEFAULT 0,
                        IsClosed        INTEGER NOT NULL DEFAULT 0,
                        CreatedAt       TEXT    NOT NULL
                    );
                    """;
                cmd.ExecuteNonQuery();
            }

            // Проверяем возможные дубликаты логинов по регистру от старых версий БД до создания NOCASE-индекса
            var conflicts = new List<string>();
            using (var conflictCmd = _conn.CreateCommand())
            {
                conflictCmd.CommandText = """
                    SELECT LOWER(Username)
                    FROM Users
                    GROUP BY LOWER(Username)
                    HAVING COUNT(*) > 1
                    """;
                using var reader = conflictCmd.ExecuteReader();
                while (reader.Read())
                {
                    conflicts.Add(reader.GetString(0));
                }
            }

            if (conflicts.Count > 0)
            {
                throw new InvalidOperationException(
                    $"Обнаружены дубликаты логинов с разным регистром в таблице Users: {string.Join(", ", conflicts)}. Устраните конфликты перед запуском сервера.");
            }

            using var idxCmd = _conn.CreateCommand();
            idxCmd.CommandText = "CREATE UNIQUE INDEX IF NOT EXISTS IX_Users_Username_NoCase ON Users(Username COLLATE NOCASE);";
            idxCmd.ExecuteNonQuery();
        }
    }

    public bool TryRegister(string username, string pwdHash, string pwdSalt)
    {
        string clean = username?.Trim() ?? "";
        if (string.IsNullOrWhiteSpace(clean))
            return false;

        lock (_lock)
        {
            using (var checkCmd = _conn.CreateCommand())
            {
                checkCmd.CommandText = "SELECT 1 FROM Users WHERE Username = $u COLLATE NOCASE LIMIT 1";
                checkCmd.Parameters.AddWithValue("$u", clean);
                if (checkCmd.ExecuteScalar() is not null)
                    return false;
            }

            try
            {
                using var cmd = _conn.CreateCommand();
                cmd.CommandText = "INSERT INTO Users (Username, PwdHash, PwdSalt) VALUES ($u, $h, $s)";
                cmd.Parameters.AddWithValue("$u", clean);
                cmd.Parameters.AddWithValue("$h", pwdHash);
                cmd.Parameters.AddWithValue("$s", pwdSalt);
                cmd.ExecuteNonQuery();
                return true;
            }
            catch (SqliteException)
            {
                return false;
            }
        }
    }

    public UserAccountRecord? GetAccountForLogin(string username)
    {
        string clean = username?.Trim() ?? "";
        if (string.IsNullOrWhiteSpace(clean))
            return null;

        lock (_lock)
        {
            using var cmd = _conn.CreateCommand();
            cmd.CommandText = "SELECT Id, Username, PwdHash, PwdSalt FROM Users WHERE Username = $u COLLATE NOCASE LIMIT 1";
            cmd.Parameters.AddWithValue("$u", clean);
            using var reader = cmd.ExecuteReader();
            if (!reader.Read())
                return null;

            return new UserAccountRecord(reader.GetInt32(0), reader.GetString(1), reader.GetString(2), reader.GetString(3));
        }
    }

    public (string Hash, string Salt)? GetCredentials(string username)
    {
        var acc = GetAccountForLogin(username);
        return acc is null ? null : (acc.Hash, acc.Salt);
    }

    public void UpgradePasswordHash(int userId, string newHash, string newSalt)
    {
        lock (_lock)
        {
            using var cmd = _conn.CreateCommand();
            cmd.CommandText = "UPDATE Users SET PwdHash = $h, PwdSalt = $s WHERE Id = $id";
            cmd.Parameters.AddWithValue("$h", newHash);
            cmd.Parameters.AddWithValue("$s", newSalt);
            cmd.Parameters.AddWithValue("$id", userId);
            cmd.ExecuteNonQuery();
        }
    }

    public int? GetUserId(string username)
    {
        string clean = username?.Trim() ?? "";
        if (string.IsNullOrWhiteSpace(clean))
            return null;

        lock (_lock)
        {
            using var cmd = _conn.CreateCommand();
            cmd.CommandText = "SELECT Id FROM Users WHERE Username = $u COLLATE NOCASE LIMIT 1";
            cmd.Parameters.AddWithValue("$u", clean);
            var result = cmd.ExecuteScalar();
            if (result is null or DBNull)
                return null;

            return Convert.ToInt32(result);
        }
    }

    public string? GetUsername(int userId)
    {
        lock (_lock)
        {
            using var cmd = _conn.CreateCommand();
            cmd.CommandText = "SELECT Username FROM Users WHERE Id = $id";
            cmd.Parameters.AddWithValue("$id", userId);
            var res = cmd.ExecuteScalar();
            return res is null or DBNull ? null : Convert.ToString(res);
        }
    }

    public bool AreFriends(int userId, int friendId)
    {
        lock (_lock)
        {
            using var cmd = _conn.CreateCommand();
            cmd.CommandText = "SELECT 1 FROM Friends WHERE UserId = $u AND FriendId = $f LIMIT 1";
            cmd.Parameters.AddWithValue("$u", userId);
            cmd.Parameters.AddWithValue("$f", friendId);
            return cmd.ExecuteScalar() is not null;
        }
    }

    public void AddFriend(int userId, int friendId)
    {
        lock (_lock)
        {
            using var tx = _conn.BeginTransaction();
            using var cmd = _conn.CreateCommand();
            cmd.Transaction = tx;
            cmd.CommandText = """
                INSERT OR IGNORE INTO Friends (UserId, FriendId) VALUES ($u, $f);
                INSERT OR IGNORE INTO Friends (UserId, FriendId) VALUES ($f, $u);
                """;
            cmd.Parameters.AddWithValue("$u", userId);
            cmd.Parameters.AddWithValue("$f", friendId);
            cmd.ExecuteNonQuery();
            tx.Commit();
        }
    }

    /// <summary>
    /// Отправляет заявку в контакты. Если встречная заявка уже существует - автоматически подтверждает контакт.
    /// </summary>
    public string SendFriendRequest(int fromId, int toId)
    {
        lock (_lock)
        {
            if (AreFriends(fromId, toId))
                return "already_friends";

            // Проверяем, не отправил ли целевой пользователь нам встречную заявку
            using (var checkReverse = _conn.CreateCommand())
            {
                checkReverse.CommandText = "SELECT 1 FROM FriendRequests WHERE FromUserId = $to AND ToUserId = $from LIMIT 1";
                checkReverse.Parameters.AddWithValue("$to", toId);
                checkReverse.Parameters.AddWithValue("$from", fromId);
                if (checkReverse.ExecuteScalar() is not null)
                {
                    using var del = _conn.CreateCommand();
                    del.CommandText = "DELETE FROM FriendRequests WHERE (FromUserId = $to AND ToUserId = $from) OR (FromUserId = $from AND ToUserId = $to)";
                    del.Parameters.AddWithValue("$to", toId);
                    del.Parameters.AddWithValue("$from", fromId);
                    del.ExecuteNonQuery();

                    AddFriend(fromId, toId);
                    return "accepted_mutual";
                }
            }

            // Проверяем, не отправляли ли уже заявку
            using (var checkSame = _conn.CreateCommand())
            {
                checkSame.CommandText = "SELECT 1 FROM FriendRequests WHERE FromUserId = $from AND ToUserId = $to LIMIT 1";
                checkSame.Parameters.AddWithValue("$from", fromId);
                checkSame.Parameters.AddWithValue("$to", toId);
                if (checkSame.ExecuteScalar() is not null)
                    return "already_sent";
            }

            using var insert = _conn.CreateCommand();
            insert.CommandText = "INSERT INTO FriendRequests (FromUserId, ToUserId, CreatedAt) VALUES ($from, $to, $dt)";
            insert.Parameters.AddWithValue("$from", fromId);
            insert.Parameters.AddWithValue("$to", toId);
            insert.Parameters.AddWithValue("$dt", DateTime.UtcNow.ToString("O"));
            insert.ExecuteNonQuery();
            return "sent";
        }
    }

    public bool RespondFriendRequest(int myId, int requesterId, bool accept)
    {
        lock (_lock)
        {
            using var del = _conn.CreateCommand();
            del.CommandText = "DELETE FROM FriendRequests WHERE FromUserId = $req AND ToUserId = $me";
            del.Parameters.AddWithValue("$req", requesterId);
            del.Parameters.AddWithValue("$me", myId);
            int affected = del.ExecuteNonQuery();
            if (affected == 0)
                return false;

            if (accept)
            {
                AddFriend(myId, requesterId);
            }
            return true;
        }
    }

    public bool RemoveFriend(int myId, int friendId)
    {
        lock (_lock)
        {
            using var del = _conn.CreateCommand();
            del.CommandText = """
                DELETE FROM Friends WHERE (UserId = $u AND FriendId = $f) OR (UserId = $f AND FriendId = $u);
                DELETE FROM FriendRequests WHERE (FromUserId = $u AND ToUserId = $f) OR (FromUserId = $f AND ToUserId = $u);
                """;
            del.Parameters.AddWithValue("$u", myId);
            del.Parameters.AddWithValue("$f", friendId);
            return del.ExecuteNonQuery() > 0;
        }
    }

    public IReadOnlyList<string> GetFriends(int userId)
    {
        lock (_lock)
        {
            var list = new List<string>();
            using var cmd = _conn.CreateCommand();
            cmd.CommandText = """
                SELECT u.Username 
                FROM Friends f 
                JOIN Users u ON f.FriendId = u.Id 
                WHERE f.UserId = $u
                ORDER BY u.Username
                """;
            cmd.Parameters.AddWithValue("$u", userId);
            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                list.Add(reader.GetString(0));
            }
            return list;
        }
    }

    public IReadOnlyList<FriendRequestDto> GetIncomingFriendRequests(int userId)
    {
        lock (_lock)
        {
            var list = new List<FriendRequestDto>();
            using var cmd = _conn.CreateCommand();
            cmd.CommandText = """
                SELECT u.Username, r.CreatedAt
                FROM FriendRequests r
                JOIN Users u ON r.FromUserId = u.Id
                WHERE r.ToUserId = $u
                ORDER BY r.Id DESC
                """;
            cmd.Parameters.AddWithValue("$u", userId);
            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                list.Add(new FriendRequestDto(reader.GetString(0), reader.GetString(1)));
            }
            return list;
        }
    }

    public IReadOnlyList<string> GetOutgoingFriendRequests(int userId)
    {
        lock (_lock)
        {
            var list = new List<string>();
            using var cmd = _conn.CreateCommand();
            cmd.CommandText = """
                SELECT u.Username
                FROM FriendRequests r
                JOIN Users u ON r.ToUserId = u.Id
                WHERE r.FromUserId = $u
                ORDER BY r.Id DESC
                """;
            cmd.Parameters.AddWithValue("$u", userId);
            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                list.Add(reader.GetString(0));
            }
            return list;
        }
    }

    // =====================================================================
    // SECRET CHAT ROOMS LIFECYCLE
    // =====================================================================

    public ChatRoomDto CreateOrUpdateChatRoom(
        int creatorId,
        int peerId,
        string creatorUsername,
        string peerUsername,
        AlgorithmType alg,
        CipherModeDto mode,
        PaddingModeDto padding)
    {
        lock (_lock)
        {
            int u1 = Math.Min(creatorId, peerId);
            int u2 = Math.Max(creatorId, peerId);
            bool creatorIsU1 = creatorId == u1;

            // Ищем незакрытую комнату для этой пары пользователей
            using (var check = _conn.CreateCommand())
            {
                check.CommandText = "SELECT RoomId, User1Connected, User2Connected, CreatedAt FROM SecretChats WHERE User1Id = $u1 AND User2Id = $u2 AND IsClosed = 0 LIMIT 1";
                check.Parameters.AddWithValue("$u1", u1);
                check.Parameters.AddWithValue("$u2", u2);
                using var r = check.ExecuteReader();
                if (r.Read())
                {
                    string existingRoomId = r.GetString(0);
                    bool u1Conn = r.GetInt32(1) == 1;
                    bool u2Conn = r.GetInt32(2) == 1;
                    string createdAt = r.GetString(3);
                    r.Close();

                    using var upd = _conn.CreateCommand();
                    upd.CommandText = """
                        UPDATE SecretChats
                        SET CreatorUsername = $cr,
                            Algorithm = $alg,
                            Mode = $mode,
                            Padding = $pad,
                            User1Connected = $u1c,
                            User2Connected = $u2c
                        WHERE RoomId = $rid
                        """;
                    upd.Parameters.AddWithValue("$cr", creatorUsername);
                    upd.Parameters.AddWithValue("$alg", (int)alg);
                    upd.Parameters.AddWithValue("$mode", (int)mode);
                    upd.Parameters.AddWithValue("$pad", (int)padding);
                    upd.Parameters.AddWithValue("$u1c", (creatorIsU1 || u1Conn) ? 1 : 0);
                    upd.Parameters.AddWithValue("$u2c", (!creatorIsU1 || u2Conn) ? 1 : 0);
                    upd.Parameters.AddWithValue("$rid", existingRoomId);
                    upd.ExecuteNonQuery();

                    return new ChatRoomDto(
                        existingRoomId,
                        peerUsername,
                        creatorUsername,
                        alg,
                        mode,
                        padding,
                        true,
                        creatorIsU1 ? u2Conn : u1Conn,
                        true,
                        createdAt);
                }
            }

            string roomId = Guid.NewGuid().ToString("N").ToUpperInvariant();
            string now = DateTime.UtcNow.ToString("O");
            using var ins = _conn.CreateCommand();
            ins.CommandText = """
                INSERT INTO SecretChats
                (RoomId, User1Id, User2Id, CreatorUsername, Algorithm, Mode, Padding, User1Connected, User2Connected, IsClosed, CreatedAt)
                VALUES ($rid, $u1, $u2, $cr, $alg, $mode, $pad, $u1c, $u2c, 0, $dt)
                """;
            ins.Parameters.AddWithValue("$rid", roomId);
            ins.Parameters.AddWithValue("$u1", u1);
            ins.Parameters.AddWithValue("$u2", u2);
            ins.Parameters.AddWithValue("$cr", creatorUsername);
            ins.Parameters.AddWithValue("$alg", (int)alg);
            ins.Parameters.AddWithValue("$mode", (int)mode);
            ins.Parameters.AddWithValue("$pad", (int)padding);
            ins.Parameters.AddWithValue("$u1c", creatorIsU1 ? 1 : 0);
            ins.Parameters.AddWithValue("$u2c", creatorIsU1 ? 0 : 1);
            ins.Parameters.AddWithValue("$dt", now);
            ins.ExecuteNonQuery();

            return new ChatRoomDto(
                roomId,
                peerUsername,
                creatorUsername,
                alg,
                mode,
                padding,
                true,
                false,
                true,
                now);
        }
    }

    public IReadOnlyList<ChatRoomDto> GetActiveChatRooms(int userId)
    {
        lock (_lock)
        {
            var list = new List<ChatRoomDto>();
            using var cmd = _conn.CreateCommand();
            cmd.CommandText = """
                SELECT c.RoomId,
                       c.User1Id,
                       c.User2Id,
                       CASE WHEN c.User1Id = $u THEN u2.Username ELSE u1.Username END AS PeerName,
                       c.CreatorUsername,
                       c.Algorithm,
                       c.Mode,
                       c.Padding,
                       c.User1Connected,
                       c.User2Connected,
                       c.IsClosed,
                       c.CreatedAt
                FROM SecretChats c
                JOIN Users u1 ON c.User1Id = u1.Id
                JOIN Users u2 ON c.User2Id = u2.Id
                WHERE (c.User1Id = $u OR c.User2Id = $u) AND c.IsClosed = 0
                ORDER BY c.CreatedAt DESC
                """;
            cmd.Parameters.AddWithValue("$u", userId);
            using var r = cmd.ExecuteReader();
            while (r.Read())
            {
                int u1Id = r.GetInt32(1);
                bool isU1 = u1Id == userId;
                bool u1Conn = r.GetInt32(8) == 1;
                bool u2Conn = r.GetInt32(9) == 1;

                list.Add(new ChatRoomDto(
                    r.GetString(0),
                    r.GetString(3),
                    r.GetString(4),
                    (AlgorithmType)r.GetInt32(5),
                    (CipherModeDto)r.GetInt32(6),
                    (PaddingModeDto)r.GetInt32(7),
                    isU1 ? u1Conn : u2Conn,
                    isU1 ? u2Conn : u1Conn,
                    r.GetInt32(10) == 0,
                    r.GetString(11)));
            }
            return list;
        }
    }

    public (ChatRoomDto? Room, string? PeerUsername) SetChatConnection(string roomId, int userId, bool connected)
    {
        lock (_lock)
        {
            using var cmd = _conn.CreateCommand();
            cmd.CommandText = """
                SELECT c.User1Id, c.User2Id, u1.Username, u2.Username, c.CreatorUsername,
                       c.Algorithm, c.Mode, c.Padding, c.User1Connected, c.User2Connected, c.IsClosed, c.CreatedAt
                FROM SecretChats c
                JOIN Users u1 ON c.User1Id = u1.Id
                JOIN Users u2 ON c.User2Id = u2.Id
                WHERE c.RoomId = $rid AND (c.User1Id = $u OR c.User2Id = $u) AND c.IsClosed = 0
                """;
            cmd.Parameters.AddWithValue("$rid", roomId);
            cmd.Parameters.AddWithValue("$u", userId);
            using var r = cmd.ExecuteReader();
            if (!r.Read())
                return (null, null);

            int u1Id = r.GetInt32(0);
            bool isU1 = u1Id == userId;
            string peerName = isU1 ? r.GetString(3) : r.GetString(2);
            string creator = r.GetString(4);
            var alg = (AlgorithmType)r.GetInt32(5);
            var mode = (CipherModeDto)r.GetInt32(6);
            var pad = (PaddingModeDto)r.GetInt32(7);
            bool u1Conn = isU1 ? connected : r.GetInt32(8) == 1;
            bool u2Conn = !isU1 ? connected : r.GetInt32(9) == 1;
            string createdAt = r.GetString(11);
            r.Close();

            using var upd = _conn.CreateCommand();
            upd.CommandText = isU1
                ? "UPDATE SecretChats SET User1Connected = $val WHERE RoomId = $rid"
                : "UPDATE SecretChats SET User2Connected = $val WHERE RoomId = $rid";
            upd.Parameters.AddWithValue("$val", connected ? 1 : 0);
            upd.Parameters.AddWithValue("$rid", roomId);
            upd.ExecuteNonQuery();

            var dto = new ChatRoomDto(
                roomId,
                peerName,
                creator,
                alg,
                mode,
                pad,
                isU1 ? u1Conn : u2Conn,
                isU1 ? u2Conn : u1Conn,
                true,
                createdAt);

            return (dto, peerName);
        }
    }

    public string? CloseChatRoom(string roomId, int userId)
    {
        lock (_lock)
        {
            using var cmd = _conn.CreateCommand();
            cmd.CommandText = """
                SELECT c.User1Id, u1.Username, u2.Username
                FROM SecretChats c
                JOIN Users u1 ON c.User1Id = u1.Id
                JOIN Users u2 ON c.User2Id = u2.Id
                WHERE c.RoomId = $rid AND (c.User1Id = $u OR c.User2Id = $u) AND c.IsClosed = 0
                """;
            cmd.Parameters.AddWithValue("$rid", roomId);
            cmd.Parameters.AddWithValue("$u", userId);
            using var r = cmd.ExecuteReader();
            if (!r.Read())
                return null;

            string peerName = r.GetInt32(0) == userId ? r.GetString(2) : r.GetString(1);
            r.Close();

            using var upd = _conn.CreateCommand();
            upd.CommandText = "UPDATE SecretChats SET IsClosed = 1, User1Connected = 0, User2Connected = 0 WHERE RoomId = $rid";
            upd.Parameters.AddWithValue("$rid", roomId);
            upd.ExecuteNonQuery();

            return peerName;
        }
    }

    public RoomAccessStatus CheckRoomAccess(string roomId, int senderId, int receiverId)
    {
        lock (_lock)
        {
            using var cmd = _conn.CreateCommand();
            cmd.CommandText = """
                SELECT User1Id, User2Id, User1Connected, User2Connected, IsClosed, Algorithm, Mode, Padding
                FROM SecretChats
                WHERE RoomId = $rid
                LIMIT 1
                """;
            cmd.Parameters.AddWithValue("$rid", roomId);
            using var r = cmd.ExecuteReader();
            if (!r.Read())
                return new RoomAccessStatus(false, false, false, false, false);

            int u1 = r.GetInt32(0);
            int u2 = r.GetInt32(1);
            bool u1Conn = r.GetInt32(2) == 1;
            bool u2Conn = r.GetInt32(3) == 1;
            bool isClosed = r.GetInt32(4) == 1;
            var alg = (AlgorithmType)r.GetInt32(5);
            var mode = (CipherModeDto)r.GetInt32(6);
            var padding = (PaddingModeDto)r.GetInt32(7);

            bool isMember = (u1 == senderId && u2 == receiverId) || (u2 == senderId && u1 == receiverId);
            bool senderConn = (u1 == senderId && u1Conn) || (u2 == senderId && u2Conn);
            bool receiverConn = (u1 == receiverId && u1Conn) || (u2 == receiverId && u2Conn);

            return new RoomAccessStatus(true, isClosed, isMember, senderConn, receiverConn, alg, mode, padding);
        }
    }

    public void Dispose() => _conn.Dispose();
}

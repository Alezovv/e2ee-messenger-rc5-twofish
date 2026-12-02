using System;
using System.Diagnostics;
using System.IO;
using System.Security.Cryptography;
using CryptoCourseWork.Client.Data;
using CryptoCourseWork.Contracts.Enums;
using CryptoCourseWork.Contracts.Messaging;
using CryptoCourseWork.Core.Abstractions;
using CryptoCourseWork.Core.Algorithms.Rc5;
using CryptoCourseWork.Core.Algorithms.Twofish;
using CryptoCourseWork.Core.Modes;
using Microsoft.Data.Sqlite;
using Xunit;
using Xunit.Abstractions;
using CipherMode = CryptoCourseWork.Core.Enums.CipherMode;
using PaddingMode = CryptoCourseWork.Core.Enums.PaddingMode;

namespace CryptoCourseWork.Tests;

public sealed class LocalDatabaseAndBenchmarkTests
{
    private readonly ITestOutputHelper _output;

    public LocalDatabaseAndBenchmarkTests(ITestOutputHelper output)
    {
        _output = output;
    }

    [Fact]
    public async System.Threading.Tasks.Task LocalDatabase_CreatesBackupBeforeSchemaMigration_And_ProtectsSecretsOnDisk()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"DbTest_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string dbPath = Path.Combine(tempDir, "client_legacy.db");
        string keyPath = Path.Combine(tempDir, "db_master.key");

        try
        {
            // Создаём БД старого образца (user_version = 0, без новых столбцов Sessions)
            using (var legacyConn = new SqliteConnection($"Data Source={dbPath}"))
            {
                legacyConn.Open();
                using var cmd = legacyConn.CreateCommand();
                cmd.CommandText = """
                    CREATE TABLE Sessions (
                        Id INTEGER PRIMARY KEY AUTOINCREMENT,
                        PeerUsername TEXT NOT NULL UNIQUE,
                        SharedKeyHex TEXT NOT NULL,
                        Algorithm INTEGER NOT NULL,
                        Mode INTEGER NOT NULL,
                        Padding INTEGER NOT NULL,
                        CreatedAt TEXT NOT NULL
                    );
                    CREATE TABLE Messages (
                        Id INTEGER PRIMARY KEY AUTOINCREMENT,
                        PeerUsername TEXT NOT NULL,
                        IsOutgoing INTEGER NOT NULL,
                        ContentType INTEGER NOT NULL,
                        PlainText TEXT,
                        FilePath TEXT,
                        SentAt TEXT NOT NULL
                    );
                    INSERT INTO Sessions (PeerUsername, SharedKeyHex, Algorithm, Mode, Padding, CreatedAt)
                    VALUES ('legacyPeer', '00112233445566778899AABBCCDDEEFF', 1, 1, 1, '2026-01-01T00:00:00Z');
                    INSERT INTO Messages (PeerUsername, IsOutgoing, ContentType, PlainText, FilePath, SentAt)
                    VALUES ('legacyPeer', 1, 0, 'LegacyPlaintextMessage', NULL, '2026-01-01T00:00:00Z');
                    """;
                cmd.ExecuteNonQuery();
            }

            // Открываем через актуальный LocalDatabase -> временный .bak_* после успешного Commit удаляется
            using (var db = new LocalDatabase(dbPath, keyPath))
            {
                string[] backups = Directory.GetFiles(tempDir, "client_legacy.db.bak_*");
                Assert.Empty(backups);

                var legacySession = await db.GetSessionAsync("legacyPeer");
                Assert.NotNull(legacySession);
                Assert.Equal(Convert.FromHexString("00112233445566778899AABBCCDDEEFF"), legacySession!.Key);

                var legacyMsgs = await db.GetMessagesAsync("legacyPeer");
                Assert.Single(legacyMsgs);
                Assert.Equal("LegacyPlaintextMessage", legacyMsgs[0].PlainText);

                byte[] keyRoomA = RandomNumberGenerator.GetBytes(64);
                byte[] keyRoomB = RandomNumberGenerator.GetBytes(64);
                await db.SaveSessionAsync("modernPeer", keyRoomA, AlgorithmType.Twofish, CipherModeDto.CBC, PaddingModeDto.Pkcs7, "ROOM_A");
                await db.SaveSessionAsync("modernPeer", keyRoomB, AlgorithmType.Rc5, CipherModeDto.CTR, PaddingModeDto.Zeros, "ROOM_B");
                await db.SaveMessageAsync("modernPeer", true, "TopSecretMessageBody", null, MessageContentType.Text, false, "ROOM_A");

                // Проверка изоляции сессий по составному ключу (PeerUsername, RoomId)
                var reloadedA = await db.GetSessionAsync("modernPeer", "ROOM_A");
                var reloadedB = await db.GetSessionAsync("modernPeer", "ROOM_B");
                var missingC = await db.GetSessionAsync("modernPeer", "ROOM_C");
                Assert.NotNull(reloadedA);
                Assert.NotNull(reloadedB);
                Assert.Null(missingC);
                Assert.Equal(keyRoomA, reloadedA!.Key);
                Assert.Equal(keyRoomB, reloadedB!.Key);

                // Проверяем 128-битный формат Safety Number (8 групп по 4 hex-символа)
                string safetyFp = LocalDatabase.ComputeSafetyFingerprint(keyRoomA);
                Assert.Equal(8, safetyFp.Split(' ').Length);
            }

            // Проверяем напрямую сырой SQLite, что И старые, И новые секреты зашифрованы на диске
            using (var inspectConn = new SqliteConnection($"Data Source={dbPath}"))
            {
                inspectConn.Open();
                using var cmd = inspectConn.CreateCommand();
                cmd.CommandText = "SELECT SharedKeyHex FROM Sessions WHERE PeerUsername = 'legacyPeer'";
                string migratedLegacyKey = (string)cmd.ExecuteScalar()!;
                Assert.StartsWith("dpapi-aesgcm:v1:", migratedLegacyKey);

                cmd.CommandText = "SELECT PlainText FROM Messages WHERE PeerUsername = 'legacyPeer'";
                string migratedLegacyMsg = (string)cmd.ExecuteScalar()!;
                Assert.StartsWith("dpapi-aesgcm:v1:", migratedLegacyMsg);
                Assert.DoesNotContain("LegacyPlaintextMessage", migratedLegacyMsg, StringComparison.Ordinal);

                cmd.CommandText = "SELECT SharedKeyHex FROM Sessions WHERE PeerUsername = 'modernPeer' AND RoomId = 'ROOM_A'";
                string storedKey = (string)cmd.ExecuteScalar()!;
                Assert.StartsWith("dpapi-aesgcm:v1:", storedKey);

                cmd.CommandText = "SELECT PlainText FROM Messages WHERE PeerUsername = 'modernPeer'";
                string storedMsg = (string)cmd.ExecuteScalar()!;
                Assert.StartsWith("dpapi-aesgcm:v1:", storedMsg);
                Assert.DoesNotContain("TopSecretMessageBody", storedMsg, StringComparison.Ordinal);
            }
        }
        finally
        {
            try { Directory.Delete(tempDir, true); } catch { }
        }
    }

    [Fact]
    public void LocalDatabase_Throws_Explicitly_Without_Deleting_CorruptedDb()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"CorruptDb_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string dbPath = Path.Combine(tempDir, "corrupt.db");
        string keyPath = Path.Combine(tempDir, "db.key");

        try
        {
            File.WriteAllText(dbPath, "THIS IS NOT A VALID SQLITE DATABASE HEADER");
            Assert.Throws<InvalidOperationException>(() => _ = new LocalDatabase(dbPath, keyPath));
            Assert.True(File.Exists(dbPath)); // Файл не удалён!
        }
        finally
        {
            try { Directory.Delete(tempDir, true); } catch { }
        }
    }

    [Fact]
    public async System.Threading.Tasks.Task RabbitMqService_RequeuesOnTimeout_And_DropsPoisonAfterMaxAttempts()
    {
        using var mq = new CryptoCourseWork.Server.Messaging.RabbitMqService(
            hostName: "nonexistent-broker-host",
            ackTimeout: TimeSpan.FromMilliseconds(50),
            maxDeliveryAttempts: 3);

        await mq.PublishAsync("charlie", "{\"Type\":\"Message\",\"Id\":1}");
        Assert.True(mq.IsDegradedMode);

        // Попытка 1: забираем и НЕ подтверждаем -> после ackTimeout вернётся в очередь
        var p1 = await mq.TryDequeueAsync("charlie");
        Assert.NotNull(p1);
        Assert.True(p1!.IsDegradedInMemory);

        await System.Threading.Tasks.Task.Delay(80);
        // Попытка 2: истечение тайм-аута вернуло пакет
        var p2 = await mq.TryDequeueAsync("charlie");
        Assert.NotNull(p2);
        await mq.AckAsync("charlie", p2!.DeliveryId!, requeue: true);

        // Попытка 3: последняя допустимая попытка
        var p3 = await mq.TryDequeueAsync("charlie");
        Assert.NotNull(p3);
        await mq.AckAsync("charlie", p3!.DeliveryId!, requeue: true);

        // Превышен лимит попыток (3) -> poison message отброшен/не зацикливает очередь
        Assert.Null(await mq.TryDequeueAsync("charlie"));
    }

    [Fact]
    public void LocalSecretProtector_CorruptedKeyFile_ThrowsWithoutOverwriting()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"CryptoCorruptKeyTest_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            string dbPath = Path.Combine(tempDir, "client.db");
            string keyPath = Path.Combine(tempDir, "master.key");
            byte[] corruptedBytes = [0xDE, 0xAD, 0xBE, 0xEF];
            File.WriteAllBytes(keyPath, corruptedBytes);

            Assert.Throws<CryptographicException>(() =>
            {
                using var _ = new LocalDatabase(dbPath, keyPath);
            });

            // Повреждённый файл мастер-ключа НЕ должен тихо перезаписываться новым ключом
            Assert.Equal(corruptedBytes, File.ReadAllBytes(keyPath));
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void Benchmark_Ciphers_AllModes_OneMegabyte_RealMeasurements()
    {
        const int payloadSize = 1024 * 1024; // 1 МБ
        byte[] payload = RandomNumberGenerator.GetBytes(payloadSize);

        var configs = new (string Label, Func<ISymmetricCipher> Factory)[]
        {
            ("RC5-32/12 (128-bit)", () => { var c = new Rc5Cipher(12); c.Init(RandomNumberGenerator.GetBytes(16)); return c; }),
            ("Twofish-128", () => { var c = new TwofishCipher(); c.Init(RandomNumberGenerator.GetBytes(16)); return c; }),
            ("Twofish-192", () => { var c = new TwofishCipher(); c.Init(RandomNumberGenerator.GetBytes(24)); return c; }),
            ("Twofish-256", () => { var c = new TwofishCipher(); c.Init(RandomNumberGenerator.GetBytes(32)); return c; })
        };

        // Разогрев JIT
        foreach (var (_, factory) in configs)
        {
            using var warm = (IDisposable)factory();
            var sym = (ISymmetricCipher)warm;
            byte[] warmIv = new byte[sym.BlockSizeBytes];
            byte[] warmCt = CipherEngine.Encrypt(sym, CipherMode.CTR, PaddingMode.Pkcs7, payload.AsSpan(0, 4096), warmIv);
            _ = CipherEngine.Decrypt(sym, CipherMode.CTR, PaddingMode.Pkcs7, warmCt, warmIv);
        }

        foreach (var (label, factory) in configs)
        {
            using var disposable = (IDisposable)factory();
            var sym = (ISymmetricCipher)disposable;
            byte[] iv = RandomNumberGenerator.GetBytes(sym.BlockSizeBytes);

            foreach (var mode in Enum.GetValues<CipherMode>())
            {
                var swEnc = Stopwatch.StartNew();
                byte[] ct = CipherEngine.Encrypt(sym, mode, PaddingMode.Pkcs7, payload, iv);
                swEnc.Stop();

                var swDec = Stopwatch.StartNew();
                byte[] dec = CipherEngine.Decrypt(sym, mode, PaddingMode.Pkcs7, ct, iv);
                swDec.Stop();

                Assert.Equal(payload.Length, dec.Length);

                double mbEnc = 1.0 / swEnc.Elapsed.TotalSeconds;
                double mbDec = 1.0 / swDec.Elapsed.TotalSeconds;
                _output.WriteLine($"{label,-22} | {mode,-12} | Enc: {swEnc.Elapsed.TotalMilliseconds,7:F2} ms ({mbEnc,6:F2} MB/s) | Dec: {swDec.Elapsed.TotalMilliseconds,7:F2} ms ({mbDec,6:F2} MB/s)");
            }
        }
    }
}

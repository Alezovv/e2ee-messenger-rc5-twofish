using System;
using System.Collections.Generic;
using System.IO;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Threading.Tasks;
using CryptoCourseWork.Client.Network;
using CryptoCourseWork.Contracts.DiffieHellman;
using CryptoCourseWork.Contracts.Enums;
using CryptoCourseWork.Contracts.Messaging;
using CryptoCourseWork.Server.Data;
using CryptoCourseWork.Server.Messaging;
using CryptoCourseWork.Server.Security;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Configuration;
using Xunit;

namespace CryptoCourseWork.Tests;

public sealed class SecurityAuditRegressionTests : IDisposable
{
    private readonly string _tempDir;

    public SecurityAuditRegressionTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"CryptoAuditTest_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
    }

    [Fact]
    public void ServerDatabase_EnforcesCaseInsensitiveUniqueUsernames_And_DetectsLegacyCaseConflicts()
    {
        string dbPath = Path.Combine(_tempDir, "users_nocase.db");
        using (var db = new ServerDatabase(dbPath))
        {
            var (h1, s1) = PasswordHasher.Hash("FirstPass1!", 100_000);
            var (h2, s2) = PasswordHasher.Hash("SecondPass2!", 100_000);

            Assert.True(db.TryRegister("Alice", h1, s1));
            Assert.False(db.TryRegister("alice", h2, s2));
            Assert.False(db.TryRegister("ALICE", h2, s2));

            var accLower = db.GetAccountForLogin("alice");
            var accExact = db.GetAccountForLogin("Alice");
            Assert.NotNull(accLower);
            Assert.NotNull(accExact);
            Assert.Equal(accExact!.Id, accLower!.Id);
            Assert.Equal("Alice", accLower.Username);
            Assert.False(PasswordHasher.Verify("SecondPass2!", accLower.Hash, accLower.Salt));
        }

        // Проверяем обнаружение уже существующих конфликтов регистра при открытии устаревшей БД
        string conflictDbPath = Path.Combine(_tempDir, "users_conflict.db");
        using (var raw = new SqliteConnection($"Data Source={conflictDbPath}"))
        {
            raw.Open();
            using var cmd = raw.CreateCommand();
            cmd.CommandText = """
                CREATE TABLE Users (
                    Id INTEGER PRIMARY KEY AUTOINCREMENT,
                    Username TEXT NOT NULL UNIQUE,
                    PwdHash TEXT NOT NULL,
                    PwdSalt TEXT NOT NULL
                );
                INSERT INTO Users (Username, PwdHash, PwdSalt) VALUES ('Alice', 'H1', 'S1');
                INSERT INTO Users (Username, PwdHash, PwdSalt) VALUES ('alice', 'H2', 'S2');
                """;
            cmd.ExecuteNonQuery();
        }

        Assert.Throws<InvalidOperationException>(() => _ = new ServerDatabase(conflictDbPath));
    }

    [Fact]
    public void PasswordHasher_SupportsLegacyAndConfigurableIterationsWithUpgradeDetection()
    {
        // Старый 100k hex формат без префикса должен проверяться и помечаться на upgrade
        byte[] salt = RandomNumberGenerator.GetBytes(32);
        byte[] legacyHash = Rfc2898DeriveBytes.Pbkdf2("LegacyPass9!", salt, 100_000, HashAlgorithmName.SHA256, 32);

        Assert.True(PasswordHasher.Verify(
            "LegacyPass9!",
            Convert.ToHexString(legacyHash),
            Convert.ToHexString(salt),
            out bool needsUpgrade,
            targetIterations: 210_000));
        Assert.True(needsUpgrade);

        var (v2Hash, v2Salt) = PasswordHasher.Hash("ModernPass9!", iterations: 210_000);
        Assert.StartsWith("pbkdf2-sha256:v2:210000:", v2Hash);
        Assert.True(PasswordHasher.Verify("ModernPass9!", v2Hash, v2Salt, out bool v2NeedsRehash, targetIterations: 210_000));
        Assert.False(v2NeedsRehash);
    }

    [Fact]
    public void DhSessionStore_BindsToRoomId_And_PreventsReplay()
    {
        var store = new DhSessionStore();
        var req = new DhInitRequest("bob", "0123", AlgorithmType.Twofish, CipherModeDto.CBC, PaddingModeDto.Pkcs7, "ROOM_1");
        store.StorePending("alice", "bob", req);

        // Неверная комната не выдаёт ожидающий обмен и не стирает ROOM_1
        Assert.Null(store.TakePending("alice", "bob", "ROOM_OTHER"));
        Assert.Null(store.TakePending("alice", "eve", "ROOM_1"));

        var taken = store.TakePending("alice", "bob", "ROOM_1");
        Assert.NotNull(taken);
        Assert.Equal("ROOM_1", taken!.RoomId);

        // Повторное использование (replay) запрещено
        Assert.Null(store.TakePending("alice", "bob", "ROOM_1"));
    }

    [Fact]
    public async Task Server_Rejects_DhRespondWithoutPending_InvalidEnums_And_OversizedPayloads()
    {
        string dbPath = Path.Combine(_tempDir, "srv_audit.db");
        using var factory = new WebApplicationFactory<Program>().WithWebHostBuilder(builder =>
        {
            builder.ConfigureAppConfiguration((_, cfg) =>
            {
                cfg.AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["Database:Path"] = dbPath,
                    ["Jwt:Secret"] = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)),
                    ["PasswordHashing:Iterations"] = "100000",
                    ["Limits:MaxMessagePayloadBytes"] = "1024",
                    ["RabbitMq:HostName"] = "nonexistent-local-test-host",
                    ["Server:Url"] = "https://localhost:5051"
                });
            });
        });

        var aliceHttp = factory.CreateClient();
        var bobHttp = factory.CreateClient();
        using var alice = new ServerApiClient(aliceHttp, aliceHttp.BaseAddress!.ToString(), ownsHttp: true);
        using var bob = new ServerApiClient(bobHttp, bobHttp.BaseAddress!.ToString(), ownsHttp: true);

        Assert.True((await alice.RegisterAsync("aliceReg", "StrongPass1!")).Success);
        // Повторная регистрация в другом регистре отклоняется
        Assert.False((await alice.RegisterAsync("alicereg", "OtherPass2!")).Success);

        alice.SetToken((await alice.LoginAsync("ALICEREG", "StrongPass1!")).Token!);
        Assert.True((await bob.RegisterAsync("bobReg", "StrongPass2!")).Success);
        bob.SetToken((await bob.LoginAsync("bobReg", "StrongPass2!")).Token!);

        await alice.AddFriendAsync("bobReg");
        await bob.RespondFriendRequestAsync("aliceReg", true);
        var room = await alice.CreateChatRoomAsync(new CreateChatRoomRequest("bobReg", AlgorithmType.Twofish, CipherModeDto.CBC, PaddingModeDto.Pkcs7));
        await bob.JoinChatRoomAsync(room.RoomId);

        // /dh/respond без предварительного /dh/init или без RoomId отклоняется
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            bob.RespondDhAsync(new DhResponseMessage("aliceReg", "02", null)));
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            bob.RespondDhAsync(new DhResponseMessage("aliceReg", "02", room.RoomId)));

        // Недопустимое значение enum отклоняется сервером
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            alice.SendMessageAsync(new EncryptedPayloadMessage(
                "aliceReg", "bobReg", (AlgorithmType)999, CipherModeDto.CBC, PaddingModeDto.Pkcs7,
                Convert.ToBase64String(new byte[16]), Convert.ToBase64String(new byte[16]),
                MessageContentType.Text, null, Convert.ToBase64String(new byte[32]), RoomId: room.RoomId)));

        // Превышение серверного лимита размера сообщения отклоняется
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            alice.SendMessageAsync(new EncryptedPayloadMessage(
                "aliceReg", "bobReg", AlgorithmType.Twofish, CipherModeDto.CBC, PaddingModeDto.Pkcs7,
                Convert.ToBase64String(new byte[16]), Convert.ToBase64String(new byte[2048]),
                MessageContentType.Text, null, Convert.ToBase64String(new byte[32]), RoomId: room.RoomId)));
    }

    [Fact]
    public void ChunkTransferStore_ValidatesMetadataConsistency_IsolatesByRoom_And_Aborts()
    {
        var store = new ChunkTransferStore();
        byte[] iv1 = new byte[16];
        byte[] iv2 = new byte[16];
        iv2[0] = 1;

        var c0 = new EncryptedPayloadMessage(
            "alice", "bob", AlgorithmType.Twofish, CipherModeDto.CBC, PaddingModeDto.Pkcs7,
            Convert.ToBase64String(iv1), Convert.ToBase64String(new byte[16]),
            MessageContentType.File, "doc.bin", "mac", null, "tx1", 0, 2, "ROOM_1", null, 32);

        Assert.Equal(ChunkAddStatus.Added, store.TryAddChunk(c0).Status);

        // Конфликт метаданных (например изменён Algorithm или IV во втором чанке) отклоняет передачу
        var badChunk = c0 with { ChunkIndex = 1, IvBase64 = Convert.ToBase64String(iv2) };
        Assert.Equal(ChunkAddStatus.MetadataMismatch, store.TryAddChunk(badChunk).Status);

        // Тест TransferAbort
        Assert.Equal(ChunkAddStatus.Added, store.TryAddChunk(c0).Status);
        Assert.True(store.AbortTransfer("alice", "ROOM_1", "tx1"));
        Assert.False(store.AbortTransfer("alice", "ROOM_1", "tx1"));
    }

    [Fact]
    [Trait("Category", "RabbitMQ")]
    public async Task RabbitMqService_RealBroker_EndToEnd_PublishPollAckRequeue()
    {
        bool brokerUp = false;
        try
        {
            using var tcp = new TcpClient();
            var ar = tcp.BeginConnect("127.0.0.1", 5672, null, null);
            brokerUp = ar.AsyncWaitHandle.WaitOne(400) && tcp.Connected;
        }
        catch
        {
            brokerUp = false;
        }

        if (!brokerUp)
        {
            // В среде без запущенного Docker RabbitMQ тест пропускается, чтобы не ломать офлайн dotnet test
            return;
        }

        string testUser = $"rmq_test_{Guid.NewGuid():N}";
        using var mq = new RabbitMqService("localhost", ackTimeout: TimeSpan.FromSeconds(5), maxDeliveryAttempts: 3);

        await mq.PublishAsync(testUser, "{\"Type\":\"AuditPing\"}");
        Assert.False(mq.IsDegradedMode);

        var first = await mq.TryDequeueAsync(testUser);
        Assert.NotNull(first);
        Assert.False(first!.IsDegradedInMemory);

        await mq.AckAsync(testUser, first.DeliveryId!, requeue: true);
        var redelivered = await mq.TryDequeueAsync(testUser);
        Assert.NotNull(redelivered);
        Assert.Equal("{\"Type\":\"AuditPing\"}", redelivered!.EnvelopeJson);

        await mq.AckAsync(testUser, redelivered.DeliveryId!, requeue: false);
        Assert.Null(await mq.TryDequeueAsync(testUser));
    }

    [Fact]
    public void ChunkTransferStore_PreservesBufferAcrossRetriesAndChatDispose_UntilCompleteTransfer()
    {
        var store = new ChunkTransferStore();
        string transferId = Guid.NewGuid().ToString("N");
        string roomId = Guid.NewGuid().ToString("N").ToUpperInvariant();
        byte[] part0 = [1, 2, 3, 4];
        byte[] part1 = [5, 6, 7, 8];

        var msg0 = new EncryptedPayloadMessage(
            "alice", "bob", AlgorithmType.Twofish, CipherModeDto.CBC, PaddingModeDto.Pkcs7,
            Convert.ToBase64String(new byte[16]), Convert.ToBase64String(part0),
            MessageContentType.File, "doc.bin", "hmac", null, transferId, 0, 2, roomId, null, 8);
        var msg1 = msg0 with
        {
            PayloadBase64 = Convert.ToBase64String(part1),
            ChunkIndex = 1
        };

        var o0 = store.TryAddChunk(msg0);
        Assert.Equal(ChunkAddStatus.Added, o0.Status);

        var o1 = store.TryAddChunk(msg1);
        Assert.Equal(ChunkAddStatus.Completed, o1.Status);
        Assert.NotNull(o1.TransferKey);
        Assert.Equal([1, 2, 3, 4, 5, 6, 7, 8], o1.AssembledCiphertext);

        // Повторная доставка последнего чанка (после requeue из-за сбоя БД) до CompleteTransfer всё ещё возвращает Completed
        var retry = store.TryAddChunk(msg1);
        Assert.Equal(ChunkAddStatus.Completed, retry.Status);
        Assert.Equal([1, 2, 3, 4, 5, 6, 7, 8], retry.AssembledCiphertext);

        Assert.True(store.CompleteTransfer(o1.TransferKey));
        Assert.False(store.CompleteTransfer(o1.TransferKey));

        // Незавершённая передача в общем ChunkTransferStore не теряется при ChatViewModel.Dispose()
        string partialId = Guid.NewGuid().ToString("N");
        var partialMsg = msg0 with { TransferId = partialId, ChunkIndex = 0, TotalChunks = 2 };
        Assert.Equal(ChunkAddStatus.Added, store.TryAddChunk(partialMsg).Status);

        string dbPath = Path.Combine(_tempDir, "shared_chunk.db");
        string keyPath = Path.Combine(_tempDir, "shared_chunk.key");
        using var localDb = new CryptoCourseWork.Client.Data.LocalDatabase(dbPath, keyPath);
        using var api = new ServerApiClient(new System.Net.Http.HttpClient(), "https://localhost:59999", ownsHttp: true);
        using var dispatcher = new MessageDispatcher(api, localDb, "bob", _ => Task.CompletedTask);
        using (var chatVm = new CryptoCourseWork.Client.ViewModels.ChatViewModel(
            api, localDb, dispatcher, "bob", "alice",
            AlgorithmType.Twofish, CipherModeDto.CBC, PaddingModeDto.Pkcs7,
            roomId: roomId, chunkTransfers: store))
        {
            // При закрытии (Dispose) представления незавершённая передача должна остаться в общем store
        }

        Assert.True(store.AbortTransfer("alice", roomId, partialId));
    }

    [Fact]
    public void DhSessionStore_RestorePending_ReinstatesEntryWhenPublishFails()
    {
        var store = new DhSessionStore();
        string roomId = Guid.NewGuid().ToString("N").ToUpperInvariant();
        var init = new DhInitRequest("bob", "01234", AlgorithmType.Twofish, CipherModeDto.CBC, PaddingModeDto.Pkcs7, roomId);
        store.StorePending("alice", "bob", init);

        var taken = store.TryTakePending("alice", "bob", roomId);
        Assert.NotNull(taken);
        Assert.Null(store.TakePending("alice", "bob", roomId));

        store.RestorePending("alice", "bob", taken!);
        var restored = store.TakePending("alice", "bob", roomId);
        Assert.NotNull(restored);
        Assert.Equal(roomId, restored!.RoomId);
        Assert.Equal(AlgorithmType.Twofish, restored.Algorithm);
    }

    public void Dispose()
    {
        try { Directory.Delete(_tempDir, recursive: true); } catch { }
    }
}

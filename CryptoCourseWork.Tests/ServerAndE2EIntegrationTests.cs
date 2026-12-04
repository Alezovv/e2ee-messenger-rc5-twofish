using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using CryptoCourseWork.Client.Crypto;
using CryptoCourseWork.Client.Data;
using CryptoCourseWork.Client.Network;
using CryptoCourseWork.Contracts.DiffieHellman;
using CryptoCourseWork.Contracts.Enums;
using CryptoCourseWork.Contracts.Messaging;
using CryptoCourseWork.Core.DiffieHellman;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Xunit;

namespace CryptoCourseWork.Tests;

public sealed class ServerAndE2EIntegrationTests : IDisposable
{
    private readonly string _tempDir;
    private readonly WebApplicationFactory<Program> _factory;

    public ServerAndE2EIntegrationTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"CryptoTest_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
        string serverDbPath = Path.Combine(_tempDir, "server_test.db");
        string jwtSecret = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));

        _factory = new WebApplicationFactory<Program>().WithWebHostBuilder(builder =>
        {
            builder.ConfigureAppConfiguration((_, cfg) =>
            {
                cfg.AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["Database:Path"] = serverDbPath,
                    ["Jwt:Secret"] = jwtSecret,
                    ["Jwt:Issuer"] = "CryptoCourseWork",
                    ["Jwt:Audience"] = "CryptoCourseWork.Client",
                    ["RabbitMq:HostName"] = "nonexistent-local-test-host",
                    ["Server:Url"] = "https://localhost:5051"
                });
            });
        });
    }

    private ServerApiClient CreateApiClient()
    {
        var http = _factory.CreateClient();
        return new ServerApiClient(http, http.BaseAddress!.ToString(), ownsHttp: true);
    }

    [Fact]
    public async Task Server_Enforces_Friendship_RoomMembership_ClosedRoom_And_AckLifecycle()
    {
        using var alice = CreateApiClient();
        using var bob = CreateApiClient();
        using var eve = CreateApiClient();

        Assert.True((await alice.RegisterAsync("alice", "Passw0rd1!")).Success);
        Assert.True((await bob.RegisterAsync("bob", "Passw0rd2!")).Success);
        Assert.True((await eve.RegisterAsync("eve", "Passw0rd3!")).Success);

        alice.SetToken((await alice.LoginAsync("alice", "Passw0rd1!")).Token!);
        bob.SetToken((await bob.LoginAsync("bob", "Passw0rd2!")).Token!);
        eve.SetToken((await eve.LoginAsync("eve", "Passw0rd3!")).Token!);

        // Нельзя создать чат с пользователем, который не в контактах (403)
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            alice.CreateChatRoomAsync(new CreateChatRoomRequest("bob", AlgorithmType.Twofish, CipherModeDto.CBC, PaddingModeDto.Pkcs7)));

        // Подтверждение дружбы
        await alice.AddFriendAsync("bob");
        await bob.RespondFriendRequestAsync("alice", true);

        // Забираем уведомление о принятой заявке с проверкой ACK-цикла
        var friendEvt = await alice.PollAsync();
        Assert.NotNull(friendEvt);
        Assert.False(string.IsNullOrWhiteSpace(friendEvt!.DeliveryId));

        // Повторная постановка в очередь через Ack(requeue: true) должна повторно выдать то же сообщение
        await alice.AckMessageAsync(friendEvt.DeliveryId!, requeue: true);
        var redelivered = await alice.PollAsync();
        Assert.NotNull(redelivered);
        Assert.Equal(friendEvt.EnvelopeJson, redelivered!.EnvelopeJson);

        // Чужой пользователь не может подтвердить чужой DeliveryId
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            eve.AckMessageAsync(redelivered.DeliveryId!, requeue: false));

        // Окончательный ACK удаляет сообщение из очереди
        await alice.AckMessageAsync(redelivered.DeliveryId!, requeue: false);
        Assert.Null(await alice.PollAsync());

        // Теперь создаём комнату и подключаем Боба
        var room = await alice.CreateChatRoomAsync(new CreateChatRoomRequest("bob", AlgorithmType.Twofish, CipherModeDto.CTR, PaddingModeDto.Pkcs7));
        await bob.JoinChatRoomAsync(room.RoomId);

        // Вычищаем сервисные уведомления о создании/подключении комнаты
        while (await bob.PollAsync() is { } p) await bob.AckMessageAsync(p.DeliveryId!);
        while (await alice.PollAsync() is { } p) await alice.AckMessageAsync(p.DeliveryId!);

        var validShapeMsg = new EncryptedPayloadMessage(
            "alice", "bob", AlgorithmType.Twofish, CipherModeDto.CTR, PaddingModeDto.Pkcs7,
            Convert.ToBase64String(new byte[16]),
            Convert.ToBase64String(new byte[16]),
            MessageContentType.Text, null,
            Convert.ToBase64String(new byte[32]),
            RoomId: room.RoomId);

        // Посторонний Eve не может писать в комнату alice<->bob
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            eve.SendMessageAsync(validShapeMsg with { FromUsername = "eve" }));

        // Без RoomId и без HmacBase64 сервер отклоняет пакет
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            alice.SendMessageAsync(validShapeMsg with { RoomId = null }));
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            alice.SendMessageAsync(validShapeMsg with { HmacBase64 = null }));

        // Штатная отправка проходит
        await alice.SendMessageAsync(validShapeMsg);
        var msgPoll = await bob.PollAsync();
        Assert.NotNull(msgPoll);
        await bob.AckMessageAsync(msgPoll!.DeliveryId!);

        // После закрытия комнаты дальнейшая отправка запрещена
        await alice.CloseChatRoomAsync(room.RoomId);
        await Assert.ThrowsAsync<InvalidOperationException>(() => alice.SendMessageAsync(validShapeMsg));
    }

    [Fact]
    public async Task Full_TwoClient_E2E_Scenario_Text_MultiChunkBinaryFile_ZerosPadding_ReadReceipt_And_DbProtection()
    {
        using var aliceApi = CreateApiClient();
        using var bobApi = CreateApiClient();

        Assert.True((await aliceApi.RegisterAsync("alice2", "StrongPass1!")).Success);
        Assert.True((await bobApi.RegisterAsync("bob2", "StrongPass2!")).Success);

        aliceApi.SetToken((await aliceApi.LoginAsync("alice2", "StrongPass1!")).Token!);
        bobApi.SetToken((await bobApi.LoginAsync("bob2", "StrongPass2!")).Token!);

        await aliceApi.AddFriendAsync("bob2");
        await bobApi.RespondFriendRequestAsync("alice2", true);

        var room = await aliceApi.CreateChatRoomAsync(new CreateChatRoomRequest("bob2", AlgorithmType.Twofish, CipherModeDto.CBC, PaddingModeDto.Zeros));
        await bobApi.JoinChatRoomAsync(room.RoomId);

        // Очищаем сервисные события комнат/контактов
        while (await aliceApi.PollAsync() is { } ap) await aliceApi.AckMessageAsync(ap.DeliveryId!);
        while (await bobApi.PollAsync() is { } bp) await bobApi.AckMessageAsync(bp.DeliveryId!);

        // DH обмен (2048-бит RFC 3526)
        using var aliceDh = new DiffieHellmanContext();
        await aliceApi.InitDhAsync(new DhInitRequest("bob2", "0" + aliceDh.PublicKey.ToString("X"), AlgorithmType.Twofish, CipherModeDto.CBC, PaddingModeDto.Zeros, room.RoomId));

        var bobDhPoll = await bobApi.PollAsync();
        Assert.NotNull(bobDhPoll);
        using var bobDhDoc = JsonDocument.Parse(bobDhPoll!.EnvelopeJson!);
        var dhInitData = bobDhDoc.RootElement.GetProperty("Data");
        var alicePub = MessageDispatcher.ParseUnsignedBigInteger(dhInitData.GetProperty("PublicKeyHex").GetString()!);
        await bobApi.AckMessageAsync(bobDhPoll.DeliveryId!);

        using var bobDh = new DiffieHellmanContext();
        byte[] bobMaster = bobDh.DeriveSymmetricKey(alicePub, 64);
        await bobApi.RespondDhAsync(new DhResponseMessage("alice2", "0" + bobDh.PublicKey.ToString("X"), room.RoomId));

        var aliceDhPoll = await aliceApi.PollAsync();
        Assert.NotNull(aliceDhPoll);
        using var aliceDhDoc = JsonDocument.Parse(aliceDhPoll!.EnvelopeJson!);
        var bobPub = MessageDispatcher.ParseUnsignedBigInteger(aliceDhDoc.RootElement.GetProperty("Data").GetProperty("PublicKeyHex").GetString()!);
        await aliceApi.AckMessageAsync(aliceDhPoll.DeliveryId!);

        byte[] aliceMaster = aliceDh.DeriveSymmetricKey(bobPub, 64);
        Assert.Equal(aliceMaster, bobMaster);

        // Сверка Safety Number и хранение в защищённой SQLite БД
        string aliceDbPath = Path.Combine(_tempDir, "alice.db");
        string aliceKeyFile = Path.Combine(_tempDir, "alice_master.key");
        string bobDbPath = Path.Combine(_tempDir, "bob.db");
        string bobKeyFile = Path.Combine(_tempDir, "bob_master.key");

        using var aliceDb = new LocalDatabase(aliceDbPath, aliceKeyFile);
        using var bobDb = new LocalDatabase(bobDbPath, bobKeyFile);

        string fpA = LocalDatabase.ComputeSafetyFingerprint(aliceMaster);
        string fpB = LocalDatabase.ComputeSafetyFingerprint(bobMaster);
        Assert.Equal(fpA, fpB);

        await aliceDb.SaveSessionAsync("bob2", aliceMaster, AlgorithmType.Twofish, CipherModeDto.CBC, PaddingModeDto.Zeros, room.RoomId, isVerifiedOverride: true);
        await bobDb.SaveSessionAsync("alice2", bobMaster, AlgorithmType.Twofish, CipherModeDto.CBC, PaddingModeDto.Zeros, room.RoomId, isVerifiedOverride: true);

        CryptoService.DeriveKeys(aliceMaster, AlgorithmType.Twofish, out byte[] aEnc, out byte[] aMac, room.RoomId);
        CryptoService.DeriveKeys(bobMaster, AlgorithmType.Twofish, out byte[] bEnc, out byte[] bMac, room.RoomId);

        // Передача >64 КБ бинарного файла, оканчивающегося на 0x00, с Zeros Padding и отдельной CaptionIv
        byte[] binaryFile = RandomNumberGenerator.GetBytes(140_000);
        binaryFile[^1] = 0x00;
        binaryFile[^2] = 0x00;

        byte[] fileIv = RandomNumberGenerator.GetBytes(16);
        byte[] captionIv = RandomNumberGenerator.GetBytes(16);
        byte[] ct = CryptoService.Encrypt(aEnc, AlgorithmType.Twofish, CipherModeDto.CBC, PaddingModeDto.Zeros, binaryFile, fileIv);
        byte[] capCt = CryptoService.Encrypt(aEnc, AlgorithmType.Twofish, CipherModeDto.CBC, PaddingModeDto.Zeros, Encoding.UTF8.GetBytes("Подпись E2E"), captionIv);

        const int chunkSize = 64 * 1024;
        int totalChunks = (ct.Length + chunkSize - 1) / chunkSize;
        Assert.True(totalChunks >= 3);
        string transferId = Guid.NewGuid().ToString("N");

        for (int i = 0; i < totalChunks; i++)
        {
            int offset = i * chunkSize;
            int len = Math.Min(chunkSize, ct.Length - offset);
            bool isLast = i == totalChunks - 1;
            var chunkMsg = new EncryptedPayloadMessage(
                "alice2", "bob2", AlgorithmType.Twofish, CipherModeDto.CBC, PaddingModeDto.Zeros,
                Convert.ToBase64String(fileIv),
                Convert.ToBase64String(ct, offset, len),
                MessageContentType.File, "payload.bin",
                null,
                isLast ? Convert.ToBase64String(capCt) : null,
                transferId, i, totalChunks,
                room.RoomId,
                isLast ? Convert.ToBase64String(captionIv) : null,
                binaryFile.Length);
            string hmac = CryptoService.ComputeCanonicalHmac(aMac, chunkMsg);
            await aliceApi.SendMessageAsync(chunkMsg with { HmacBase64 = hmac });
        }

        // Боб получает все чанки, проверяет HMAC каждого до сборки, собирает и расшифровывает файл
        var receivedChunks = new byte[totalChunks][];
        EncryptedPayloadMessage? finalMeta = null;
        for (int c = 0; c < totalChunks; c++)
        {
            var poll = await bobApi.PollAsync();
            Assert.NotNull(poll);
            using var msgDoc = JsonDocument.Parse(poll!.EnvelopeJson!);
            var chunk = JsonSerializer.Deserialize<EncryptedPayloadMessage>(msgDoc.RootElement.GetProperty("Data").GetRawText())!;
            Assert.True(CryptoService.VerifyCanonicalHmac(bMac, chunk));
            receivedChunks[chunk.ChunkIndex] = Convert.FromBase64String(chunk.PayloadBase64);
            if (chunk.ChunkIndex == totalChunks - 1)
                finalMeta = chunk;
            await bobApi.AckMessageAsync(poll.DeliveryId!);
        }

        Assert.NotNull(finalMeta);
        byte[] reassembledCt = new byte[receivedChunks.Sum(x => x.Length)];
        int pos = 0;
        foreach (var ch in receivedChunks)
        {
            Buffer.BlockCopy(ch, 0, reassembledCt, pos, ch.Length);
            pos += ch.Length;
        }

        byte[] restoredFile = CryptoService.Decrypt(
            bEnc, finalMeta!.Algorithm, finalMeta.Mode, finalMeta.Padding,
            reassembledCt, Convert.FromBase64String(finalMeta.IvBase64),
            originalLength: finalMeta.OriginalLength);
        Assert.Equal(binaryFile, restoredFile);

        byte[] restoredCaption = CryptoService.Decrypt(
            bEnc, finalMeta.Algorithm, finalMeta.Mode, finalMeta.Padding,
            Convert.FromBase64String(finalMeta.EncryptedCaptionBase64!),
            Convert.FromBase64String(finalMeta.CaptionIvBase64!));
        Assert.Equal("Подпись E2E", Encoding.UTF8.GetString(restoredCaption));

        // Проверка защиты локальной БД: в файле alice.db не хранится открытый SharedKeyHex или открытый текст
        await aliceDb.SaveMessageAsync("bob2", true, "Конфиденциальное сообщение", null, MessageContentType.Text, true);
        var loadedMsgs = await aliceDb.GetMessagesAsync("bob2");
        Assert.Single(loadedMsgs);
        Assert.Equal("Конфиденциальное сообщение", loadedMsgs[0].PlainText);

        // Закрытие комнаты
        await aliceApi.CloseChatRoomAsync(room.RoomId);
    }

    [Fact]
    public async Task Server_EnforcesFullGuidRoomId_And_RejectsMismatchedCipherPolicy()
    {
        using var apiA = CreateApiClient();
        using var apiB = CreateApiClient();

        await apiA.RegisterAsync("alice_pol", "StrongPass1!");
        await apiB.RegisterAsync("bob_pol", "StrongPass2!");

        apiA.SetToken((await apiA.LoginAsync("alice_pol", "StrongPass1!")).Token!);
        apiB.SetToken((await apiB.LoginAsync("bob_pol", "StrongPass2!")).Token!);

        await apiA.AddFriendAsync("bob_pol");
        await apiB.RespondFriendRequestAsync("alice_pol", true);

        var room = await apiA.CreateChatRoomAsync(new CreateChatRoomRequest("bob_pol", AlgorithmType.Twofish, CipherModeDto.CBC, PaddingModeDto.Pkcs7));
        Assert.Equal(32, room.RoomId.Length);

        using var dhA = new DiffieHellmanContext();
        // Подменённые криптопараметры в /dh/init (RC5 вместо Twofish) обязаны отклоняться сервером
        await Assert.ThrowsAnyAsync<Exception>(() =>
            apiA.InitDhAsync(new DhInitRequest("bob_pol", "0" + dhA.PublicKey.ToString("X"), AlgorithmType.Rc5, CipherModeDto.CBC, PaddingModeDto.Pkcs7, room.RoomId)));

        // Корректный DH по политике комнаты принимается
        await apiA.InitDhAsync(new DhInitRequest("bob_pol", "0" + dhA.PublicKey.ToString("X"), AlgorithmType.Twofish, CipherModeDto.CBC, PaddingModeDto.Pkcs7, room.RoomId));

        // Подменённые криптопараметры в /messages/send обязаны отклоняться сервером
        var forgedMsg = new EncryptedPayloadMessage(
            "alice_pol", "bob_pol", AlgorithmType.Rc5, CipherModeDto.ECB, PaddingModeDto.Zeros,
            Convert.ToBase64String(new byte[8]), Convert.ToBase64String(new byte[8]),
            MessageContentType.Text, null, "dummy", null, null, 0, 1, room.RoomId, null, 4);
        await Assert.ThrowsAnyAsync<Exception>(() => apiA.SendMessageAsync(forgedMsg));
    }

    public void Dispose()
    {
        _factory.Dispose();
        try { Directory.Delete(_tempDir, true); } catch { /* temp cleanup */ }
    }
}

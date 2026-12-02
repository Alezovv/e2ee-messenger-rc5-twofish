using System;
using System.Security.Cryptography;
using System.Text;
using CryptoCourseWork.Client.Crypto;
using CryptoCourseWork.Contracts.Enums;
using CryptoCourseWork.Contracts.Messaging;
using Xunit;

namespace CryptoCourseWork.Tests;

public sealed class CanonicalHmacAndSecurityTests
{
    private static EncryptedPayloadMessage CreateSignedSample(
        byte[] macKey,
        byte[] encKey,
        out byte[] captionIv)
    {
        byte[] iv = RandomNumberGenerator.GetBytes(16);
        captionIv = RandomNumberGenerator.GetBytes(16);
        byte[] plain = Encoding.UTF8.GetBytes("Secret E2E message\0");
        byte[] caption = Encoding.UTF8.GetBytes("Secret caption");

        byte[] ct = CryptoService.Encrypt(encKey, AlgorithmType.Twofish, CipherModeDto.CBC, PaddingModeDto.Zeros, plain, iv);
        byte[] capCt = CryptoService.Encrypt(encKey, AlgorithmType.Twofish, CipherModeDto.CBC, PaddingModeDto.Zeros, caption, captionIv);

        var unsigned = new EncryptedPayloadMessage(
            FromUsername: "alice",
            ToUsername: "bob",
            Algorithm: AlgorithmType.Twofish,
            Mode: CipherModeDto.CBC,
            Padding: PaddingModeDto.Zeros,
            IvBase64: Convert.ToBase64String(iv),
            PayloadBase64: Convert.ToBase64String(ct),
            ContentType: MessageContentType.File,
            FileName: "report.bin",
            HmacBase64: null,
            EncryptedCaptionBase64: Convert.ToBase64String(capCt),
            TransferId: "tx-100",
            ChunkIndex: 1,
            TotalChunks: 3,
            RoomId: "ROOM_ABCD1234",
            CaptionIvBase64: Convert.ToBase64String(captionIv),
            OriginalLength: plain.Length);

        string hmac = CryptoService.ComputeCanonicalHmac(macKey, unsigned);
        return unsigned with { HmacBase64 = hmac };
    }

    [Fact]
    public void CanonicalHmac_Rejects_Missing_And_Tampered_Metadata_Or_Payload()
    {
        byte[] master = RandomNumberGenerator.GetBytes(64);
        CryptoService.DeriveKeys(master, AlgorithmType.Twofish, out byte[] encKey, out byte[] macKey, "ROOM_ABCD1234");
        EncryptedPayloadMessage valid = CreateSignedSample(macKey, encKey, out byte[] captionIv);

        Assert.True(CryptoService.VerifyCanonicalHmac(macKey, valid));
        Assert.NotEqual(valid.IvBase64, valid.CaptionIvBase64);

        // Отсутствующий HMAC должен жёстко отклоняться
        Assert.False(CryptoService.VerifyCanonicalHmac(macKey, valid with { HmacBase64 = null }));
        Assert.False(CryptoService.VerifyCanonicalHmac(macKey, valid with { HmacBase64 = "" }));
        Assert.False(CryptoService.VerifyCanonicalHmac(macKey, valid with { HmacBase64 = "not-base64!" }));

        // Любое изменение любого метаполя или полезной нагрузки обязано проваливать HMAC!
        Assert.False(CryptoService.VerifyCanonicalHmac(macKey, valid with { FromUsername = "eve" }));
        Assert.False(CryptoService.VerifyCanonicalHmac(macKey, valid with { ToUsername = "eve" }));
        Assert.False(CryptoService.VerifyCanonicalHmac(macKey, valid with { RoomId = "OTHER_ROOM" }));
        Assert.False(CryptoService.VerifyCanonicalHmac(macKey, valid with { Algorithm = AlgorithmType.Rc5 }));
        Assert.False(CryptoService.VerifyCanonicalHmac(macKey, valid with { Mode = CipherModeDto.ECB }));
        Assert.False(CryptoService.VerifyCanonicalHmac(macKey, valid with { Padding = PaddingModeDto.Pkcs7 }));
        Assert.False(CryptoService.VerifyCanonicalHmac(macKey, valid with { ContentType = MessageContentType.Text }));
        Assert.False(CryptoService.VerifyCanonicalHmac(macKey, valid with { FileName = "evil.exe" }));
        Assert.False(CryptoService.VerifyCanonicalHmac(macKey, valid with { TransferId = "tx-999" }));
        Assert.False(CryptoService.VerifyCanonicalHmac(macKey, valid with { ChunkIndex = 2 }));
        Assert.False(CryptoService.VerifyCanonicalHmac(macKey, valid with { TotalChunks = 9 }));
        Assert.False(CryptoService.VerifyCanonicalHmac(macKey, valid with { OriginalLength = 5 }));
        Assert.False(CryptoService.VerifyCanonicalHmac(macKey, valid with { CaptionIvBase64 = Convert.ToBase64String(RandomNumberGenerator.GetBytes(16)) }));

        byte[] flippedCt = Convert.FromBase64String(valid.PayloadBase64);
        flippedCt[0] ^= 0x01;
        Assert.False(CryptoService.VerifyCanonicalHmac(macKey, valid with { PayloadBase64 = Convert.ToBase64String(flippedCt) }));

        byte[] wrongMacKey = RandomNumberGenerator.GetBytes(32);
        Assert.False(CryptoService.VerifyCanonicalHmac(wrongMacKey, valid));
    }
}

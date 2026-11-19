using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Threading;
using CryptoCourseWork.Core.Abstractions;
using CryptoCourseWork.Core.Algorithms.Rc5;
using CryptoCourseWork.Core.Algorithms.Twofish;
using CryptoCourseWork.Core.Enums;
using CryptoCourseWork.Core.Modes;
using CryptoCourseWork.Core.Padding;
using Xunit;
using CipherMode = CryptoCourseWork.Core.Enums.CipherMode;
using PaddingMode = CryptoCourseWork.Core.Enums.PaddingMode;

namespace CryptoCourseWork.Tests;

public sealed class CipherModesAndPaddingTests
{
    public static IEnumerable<object[]> AllAlgorithmsModesAndPaddings()
    {
        foreach (var alg in new[] { "RC5", "Twofish128", "Twofish192", "Twofish256" })
        foreach (var mode in Enum.GetValues<CipherMode>())
        foreach (var padding in Enum.GetValues<PaddingMode>())
        {
            yield return [alg, mode, padding];
        }
    }

    private static ISymmetricCipher CreateAndInitCipher(string alg)
    {
        return alg switch
        {
            "RC5" => Init(new Rc5Cipher(), RandomNumberGenerator.GetBytes(16)),
            "Twofish128" => Init(new TwofishCipher(), RandomNumberGenerator.GetBytes(16)),
            "Twofish192" => Init(new TwofishCipher(), RandomNumberGenerator.GetBytes(24)),
            "Twofish256" => Init(new TwofishCipher(), RandomNumberGenerator.GetBytes(32)),
            _ => throw new ArgumentOutOfRangeException(nameof(alg))
        };

        static ISymmetricCipher Init(ISymmetricCipher c, byte[] k)
        {
            c.Init(k);
            return c;
        }
    }

    [Theory]
    [MemberData(nameof(AllAlgorithmsModesAndPaddings))]
    public void All_Algorithms_Modes_And_Paddings_RoundTrip_AllBoundarySizes(
        string alg, CipherMode mode, PaddingMode padding)
    {
        using var cipher = (IDisposable)CreateAndInitCipher(alg);
        var sym = (ISymmetricCipher)cipher;
        int blockSize = sym.BlockSizeBytes;
        byte[] iv = RandomNumberGenerator.GetBytes(blockSize);

        // Граничные размеры: 0 (пустой), blockSize - 1, ровно blockSize, > ParallelThresholdBlocks (4099 байт)
        int[] lengths = [0, blockSize - 1, blockSize, (16 * blockSize) + 37, 4099];
        foreach (int len in lengths)
        {
            byte[] plain = RandomNumberGenerator.GetBytes(len);
            // Гарантируем, что данные для Zeros (при проверке с OriginalLength) могут оканчиваться на 0x00!
            if (len >= 2)
                plain[^1] = 0x00;

            byte[] ct = CipherEngine.Encrypt(sym, mode, padding, plain, iv);
            Assert.True(ct.Length > 0 && ct.Length % blockSize == 0);

            int? origLen = padding == PaddingMode.Zeros ? plain.Length : null;
            byte[] dec = CipherEngine.Decrypt(sym, mode, padding, ct, iv, originalLength: origLen);
            Assert.Equal(plain, dec);
        }
    }

    [Fact]
    public void ZerosPadding_WithoutOriginalLength_And_WithOriginalLength_Behavior()
    {
        var pad = new ZerosPadding();
        byte[] binaryWithTrailingZero = [0x41, 0x42, 0x00];
        byte[] padded = pad.Pad(binaryWithTrailingZero, 8);
        Assert.Equal(8, padded.Length);

        // С точным сохранением длины завершающий 0x00 полностью сохраняется
        byte[] restoredExact = pad.Unpad(padded, 8, binaryWithTrailingZero.Length).ToArray();
        Assert.Equal(binaryWithTrailingZero, restoredExact);
    }

    [Fact]
    public void Invalid_Iv_Length_And_Tampered_Padding_Throw()
    {
        using var cipher = new TwofishCipher();
        cipher.Init(new byte[32]);

        Assert.Throws<ArgumentException>(() =>
            CipherEngine.Encrypt(cipher, CipherMode.CBC, PaddingMode.Pkcs7, [1, 2, 3], new byte[8]));

        var pkcs7 = new Pkcs7Padding();
        Assert.Throws<InvalidOperationException>(() =>
            pkcs7.Unpad([1, 2, 3, 4, 5, 6, 7, 9], 8));
    }

    [Fact]
    public void CancellationToken_Aborts_Encryption()
    {
        using var cipher = new Rc5Cipher();
        cipher.Init(new byte[16]);
        byte[] bigData = new byte[1024 * 1024];
        byte[] iv = new byte[8];
        using var cts = new CancellationTokenSource();
        cts.Cancel();

        Assert.ThrowsAny<OperationCanceledException>(() =>
            CipherEngine.Encrypt(cipher, CipherMode.CTR, PaddingMode.Pkcs7, bigData, iv, cancellationToken: cts.Token));
    }

    [Fact]
    public void Tampered_Ciphertext_Changes_Decrypted_Plaintext_Or_Throws_On_Padding()
    {
        using var cipher = new TwofishCipher();
        cipher.Init(RandomNumberGenerator.GetBytes(32));
        byte[] iv = RandomNumberGenerator.GetBytes(16);
        byte[] plain = "Confidential message payload for audit check"u8.ToArray();

        byte[] ct = CipherEngine.Encrypt(cipher, CipherMode.CBC, PaddingMode.Pkcs7, plain, iv);
        byte[] tampered = (byte[])ct.Clone();
        tampered[^1] ^= 0xFF;

        // Повреждение последнего блока CBC с PKCS7 либо ломает набивку, либо меняет расшифрованный текст
        try
        {
            byte[] dec = CipherEngine.Decrypt(cipher, CipherMode.CBC, PaddingMode.Pkcs7, tampered, iv);
            Assert.NotEqual(plain, dec);
        }
        catch (InvalidOperationException)
        {
            // Ожидаемое исключение при нарушении PKCS#7 набивки
        }
    }
}

using System;
using System.Buffers.Binary;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using CryptoCourseWork.Contracts.Enums;
using CryptoCourseWork.Contracts.Messaging;
using CryptoCourseWork.Core.Abstractions;
using CryptoCourseWork.Core.Algorithms.Rc5;
using CryptoCourseWork.Core.Algorithms.Twofish;
using CryptoCourseWork.Core.Modes;
using CoreCipherMode = CryptoCourseWork.Core.Enums.CipherMode;
using CorePaddingMode = CryptoCourseWork.Core.Enums.PaddingMode;

namespace CryptoCourseWork.Client.Crypto;

public static class CryptoService
{
    /// <summary>
    /// Криптографическое разделение общего секрета на независимые ключи шифрования и HMAC
    /// с использованием стандарта HKDF-SHA256 (RFC 5869) и доменным разделением контекста (info).
    /// </summary>
    public static void DeriveKeys(
        byte[] masterKey,
        AlgorithmType alg,
        out byte[] encKey,
        out byte[] macKey,
        string? roomId = null)
    {
        if (masterKey is null || masterKey.Length == 0)
            throw new ArgumentException("Master key cannot be empty.", nameof(masterKey));

        int encKeyLen = alg == AlgorithmType.Rc5 ? 16 : 32;
        encKey = new byte[encKeyLen];
        macKey = new byte[32];

        string roomScope = string.IsNullOrWhiteSpace(roomId) ? "default" : roomId.Trim().ToUpperInvariant();
        byte[] salt = SHA256.HashData(Encoding.UTF8.GetBytes($"CryptoCourseWork|salt|{roomScope}"));
        byte[] encInfo = Encoding.UTF8.GetBytes($"CryptoCourseWork|enc|{roomScope}|{(int)alg}|{encKeyLen}");
        byte[] macInfo = Encoding.UTF8.GetBytes($"CryptoCourseWork|mac|{roomScope}|{(int)alg}|32");

        HKDF.DeriveKey(HashAlgorithmName.SHA256, masterKey, encKey, salt, encInfo);
        HKDF.DeriveKey(HashAlgorithmName.SHA256, masterKey, macKey, salt, macInfo);
    }

    /// <summary>
    /// Формирует каноническое length-prefixed представление всех полей сообщения и их криптографических метаданных
    /// для защиты от подмены, перестановки чанков и downgrade-атак на алгоритм/режим/комнату.
    /// </summary>
    public static byte[] BuildCanonicalHmacInput(EncryptedPayloadMessage msg)
    {
        byte[] ivBytes = Convert.FromBase64String(msg.IvBase64);
        byte[] payloadBytes = Convert.FromBase64String(msg.PayloadBase64);
        byte[] captionIvBytes = string.IsNullOrWhiteSpace(msg.CaptionIvBase64)
            ? []
            : Convert.FromBase64String(msg.CaptionIvBase64);
        byte[] captionBytes = string.IsNullOrWhiteSpace(msg.EncryptedCaptionBase64)
            ? []
            : Convert.FromBase64String(msg.EncryptedCaptionBase64);

        using var ms = new MemoryStream();
        WriteLengthPrefixedString(ms, "CryptoCourseWork.HMAC.v2");
        WriteLengthPrefixedString(ms, msg.FromUsername ?? "");
        WriteLengthPrefixedString(ms, msg.ToUsername ?? "");
        WriteLengthPrefixedString(ms, msg.RoomId ?? "");
        WriteInt32(ms, (int)msg.Algorithm);
        WriteInt32(ms, (int)msg.Mode);
        WriteInt32(ms, (int)msg.Padding);
        WriteInt32(ms, (int)msg.ContentType);
        WriteLengthPrefixedString(ms, msg.FileName ?? "");
        WriteLengthPrefixedString(ms, msg.TransferId ?? "");
        WriteInt32(ms, msg.ChunkIndex);
        WriteInt32(ms, msg.TotalChunks);
        WriteInt32(ms, msg.OriginalLength ?? -1);
        WriteLengthPrefixedBytes(ms, ivBytes);
        WriteLengthPrefixedBytes(ms, payloadBytes);
        WriteLengthPrefixedBytes(ms, captionIvBytes);
        WriteLengthPrefixedBytes(ms, captionBytes);
        return ms.ToArray();
    }

    public static string ComputeCanonicalHmac(byte[] macKey, EncryptedPayloadMessage msg)
    {
        if (macKey is null || macKey.Length == 0)
            throw new ArgumentException("MAC key cannot be empty.", nameof(macKey));

        byte[] canonical = BuildCanonicalHmacInput(msg);
        try
        {
            using var hmac = new HMACSHA256(macKey);
            return Convert.ToBase64String(hmac.ComputeHash(canonical));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(canonical);
        }
    }

    public static bool VerifyCanonicalHmac(byte[] macKey, EncryptedPayloadMessage msg)
    {
        if (macKey is null || macKey.Length == 0 || string.IsNullOrWhiteSpace(msg.HmacBase64))
            return false;

        byte[]? canonical = null;
        try
        {
            byte[] expectedTag = Convert.FromBase64String(msg.HmacBase64);
            if (expectedTag.Length != 32)
                return false;

            canonical = BuildCanonicalHmacInput(msg);
            using var hmac = new HMACSHA256(macKey);
            byte[] actualTag = hmac.ComputeHash(canonical);
            return CryptographicOperations.FixedTimeEquals(expectedTag, actualTag);
        }
        catch
        {
            return false;
        }
        finally
        {
            if (canonical is not null)
                CryptographicOperations.ZeroMemory(canonical);
        }
    }

    private static void WriteInt32(Stream s, int value)
    {
        Span<byte> buf = stackalloc byte[4];
        BinaryPrimitives.WriteInt32BigEndian(buf, value);
        s.Write(buf);
    }

    private static void WriteLengthPrefixedString(Stream s, string value)
    {
        byte[] bytes = Encoding.UTF8.GetBytes(value);
        WriteLengthPrefixedBytes(s, bytes);
    }

    private static void WriteLengthPrefixedBytes(Stream s, ReadOnlySpan<byte> bytes)
    {
        WriteInt32(s, bytes.Length);
        s.Write(bytes);
    }

    public static byte[] Encrypt(
        byte[] key,
        AlgorithmType alg,
        CipherModeDto mode,
        PaddingModeDto padding,
        byte[] plaintext,
        byte[] iv,
        IProgress<double>? progress = null,
        CancellationToken ct = default)
    {
        var cipher = CreateCipher(alg, key);
        try
        {
            return CipherEngine.Encrypt(
                cipher,
                ToCore(mode),
                ToCore(padding),
                plaintext,
                iv,
                progress,
                ct);
        }
        finally
        {
            (cipher as IDisposable)?.Dispose();
        }
    }

    public static byte[] Decrypt(
        byte[] key,
        AlgorithmType alg,
        CipherModeDto mode,
        PaddingModeDto padding,
        byte[] ciphertext,
        byte[] iv,
        IProgress<double>? progress = null,
        CancellationToken ct = default,
        int? originalLength = null)
    {
        var cipher = CreateCipher(alg, key);
        try
        {
            return CipherEngine.Decrypt(
                cipher,
                ToCore(mode),
                ToCore(padding),
                ciphertext,
                iv,
                progress,
                ct,
                originalLength);
        }
        finally
        {
            (cipher as IDisposable)?.Dispose();
        }
    }

    public static ISymmetricCipher CreateCipher(AlgorithmType alg, byte[] key)
    {
        ISymmetricCipher cipher = alg switch
        {
            AlgorithmType.Rc5 => new Rc5Cipher(rounds: 12),
            AlgorithmType.Twofish => new TwofishCipher(),
            _ => throw new ArgumentOutOfRangeException(nameof(alg), $"Неизвестный алгоритм: {alg}")
        };

        cipher.Init(key);
        return cipher;
    }

    public static CoreCipherMode ToCore(CipherModeDto m) => m switch
    {
        CipherModeDto.ECB => CoreCipherMode.ECB,
        CipherModeDto.CBC => CoreCipherMode.CBC,
        CipherModeDto.PCBC => CoreCipherMode.PCBC,
        CipherModeDto.CFB => CoreCipherMode.CFB,
        CipherModeDto.OFB => CoreCipherMode.OFB,
        CipherModeDto.CTR => CoreCipherMode.CTR,
        CipherModeDto.RandomDelta => CoreCipherMode.RandomDelta,
        _ => throw new ArgumentOutOfRangeException(nameof(m), $"Неизвестный режим: {m}")
    };

    public static CorePaddingMode ToCore(PaddingModeDto p) => p switch
    {
        PaddingModeDto.Zeros => CorePaddingMode.Zeros,
        PaddingModeDto.Pkcs7 => CorePaddingMode.Pkcs7,
        PaddingModeDto.AnsiX923 => CorePaddingMode.AnsiX923,
        PaddingModeDto.Iso10126 => CorePaddingMode.Iso10126,
        _ => throw new ArgumentOutOfRangeException(nameof(p), $"Неизвестная набивка: {p}")
    };
}

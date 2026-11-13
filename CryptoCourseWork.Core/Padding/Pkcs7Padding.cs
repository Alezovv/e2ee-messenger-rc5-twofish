using System;
using CryptoCourseWork.Core.Enums;

namespace CryptoCourseWork.Core.Padding;

/// <summary>
/// Реализация дополнения PKCS#7 (RFC 5652).
/// Длина набивки от 1 до blockSize байт. Каждый байт равен значению длины набивки.
/// </summary>
public sealed class Pkcs7Padding : IPadding
{
    public PaddingMode Mode => PaddingMode.Pkcs7;

    public byte[] Pad(ReadOnlySpan<byte> input, int blockSize)
    {
        if (blockSize <= 0 || blockSize > 255)
            throw new ArgumentOutOfRangeException(nameof(blockSize), "Block size must be between 1 and 255 bytes.");

        int padLen = blockSize - (input.Length % blockSize);
        if (padLen == 0)
            padLen = blockSize;

        byte[] result = new byte[input.Length + padLen];
        input.CopyTo(result);
        result.AsSpan(input.Length).Fill((byte)padLen);
        return result;
    }

    public ReadOnlySpan<byte> Unpad(ReadOnlySpan<byte> paddedInput, int blockSize)
    {
        if (paddedInput.Length == 0 || paddedInput.Length % blockSize != 0)
            throw new InvalidOperationException("Padded input length must be a non-zero multiple of block size.");

        int padLen = paddedInput[^1];
        if (padLen <= 0 || padLen > blockSize || padLen > paddedInput.Length)
            throw new InvalidOperationException($"Invalid PKCS#7 padding length: {padLen}.");

        // Проверяем все байты набивки на соответствие значению padLen
        for (int i = paddedInput.Length - padLen; i < paddedInput.Length; i++)
        {
            if (paddedInput[i] != padLen)
                throw new InvalidOperationException("Invalid PKCS#7 padding bytes.");
        }

        return paddedInput[..^padLen];
    }
}


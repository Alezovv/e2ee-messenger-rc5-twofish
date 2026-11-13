using System;
using System.Security.Cryptography;
using CryptoCourseWork.Core.Enums;
using PaddingMode = CryptoCourseWork.Core.Enums.PaddingMode;

namespace CryptoCourseWork.Core.Padding;

/// <summary>
/// Реализация дополнения ISO 10126.
/// Дополняется случайными криптостойкими байтами, последний байт содержит размер дополнения.
/// </summary>
public sealed class Iso10126Padding : IPadding
{
    public PaddingMode Mode => PaddingMode.Iso10126;

    public byte[] Pad(ReadOnlySpan<byte> input, int blockSize)
    {
        if (blockSize <= 0 || blockSize > 255)
            throw new ArgumentOutOfRangeException(nameof(blockSize));

        int padLen = blockSize - (input.Length % blockSize);
        if (padLen == 0)
            padLen = blockSize;

        byte[] result = new byte[input.Length + padLen];
        input.CopyTo(result);

        if (padLen > 1)
        {
            RandomNumberGenerator.Fill(result.AsSpan(input.Length, padLen - 1));
        }

        result[^1] = (byte)padLen;
        return result;
    }

    public ReadOnlySpan<byte> Unpad(ReadOnlySpan<byte> paddedInput, int blockSize)
    {
        if (paddedInput.Length == 0 || paddedInput.Length % blockSize != 0)
            throw new InvalidOperationException("Padded input length must be a non-zero multiple of block size.");

        int padLen = paddedInput[^1];
        if (padLen <= 0 || padLen > blockSize || padLen > paddedInput.Length)
            throw new InvalidOperationException($"Invalid ISO 10126 padding length: {padLen}.");

        return paddedInput[..^padLen];
    }
}


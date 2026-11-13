using System;
using CryptoCourseWork.Core.Enums;

namespace CryptoCourseWork.Core.Padding;

/// <summary>
/// Реализация дополнения ANSI X.923.
/// Дополняется байтами 0x00, последний байт содержит размер дополнения.
/// </summary>
public sealed class AnsiX923Padding : IPadding
{
    public PaddingMode Mode => PaddingMode.AnsiX923;

    public byte[] Pad(ReadOnlySpan<byte> input, int blockSize)
    {
        if (blockSize <= 0 || blockSize > 255)
            throw new ArgumentOutOfRangeException(nameof(blockSize));

        int padLen = blockSize - (input.Length % blockSize);
        if (padLen == 0)
            padLen = blockSize;

        byte[] result = new byte[input.Length + padLen];
        input.CopyTo(result);
        result.AsSpan(input.Length, padLen - 1).Clear();
        result[^1] = (byte)padLen;
        return result;
    }

    public ReadOnlySpan<byte> Unpad(ReadOnlySpan<byte> paddedInput, int blockSize)
    {
        if (paddedInput.Length == 0 || paddedInput.Length % blockSize != 0)
            throw new InvalidOperationException("Padded input length must be a non-zero multiple of block size.");

        int padLen = paddedInput[^1];
        if (padLen <= 0 || padLen > blockSize || padLen > paddedInput.Length)
            throw new InvalidOperationException($"Invalid ANSI X.923 padding length: {padLen}.");

        for (int i = paddedInput.Length - padLen; i < paddedInput.Length - 1; i++)
        {
            if (paddedInput[i] != 0x00)
                throw new InvalidOperationException("Invalid ANSI X.923 padding bytes (expected zeros).");
        }

        return paddedInput[..^padLen];
    }
}


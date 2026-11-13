using System;
using CryptoCourseWork.Core.Enums;

namespace CryptoCourseWork.Core.Padding;

/// <summary>
/// Реализация дополнения нулями (Zeros Padding).
/// Дополняет блок байтами 0x00 до границы блока.
/// </summary>
public sealed class ZerosPadding : IPadding
{
    public PaddingMode Mode => PaddingMode.Zeros;

    public byte[] Pad(ReadOnlySpan<byte> input, int blockSize)
    {
        if (blockSize <= 0)
            throw new ArgumentOutOfRangeException(nameof(blockSize));

        int padLen = blockSize - (input.Length % blockSize);
        if (padLen == 0)
            padLen = blockSize;

        byte[] result = new byte[input.Length + padLen];
        input.CopyTo(result);
        return result;
    }

    public ReadOnlySpan<byte> Unpad(ReadOnlySpan<byte> paddedInput, int blockSize)
    {
        if (paddedInput.Length == 0 || paddedInput.Length % blockSize != 0)
            throw new InvalidOperationException("Padded input length must be a non-zero multiple of block size.");

        int end = paddedInput.Length;
        while (end > 0 && paddedInput[end - 1] == 0)
        {
            end--;
        }

        return paddedInput[..end];
    }

    /// <summary>
    /// Снятие Zeros-набивки с точным восстановлением исходной длины (исключает потерю значащих нулевых байтов)
    /// </summary>
    public ReadOnlySpan<byte> Unpad(ReadOnlySpan<byte> paddedInput, int blockSize, int originalLength)
    {
        if (paddedInput.Length == 0 || paddedInput.Length % blockSize != 0)
            throw new InvalidOperationException("Padded input length must be a non-zero multiple of block size.");
        if (originalLength < 0 || originalLength > paddedInput.Length)
            throw new InvalidOperationException($"Original length ({originalLength}) is out of range [0, {paddedInput.Length}].");

        return paddedInput[..originalLength];
    }
}


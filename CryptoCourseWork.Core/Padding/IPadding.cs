using System;
using CryptoCourseWork.Core.Enums;

namespace CryptoCourseWork.Core.Padding;

/// <summary>
/// Интерфейс для дополнения данных до кратности размеру блока (Padding)
/// </summary>
public interface IPadding
{
    /// <summary>
    /// Режим дополнения
    /// </summary>
    PaddingMode Mode { get; }

    /// <summary>
    /// Дополнить входные данные до размера, кратного blockSize
    /// </summary>
    byte[] Pad(ReadOnlySpan<byte> input, int blockSize);

    /// <summary>
    /// Снять дополнение с блока/массива данных
    /// </summary>
    ReadOnlySpan<byte> Unpad(ReadOnlySpan<byte> paddedInput, int blockSize);
}

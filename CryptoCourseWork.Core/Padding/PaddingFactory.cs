using System;
using CryptoCourseWork.Core.Enums;

namespace CryptoCourseWork.Core.Padding;

/// <summary>
/// Фабрика классов дополнения данных
/// </summary>
public static class PaddingFactory
{
    private static readonly ZerosPadding Zeros = new();
    private static readonly Pkcs7Padding Pkcs7 = new();
    private static readonly AnsiX923Padding AnsiX923 = new();
    private static readonly Iso10126Padding Iso10126 = new();

    public static IPadding Create(PaddingMode mode) => mode switch
    {
        PaddingMode.Zeros => Zeros,
        PaddingMode.Pkcs7 => Pkcs7,
        PaddingMode.AnsiX923 => AnsiX923,
        PaddingMode.Iso10126 => Iso10126,
        _ => throw new ArgumentOutOfRangeException(nameof(mode), $"Unsupported padding mode: {mode}")
    };
}

namespace CryptoCourseWork.Core.Enums;

/// <summary>
/// Режимы дополнения данных (Padding) до границы блока
/// </summary>
public enum PaddingMode
{
    /// <summary>
    /// Дополнение нулями 0x00
    /// </summary>
    Zeros,

    /// <summary>
    /// PKCS#7 (RFC 5652) - каждый байт набивки равен числу добавленных байт
    /// </summary>
    Pkcs7,

    /// <summary>
    /// ANSI X.923 - нули 0x00, последний байт равен длине набивки
    /// </summary>
    AnsiX923,

    /// <summary>
    /// ISO 10126 - случайный шум, последний байт равен длине набивки
    /// </summary>
    Iso10126
}

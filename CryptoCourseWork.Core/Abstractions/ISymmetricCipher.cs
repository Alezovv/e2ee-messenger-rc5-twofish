using System;

namespace CryptoCourseWork.Core.Abstractions;

/// <summary>
/// Единый интерфейс симметричного блочного шифра (RC5, Twofish и др.)
/// </summary>
public interface ISymmetricCipher
{
    /// <summary>
    /// Название алгоритма (например, "RC5-32/12/16", "Twofish-128")
    /// </summary>
    string Name { get; }

    /// <summary>
    /// Размер блока в байтах (RC5 = 8 байт, Twofish = 16 байт)
    /// </summary>
    int BlockSizeBytes { get; }

    /// <summary>
    /// Допустимые размеры ключа в байтах
    /// </summary>
    int[] SupportedKeySizesBytes { get; }

    /// <summary>
    /// Инициализация шифра ключом (процедура Key Schedule / Key Expansion)
    /// </summary>
    void Init(ReadOnlySpan<byte> key);

    /// <summary>
    /// Зашифрование одного блока фиксированной длины (без аллокаций памяти)
    /// </summary>
    void EncryptBlock(ReadOnlySpan<byte> input, Span<byte> output);

    /// <summary>
    /// Расшифрование одного блока фиксированной длины (без аллокаций памяти)
    /// </summary>
    void DecryptBlock(ReadOnlySpan<byte> input, Span<byte> output);
}

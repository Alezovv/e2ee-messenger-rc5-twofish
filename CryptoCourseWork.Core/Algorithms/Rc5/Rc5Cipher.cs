using System;
using System.Buffers.Binary;
using System.Numerics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using CryptoCourseWork.Core.Abstractions;

namespace CryptoCourseWork.Core.Algorithms.Rc5;

/// <summary>
/// Реализация симметричного блочного шифра RC5-32/12/b (RFC 2040).
/// Размер блока: 64 бита (8 байт), 12 раундов, переменная длина ключа (64, 128, 192 или 256 бит; по умолчанию 128 бит / 16 байт).
/// </summary>
public sealed class Rc5Cipher : ISymmetricCipher, IDisposable
{
    // Магические константы RC5 для размера слова w = 32 бита
    private const uint P32 = 0xB7E15163; // Odd((e - 2) * 2^32)
    private const uint Q32 = 0x9E3779B9; // Odd((phi - 1) * 2^32)

    private readonly int _rounds;
    private readonly uint[] _sTable; // Таблица раундовых подключей размера 2 * (r + 1)
    private bool _isInitialized;

    public string Name => $"RC5-32/{_rounds}";
    public int BlockSizeBytes => 8; // 64 бита (2 слова по 32 бита)
    public int KeySizeBytes { get; private set; }

    public int[] SupportedKeySizesBytes => new[] { 8, 16, 24, 32 }; // 64, 128, 192, 256 бит

    /// <summary>
    /// Конструктор RC5 с настраиваемым числом раундов (по умолчанию 12 раундов)
    /// </summary>
    public Rc5Cipher(int rounds = 12)
    {
        if (rounds < 1 || rounds > 255)
            throw new ArgumentOutOfRangeException(nameof(rounds), "Число раундов RC5 должно быть от 1 до 255.");

        _rounds = rounds;
        _sTable = new uint[2 * (_rounds + 1)];
        KeySizeBytes = 16; // 128 бит по умолчанию
    }

    /// <summary>
    /// Процедура Key Expansion
    /// </summary>
    public void Init(ReadOnlySpan<byte> key)
    {
        if (key.IsEmpty || Array.IndexOf(SupportedKeySizesBytes, key.Length) < 0)
            throw new ArgumentException("Длина ключа RC5 должна составлять 8, 16, 24 или 32 байта (64, 128, 192 или 256 бит).", nameof(key));

        ClearSchedule();
        KeySizeBytes = key.Length;

        int b = key.Length;
        const int u = 4; // 4 байта в 32 битном слове
        int c = Math.Max(1, (b + u - 1) / u);

        // Копируем байты ключа в массив 32-битных слов
        Span<uint> l = stackalloc uint[c];
        try
        {
            l.Clear();
            for (int i = 0; i < b; i++)
            {
                l[i / u] |= (uint)key[i] << (8 * (i % u));
            }

            // Инициализируем таблицу раундовых подключей S псевдослучайными константами P и Q
            int t = 2 * (_rounds + 1);
            _sTable[0] = P32;
            for (int i = 1; i < t; i++)
            {
                _sTable[i] = _sTable[i - 1] + Q32;
            }

            // Перемешиваем секретный ключ L в таблицу S (3 * max(t, c) итераций)
            int iterations = 3 * Math.Max(t, c);
            uint a = 0;
            uint bVal = 0;
            int iIdx = 0;
            int jIdx = 0;

            for (int k = 0; k < iterations; k++)
            {
                a = _sTable[iIdx] = BitOperations.RotateLeft(_sTable[iIdx] + a + bVal, 3);
                bVal = l[jIdx] = BitOperations.RotateLeft(l[jIdx] + a + bVal, (int)(a + bVal));

                iIdx = (iIdx + 1) % t;
                jIdx = (jIdx + 1) % c;
            }

            _isInitialized = true;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(l));
        }
    }

    public void ClearSchedule()
    {
        CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(_sTable.AsSpan()));
        _isInitialized = false;
    }

    public void Dispose() => ClearSchedule();

    /// <summary>
    /// Зашифрование одного 64-битного блока (A, B)
    /// </summary>
    public void EncryptBlock(ReadOnlySpan<byte> input, Span<byte> output)
    {
        EnsureInitialized();
        if (input.Length < BlockSizeBytes)
            throw new ArgumentException($"Входной буфер должен быть не менее {BlockSizeBytes} байт.", nameof(input));
        if (output.Length < BlockSizeBytes)
            throw new ArgumentException($"Выходной буфер должен быть не менее {BlockSizeBytes} байт.", nameof(output));

        // Считываем два 32-битных слова
        uint a = BinaryPrimitives.ReadUInt32LittleEndian(input[0..4]);
        uint b = BinaryPrimitives.ReadUInt32LittleEndian(input[4..8]);

        // Начальное отбеливание
        a += _sTable[0];
        b += _sTable[1];

        // 12 раундов RC5
        for (int i = 1; i <= _rounds; i++)
        {
            a = BitOperations.RotateLeft(a ^ b, (int)b) + _sTable[2 * i];
            b = BitOperations.RotateLeft(b ^ a, (int)a) + _sTable[2 * i + 1];
        }

        // Записываем результат
        BinaryPrimitives.WriteUInt32LittleEndian(output[0..4], a);
        BinaryPrimitives.WriteUInt32LittleEndian(output[4..8], b);
    }

    /// <summary>
    /// Расшифрование одного 64-битного блока (A, B)
    /// </summary>
    public void DecryptBlock(ReadOnlySpan<byte> input, Span<byte> output)
    {
        EnsureInitialized();
        if (input.Length < BlockSizeBytes)
            throw new ArgumentException($"Входной буфер должен быть не менее {BlockSizeBytes} байт.", nameof(input));
        if (output.Length < BlockSizeBytes)
            throw new ArgumentException($"Выходной буфер должен быть не менее {BlockSizeBytes} байт.", nameof(output));

        uint a = BinaryPrimitives.ReadUInt32LittleEndian(input[0..4]);
        uint b = BinaryPrimitives.ReadUInt32LittleEndian(input[4..8]);

        // 12 раундов в обратном порядке
        for (int i = _rounds; i >= 1; i--)
        {
            b = BitOperations.RotateRight(b - _sTable[2 * i + 1], (int)a) ^ a;
            a = BitOperations.RotateRight(a - _sTable[2 * i], (int)b) ^ b;
        }

        // Вычитаем начальное отбеливание
        b -= _sTable[1];
        a -= _sTable[0];

        BinaryPrimitives.WriteUInt32LittleEndian(output[0..4], a);
        BinaryPrimitives.WriteUInt32LittleEndian(output[4..8], b);
    }

    private void EnsureInitialized()
    {
        if (!_isInitialized)
            throw new InvalidOperationException("Шифр RC5 не был инициализирован ключом. Вызовите метод Init() перед шифрованием.");
    }
}

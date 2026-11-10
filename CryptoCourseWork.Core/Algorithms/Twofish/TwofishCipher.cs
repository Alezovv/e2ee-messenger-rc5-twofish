using System;
using System.Buffers.Binary;
using System.Numerics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using CryptoCourseWork.Core.Abstractions;

namespace CryptoCourseWork.Core.Algorithms.Twofish;

/// <summary>
/// Реализация симметричного блочного шифра Twofish (Bruce Schneier et al., финалист AES).
/// Размер блока: 128 бит (16 байт), 16 раундов сети Фейстеля,
/// зависимые от ключа S-блоки, MDS-матрица над GF(2^8) и PHT (Pseudo-Hadamard Transform).
/// Поддерживаемые длины ключей: 128, 192, 256 бит.
/// </summary>
public sealed class TwofishCipher : ISymmetricCipher, IDisposable
{
    private const int Rounds = 16;
    private const int TotalSubkeys = 40; // 4 входных + 4 выходных + 32 раундовых

    // Перестановки q0 и q1 (4-битные мини-таблицы t0..t3 по спецификации Twofish)
    private static readonly byte[][] TTable =
    [
        // q0: t0, t1, t2, t3
        [ 0x8, 0x1, 0x7, 0xD, 0x6, 0xF, 0x3, 0x2, 0x0, 0xB, 0x5, 0x9, 0xE, 0xC, 0xA, 0x4 ],
        [ 0xE, 0xC, 0xB, 0x8, 0x1, 0x2, 0x3, 0x5, 0xF, 0x4, 0xA, 0x6, 0x7, 0x0, 0x9, 0xD ],
        [ 0xB, 0xA, 0x5, 0xE, 0x6, 0xD, 0x9, 0x0, 0xC, 0x8, 0xF, 0x3, 0x2, 0x4, 0x7, 0x1 ],
        [ 0xD, 0x7, 0xF, 0x4, 0x1, 0x2, 0x6, 0xE, 0x9, 0xB, 0x3, 0x0, 0x8, 0x5, 0xC, 0xA ],
        // q1: t0, t1, t2, t3
        [ 0x2, 0x8, 0xB, 0xD, 0xF, 0x7, 0x6, 0xE, 0x3, 0x1, 0x9, 0x4, 0x0, 0xA, 0xC, 0x5 ],
        [ 0x1, 0xE, 0x2, 0xB, 0x4, 0xC, 0x3, 0x7, 0x6, 0xD, 0xA, 0x5, 0xF, 0x9, 0x0, 0x8 ],
        [ 0x4, 0xC, 0x7, 0x5, 0x1, 0x6, 0x9, 0xA, 0x0, 0xE, 0xD, 0x8, 0x2, 0xB, 0x3, 0xF ],
        [ 0xB, 0x9, 0x5, 0x1, 0xC, 0x3, 0xD, 0xE, 0x6, 0x4, 0x7, 0xF, 0x2, 0x0, 0x8, 0xA ]
    ];

    // Предвычисленные 8-битные перестановки Q0 и Q1
    private static readonly byte[] Q0 = new byte[256];
    private static readonly byte[] Q1 = new byte[256];

    // MDS матрица над GF(2^8) с полиномом x^8 + x^6 + x^5 + x^3 + 1 (0x169)
    // MDS = [ 01  EF  5B  5B ]
    //       [ 5B  EF  EF  01 ]
    //       [ EF  5B  01  EF ]
    //       [ EF  01  EF  5B ]
    private static readonly uint[] MdsTable0 = new uint[256];
    private static readonly uint[] MdsTable1 = new uint[256];
    private static readonly uint[] MdsTable2 = new uint[256];
    private static readonly uint[] MdsTable3 = new uint[256];

    // Матрица Рида-Соломона (RS) (4 x 8) для расчёта вектора S ключа
    private static readonly byte[,] RsMatrix = new byte[4, 8]
    {
        { 0x01, 0xA4, 0x55, 0x87, 0x5A, 0x58, 0xDB, 0x9E },
        { 0xA4, 0x56, 0x82, 0xF3, 0x1E, 0xC6, 0x68, 0xE5 },
        { 0x02, 0xA1, 0xFC, 0xC1, 0x47, 0xAE, 0x3D, 0x19 },
        { 0xA4, 0x55, 0x87, 0x5A, 0x58, 0xDB, 0x9E, 0x03 }
    };

    static TwofishCipher()
    {
        InitializeQPermutations();
        InitializeMdsTables();
    }

    public string Name => $"Twofish-{KeySizeBytes * 8}";
    public int BlockSizeBytes => 16; // 128 бит
    public int KeySizeBytes { get; private set; } = 16;
    public int[] SupportedKeySizesBytes => new[] { 16, 24, 32 }; // 128, 192, 256 бит

    private readonly uint[] _subkeys = new uint[TotalSubkeys];
    // Предвычисленные S-блоки, объединённые с MDS-матрицей для мгновенного раунда g(X)
    private readonly uint[] _sBoxMds0 = new uint[256];
    private readonly uint[] _sBoxMds1 = new uint[256];
    private readonly uint[] _sBoxMds2 = new uint[256];
    private readonly uint[] _sBoxMds3 = new uint[256];
    private bool _isInitialized;

    public void Init(ReadOnlySpan<byte> key)
    {
        int keyLen = key.Length;
        if (keyLen != 16 && keyLen != 24 && keyLen != 32)
            throw new ArgumentException("Длина ключа Twofish должна быть 16, 24 или 32 байта (128, 192 или 256 бит).", nameof(key));

        ClearSchedule();
        KeySizeBytes = keyLen;
        int k = keyLen / 8; // k = 2 (128 бит), k = 3 (192 бит), k = 4 (256 бит)

        // 1. Копируем ключ в 32-битные слова Me и Mo
        Span<uint> me = stackalloc uint[k];
        Span<uint> mo = stackalloc uint[k];
        Span<uint> sVec = stackalloc uint[k];
        Span<byte> sBytes0 = stackalloc byte[k];
        Span<byte> sBytes1 = stackalloc byte[k];
        Span<byte> sBytes2 = stackalloc byte[k];
        Span<byte> sBytes3 = stackalloc byte[k];
        try
        {
            for (int i = 0; i < k; i++)
            {
                me[i] = BinaryPrimitives.ReadUInt32LittleEndian(key.Slice(2 * i * 4, 4));
                mo[i] = BinaryPrimitives.ReadUInt32LittleEndian(key.Slice((2 * i + 1) * 4, 4));
            }

            // 2. Вычисляем вектор S[0..k-1] через матрицу Рида-Соломона (RS)
            for (int i = 0; i < k; i++)
            {
                ReadOnlySpan<byte> keyChunk = key.Slice((k - 1 - i) * 8, 8);
                uint sWord = 0;
                for (int row = 0; row < 4; row++)
                {
                    byte b = 0;
                    for (int col = 0; col < 8; col++)
                    {
                        b ^= GfMultiply(RsMatrix[row, col], keyChunk[col], 0x14D); // полином RS: x^8 + x^6 + x^3 + x^2 + 1 (0x14D)
                    }
                    sWord |= (uint)b << (row * 8);
                }
                sVec[i] = sWord;
            }

            // 3. Вычисляем 40 раундовых подключей K_0..K_39 с помощью h-функции
            const uint rho = 0x01010101;
            for (int i = 0; i < TotalSubkeys / 2; i++)
            {
                uint xA = (uint)(2 * i) * rho;
                uint xB = (uint)(2 * i + 1) * rho;

                uint a = HFunction(xA, me, k);
                uint b = BitOperations.RotateLeft(HFunction(xB, mo, k), 8);

                _subkeys[2 * i] = a + b;
                _subkeys[2 * i + 1] = BitOperations.RotateLeft(a + 2 * b, 9);
            }

            // 4. Предвычисляем 4 таблицы sBoxMds[0..3], комбинирующие зависимые от ключа S-блоки и MDS
            for (int i = 0; i < k; i++)
            {
                sBytes0[i] = (byte)(sVec[i] & 0xFF);
                sBytes1[i] = (byte)((sVec[i] >> 8) & 0xFF);
                sBytes2[i] = (byte)((sVec[i] >> 16) & 0xFF);
                sBytes3[i] = (byte)((sVec[i] >> 24) & 0xFF);
            }

            for (int x = 0; x < 256; x++)
            {
                byte y0 = (byte)x;
                byte y1 = (byte)x;
                byte y2 = (byte)x;
                byte y3 = (byte)x;

                if (k == 4)
                {
                    y0 = (byte)(Q1[y0] ^ sBytes0[3]);
                    y1 = (byte)(Q0[y1] ^ sBytes1[3]);
                    y2 = (byte)(Q0[y2] ^ sBytes2[3]);
                    y3 = (byte)(Q1[y3] ^ sBytes3[3]);
                }
                if (k >= 3)
                {
                    y0 = (byte)(Q1[y0] ^ sBytes0[2]);
                    y1 = (byte)(Q1[y1] ^ sBytes1[2]);
                    y2 = (byte)(Q0[y2] ^ sBytes2[2]);
                    y3 = (byte)(Q0[y3] ^ sBytes3[2]);
                }
                // k >= 2 (всегда верно для Twofish)
                y0 = Q1[(byte)(Q0[(byte)(Q0[y0] ^ sBytes0[1])] ^ sBytes0[0])];
                y1 = Q0[(byte)(Q0[(byte)(Q1[y1] ^ sBytes1[1])] ^ sBytes1[0])];
                y2 = Q1[(byte)(Q1[(byte)(Q0[y2] ^ sBytes2[1])] ^ sBytes2[0])];
                y3 = Q0[(byte)(Q1[(byte)(Q1[y3] ^ sBytes3[1])] ^ sBytes3[0])];

                _sBoxMds0[x] = MdsTable0[y0];
                _sBoxMds1[x] = MdsTable1[y1];
                _sBoxMds2[x] = MdsTable2[y2];
                _sBoxMds3[x] = MdsTable3[y3];
            }

            _isInitialized = true;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(me));
            CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(mo));
            CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(sVec));
            CryptographicOperations.ZeroMemory(sBytes0);
            CryptographicOperations.ZeroMemory(sBytes1);
            CryptographicOperations.ZeroMemory(sBytes2);
            CryptographicOperations.ZeroMemory(sBytes3);
        }
    }

    public void ClearSchedule()
    {
        CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(_subkeys.AsSpan()));
        CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(_sBoxMds0.AsSpan()));
        CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(_sBoxMds1.AsSpan()));
        CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(_sBoxMds2.AsSpan()));
        CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(_sBoxMds3.AsSpan()));
        _isInitialized = false;
    }

    public void Dispose() => ClearSchedule();

    public void EncryptBlock(ReadOnlySpan<byte> input, Span<byte> output)
    {
        EnsureInitialized();
        if (input.Length < 16)
            throw new ArgumentException("Входной блок должен быть не менее 16 байт.", nameof(input));
        if (output.Length < 16)
            throw new ArgumentException("Выходной блок должен быть не менее 16 байт.", nameof(output));

        // Входное отбеливание (Input Whitening)
        uint r0 = BinaryPrimitives.ReadUInt32LittleEndian(input.Slice(0, 4)) ^ _subkeys[0];
        uint r1 = BinaryPrimitives.ReadUInt32LittleEndian(input.Slice(4, 4)) ^ _subkeys[1];
        uint r2 = BinaryPrimitives.ReadUInt32LittleEndian(input.Slice(8, 4)) ^ _subkeys[2];
        uint r3 = BinaryPrimitives.ReadUInt32LittleEndian(input.Slice(12, 4)) ^ _subkeys[3];

        // 16 раундов сети Фейстеля Twofish
        for (int r = 0; r < Rounds; r++)
        {
            uint t0 = GFunction(r0);
            uint t1 = GFunction(BitOperations.RotateLeft(r1, 8));

            // PHT (Pseudo-Hadamard Transform) + Subkeys
            uint f0 = t0 + t1 + _subkeys[2 * r + 8];
            uint f1 = t0 + 2 * t1 + _subkeys[2 * r + 9];

            uint r2New = BitOperations.RotateRight(r2 ^ f0, 1);
            uint r3New = BitOperations.RotateLeft(r3, 1) ^ f1;

            if (r < Rounds - 1)
            {
                // Своп для следующего раунда
                r2 = r0;
                r3 = r1;
                r0 = r2New;
                r1 = r3New;
            }
            else
            {
                // В последнем раунде своп не выполняется
                r2 = r2New;
                r3 = r3New;
            }
        }

        // Выходное отбеливание (Output Whitening: отмена последнего свопа, r0..r3)
        BinaryPrimitives.WriteUInt32LittleEndian(output.Slice(0, 4), r0 ^ _subkeys[4]);
        BinaryPrimitives.WriteUInt32LittleEndian(output.Slice(4, 4), r1 ^ _subkeys[5]);
        BinaryPrimitives.WriteUInt32LittleEndian(output.Slice(8, 4), r2 ^ _subkeys[6]);
        BinaryPrimitives.WriteUInt32LittleEndian(output.Slice(12, 4), r3 ^ _subkeys[7]);
    }

    public void DecryptBlock(ReadOnlySpan<byte> input, Span<byte> output)
    {
        EnsureInitialized();
        if (input.Length < 16)
            throw new ArgumentException("Входной блок должен быть не менее 16 байт.", nameof(input));
        if (output.Length < 16)
            throw new ArgumentException("Выходной блок должен быть не менее 16 байт.", nameof(output));

        // Снятие выходного отбеливания
        uint r0 = BinaryPrimitives.ReadUInt32LittleEndian(input.Slice(0, 4)) ^ _subkeys[4];
        uint r1 = BinaryPrimitives.ReadUInt32LittleEndian(input.Slice(4, 4)) ^ _subkeys[5];
        uint r2 = BinaryPrimitives.ReadUInt32LittleEndian(input.Slice(8, 4)) ^ _subkeys[6];
        uint r3 = BinaryPrimitives.ReadUInt32LittleEndian(input.Slice(12, 4)) ^ _subkeys[7];

        // 16 раундов в обратном порядке
        for (int r = Rounds - 1; r >= 0; r--)
        {
            uint t0 = GFunction(r0);
            uint t1 = GFunction(BitOperations.RotateLeft(r1, 8));

            uint f0 = t0 + t1 + _subkeys[2 * r + 8];
            uint f1 = t0 + 2 * t1 + _subkeys[2 * r + 9];

            uint r2Old = BitOperations.RotateLeft(r2, 1) ^ f0;
            uint r3Old = BitOperations.RotateRight(r3 ^ f1, 1);

            if (r > 0)
            {
                r2 = r0;
                r3 = r1;
                r0 = r2Old;
                r1 = r3Old;
            }
            else
            {
                r2 = r2Old;
                r3 = r3Old;
            }
        }

        // Снятие входного отбеливания
        BinaryPrimitives.WriteUInt32LittleEndian(output.Slice(0, 4), r0 ^ _subkeys[0]);
        BinaryPrimitives.WriteUInt32LittleEndian(output.Slice(4, 4), r1 ^ _subkeys[1]);
        BinaryPrimitives.WriteUInt32LittleEndian(output.Slice(8, 4), r2 ^ _subkeys[2]);
        BinaryPrimitives.WriteUInt32LittleEndian(output.Slice(12, 4), r3 ^ _subkeys[3]);
    }

    /// <summary>
    /// Функция g(X): 4 быстрых поиска в предвычисленных таблицах S-box+MDS (без аллокаций)
    /// </summary>
    private uint GFunction(uint x)
    {
        return _sBoxMds0[x & 0xFF] ^
               _sBoxMds1[(x >> 8) & 0xFF] ^
               _sBoxMds2[(x >> 16) & 0xFF] ^
               _sBoxMds3[(x >> 24) & 0xFF];
    }

    /// <summary>
    /// Функция h(X, L): используется при генерации подключей (key schedule)
    /// </summary>
    private static uint HFunction(uint x, ReadOnlySpan<uint> lVec, int k)
    {
        byte b0 = (byte)(x & 0xFF);
        byte b1 = (byte)((x >> 8) & 0xFF);
        byte b2 = (byte)((x >> 16) & 0xFF);
        byte b3 = (byte)((x >> 24) & 0xFF);

        if (k == 4)
        {
            b0 = (byte)(Q1[b0] ^ ((lVec[3] >> 0) & 0xFF));
            b1 = (byte)(Q0[b1] ^ ((lVec[3] >> 8) & 0xFF));
            b2 = (byte)(Q0[b2] ^ ((lVec[3] >> 16) & 0xFF));
            b3 = (byte)(Q1[b3] ^ ((lVec[3] >> 24) & 0xFF));
        }
        if (k >= 3)
        {
            b0 = (byte)(Q1[b0] ^ ((lVec[2] >> 0) & 0xFF));
            b1 = (byte)(Q1[b1] ^ ((lVec[2] >> 8) & 0xFF));
            b2 = (byte)(Q0[b2] ^ ((lVec[2] >> 16) & 0xFF));
            b3 = (byte)(Q0[b3] ^ ((lVec[2] >> 24) & 0xFF));
        }
        // k >= 2
        b0 = Q1[(byte)(Q0[(byte)(Q0[b0] ^ ((lVec[1] >> 0) & 0xFF))] ^ ((lVec[0] >> 0) & 0xFF))];
        b1 = Q0[(byte)(Q0[(byte)(Q1[b1] ^ ((lVec[1] >> 8) & 0xFF))] ^ ((lVec[0] >> 8) & 0xFF))];
        b2 = Q1[(byte)(Q1[(byte)(Q0[b2] ^ ((lVec[1] >> 16) & 0xFF))] ^ ((lVec[0] >> 16) & 0xFF))];
        b3 = Q0[(byte)(Q1[(byte)(Q1[b3] ^ ((lVec[1] >> 24) & 0xFF))] ^ ((lVec[0] >> 24) & 0xFF))];

        return MdsTable0[b0] ^ MdsTable1[b1] ^ MdsTable2[b2] ^ MdsTable3[b3];
    }

    #region Инициализация констант Twofish (Q-перестановки, MDS матрицы, GF умножение)

    private static void InitializeQPermutations()
    {
        for (int i = 0; i < 256; i++)
        {
            byte a0 = (byte)(i >> 4);
            byte b0 = (byte)(i & 0xF);

            // Q0
            byte a1 = (byte)(a0 ^ b0);
            byte b1 = (byte)(a0 ^ Ror4(b0, 1) ^ ((8 * a0) & 0xF));
            byte a2 = TTable[0][a1];
            byte b2 = TTable[1][b1];
            byte a3 = (byte)(a2 ^ b2);
            byte b3 = (byte)(a2 ^ Ror4(b2, 1) ^ ((8 * a2) & 0xF));
            byte a4 = TTable[2][a3];
            byte b4 = TTable[3][b3];
            Q0[i] = (byte)((b4 << 4) | a4);

            // Q1
            a0 = (byte)(i >> 4);
            b0 = (byte)(i & 0xF);
            a1 = (byte)(a0 ^ b0);
            b1 = (byte)(a0 ^ Ror4(b0, 1) ^ ((8 * a0) & 0xF));
            a2 = TTable[4][a1];
            b2 = TTable[5][b1];
            a3 = (byte)(a2 ^ b2);
            b3 = (byte)(a2 ^ Ror4(b2, 1) ^ ((8 * a2) & 0xF));
            a4 = TTable[6][a3];
            b4 = TTable[7][b3];
            Q1[i] = (byte)((b4 << 4) | a4);
        }
    }

    private static byte Ror4(byte val, int shift) => (byte)(((val >> shift) | (val << (4 - shift))) & 0xF);

    private static byte GfMultiply(byte a, byte b, int poly)
    {
        int res = 0;
        int t = a;
        for (int i = 0; i < 8; i++)
        {
            if ((b & (1 << i)) != 0)
                res ^= t;
            t <<= 1;
            if ((t & 0x100) != 0)
                t ^= poly;
        }
        return (byte)res;
    }

    private static void InitializeMdsTables()
    {
        // Полином MDS: x^8 + x^6 + x^5 + x^3 + 1 (0x169)
        const int mdsPoly = 0x169;
        for (int i = 0; i < 256; i++)
        {
            byte x = (byte)i;
            byte m01 = x;
            byte m5b = GfMultiply(0x5B, x, mdsPoly);
            byte mef = GfMultiply(0xEF, x, mdsPoly);

            // Столбцы MDS:
            // Col 0: [01, 5B, EF, EF]^T
            MdsTable0[i] = (uint)(m01 | (m5b << 8) | (mef << 16) | (mef << 24));
            // Col 1: [EF, EF, 5B, 01]^T
            MdsTable1[i] = (uint)(mef | (mef << 8) | (m5b << 16) | (m01 << 24));
            // Col 2: [5B, EF, 01, EF]^T (по спецификации Twofish §4.2)
            MdsTable2[i] = (uint)(m5b | (mef << 8) | (m01 << 16) | (mef << 24));
            // Col 3: [5B, 01, EF, 5B]^T
            MdsTable3[i] = (uint)(m5b | (m01 << 8) | (mef << 16) | (m5b << 24));
        }
    }

    private void EnsureInitialized()
    {
        if (!_isInitialized)
            throw new InvalidOperationException("Шифр Twofish не был инициализирован ключом. Вызовите Init().");
    }

    #endregion
}

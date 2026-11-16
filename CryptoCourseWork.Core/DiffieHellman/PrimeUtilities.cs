using System;
using System.Numerics;
using System.Security.Cryptography;

namespace CryptoCourseWork.Core.DiffieHellman;

/// <summary>
/// Утилиты для работы с большими простыми числами (тест Миллера-Рабина, генерация)
/// </summary>
public static class PrimeUtilities
{
    /// <summary>
    /// Проверка числа на простоту тестом Миллера-Рабина (Miller-Rabin Primality Test)
    /// </summary>
    /// <param name="source">Проверяемое число n</param>
    /// <param name="rounds">Количество раундов (вероятность ошибки не более 4^(-rounds))</param>
    public static bool IsProbablePrime(BigInteger source, int rounds = 25)
    {
        if (rounds <= 0)
            throw new ArgumentOutOfRangeException(nameof(rounds), "Number of Miller-Rabin rounds must be greater than 0.");

        if (source <= 1) return false;
        if (source <= 3) return true;
        if (source.IsEven) return false;

        // Представляем source - 1 = 2^s * d, где d нечетно
        BigInteger d = source - 1;
        int s = 0;
        while (d.IsEven)
        {
            d >>= 1;
            s++;
        }

        // Выполняем rounds независимых раундов
        for (int i = 0; i < rounds; i++)
        {
            BigInteger a = GenerateRandomInRange(2, source - 2);
            BigInteger x = BigInteger.ModPow(a, d, source);

            if (x == 1 || x == source - 1)
                continue;

            bool composite = true;
            for (int r = 1; r < s; r++)
            {
                x = BigInteger.ModPow(x, 2, source);
                if (x == source - 1)
                {
                    composite = false;
                    break;
                }
            }

            if (composite)
                return false;
        }

        return true;
    }

    /// <summary>
    /// Генерация криптографически стойкого случайного BigInteger в диапазоне [min, max]
    /// </summary>
    public static BigInteger GenerateRandomInRange(BigInteger min, BigInteger max)
    {
        if (min > max)
            throw new ArgumentException("min must be <= max");

        BigInteger range = max - min + 1;
        int byteLength = range.ToByteArray().Length;
        byte[] bytes = new byte[byteLength];

        BigInteger value;
        do
        {
            RandomNumberGenerator.Fill(bytes);
            // Обеспечиваем положительное число
            bytes[^1] &= 0x7F;
            value = new BigInteger(bytes);
        } while (value >= range);

        return min + value;
    }

    /// <summary>
    /// Генерация случайного вероятного простого числа заданной битовой длины
    /// </summary>
    public static BigInteger GenerateProbablePrime(int bitLength, int rounds = 25)
    {
        if (bitLength < 8)
            throw new ArgumentOutOfRangeException(nameof(bitLength), "Bit length must be at least 8.");
        if (rounds <= 0)
            throw new ArgumentOutOfRangeException(nameof(rounds), "Number of Miller-Rabin rounds must be greater than 0.");

        int byteLength = (bitLength + 7) / 8;
        byte[] bytes = new byte[byteLength];

        while (true)
        {
            RandomNumberGenerator.Fill(bytes);

            // Устанавливаем старший бит (чтобы длина была ровно bitLength) и младший бит (чтобы было нечетным)
            int topBitIndex = (bitLength - 1) % 8;
            bytes[^1] = (byte)((bytes[^1] & ((1 << (topBitIndex + 1)) - 1)) | (1 << topBitIndex));
            bytes[0] |= 1;

            // Защита от отрицательного знака в BigInteger
            byte[] positiveBytes = new byte[byteLength + 1];
            Array.Copy(bytes, positiveBytes, byteLength);

            BigInteger candidate = new(positiveBytes);
            if (candidate.GetBitLength() == bitLength && IsProbablePrime(candidate, rounds))
            {
                return candidate;
            }
        }
    }
}

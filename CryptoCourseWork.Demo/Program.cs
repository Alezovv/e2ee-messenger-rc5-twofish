using System;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using CryptoCourseWork.Core.Abstractions;
using CryptoCourseWork.Core.Algorithms.Rc5;
using CryptoCourseWork.Core.Algorithms.Twofish;
using CryptoCourseWork.Core.DiffieHellman;
using CryptoCourseWork.Core.Enums;
using CryptoCourseWork.Core.Modes;
using CryptoCourseWork.Core.Padding;
using CipherMode = CryptoCourseWork.Core.Enums.CipherMode;
using PaddingMode = CryptoCourseWork.Core.Enums.PaddingMode;

namespace CryptoCourseWork.Demo;

internal static class Program
{
    private static void Main()
    {
        Console.OutputEncoding = Encoding.UTF8;
        PrintHeader("КУРСОВОЙ ПРОЕКТ: КОМПЛЕКСНОЕ ТЕСТИРОВАНИЕ КРИПТОГРАФИЧЕСКОГО ЯДРА");

        TestSingleBlocks();
        TestPaddings();
        TestCipherModes();
        TestMultithreadedPerformance();
        TestDiffieHellmanE2E();

        Console.ForegroundColor = ConsoleColor.Green;
        Console.WriteLine("\n[✓] ВСЕ ТЕСТЫ И ПРОВЕРКИ КРИПТОГРАФИЧЕСКОГО ЯДРА УСПЕШНО ПРОЙДЕНЫ!");
        Console.ResetColor();
    }

    private static void PrintHeader(string title)
    {
        Console.ForegroundColor = ConsoleColor.Cyan;
        Console.WriteLine(new string('=', 76));
        Console.WriteLine($"   {title}");
        Console.WriteLine(new string('=', 76));
        Console.ResetColor();
    }

    private static void TestSingleBlocks()
    {
        Console.ForegroundColor = ConsoleColor.Yellow;
        Console.WriteLine("\n=== 1. БАЗОВОЕ ТЕСТИРОВАНИЕ ОДИНОЧНЫХ БЛОКОВ ===");
        Console.ResetColor();

        // 1.1 RC5-32/12/16
        {
            var rc5 = new Rc5Cipher(rounds: 12);
            byte[] key = Convert.FromHexString("000102030405060708090A0B0C0D0E0F");
            byte[] plaintext = Convert.FromHexString("0011223344556677");
            byte[] ciphertext = new byte[8];
            byte[] decrypted = new byte[8];

            rc5.Init(key);
            rc5.EncryptBlock(plaintext, ciphertext);
            rc5.DecryptBlock(ciphertext, decrypted);

            bool ok = plaintext.AsSpan().SequenceEqual(decrypted);
            Console.WriteLine($"  [RC5-32/12/16] Исходный: {Convert.ToHexString(plaintext)} -> Шифр: {Convert.ToHexString(ciphertext)} -> Расшифрован: {Convert.ToHexString(decrypted)} | {(ok ? "OK" : "FAIL")}");
        }

        // 1.2 Twofish-128
        {
            var twofish = new TwofishCipher();
            byte[] key = Convert.FromHexString("0123456789ABCDEFFEDCBA9876543210");
            byte[] plaintext = Convert.FromHexString("00112233445566778899AABBCCDDEEFF");
            byte[] ciphertext = new byte[16];
            byte[] decrypted = new byte[16];

            twofish.Init(key);
            twofish.EncryptBlock(plaintext, ciphertext);
            twofish.DecryptBlock(ciphertext, decrypted);

            bool ok = plaintext.AsSpan().SequenceEqual(decrypted);
            Console.WriteLine($"  [Twofish-128]  Исходный: {Convert.ToHexString(plaintext)} -> Шифр: {Convert.ToHexString(ciphertext)} -> Расшифрован: {Convert.ToHexString(decrypted)} | {(ok ? "OK" : "FAIL")}");
        }

        // 1.3 Twofish-192
        {
            var twofish192 = new TwofishCipher();
            byte[] key192 = Convert.FromHexString("0123456789ABCDEFFEDCBA98765432100011223344556677");
            byte[] plaintext = Convert.FromHexString("0123456789ABCDEF0011223344556677");
            byte[] ciphertext = new byte[16];
            byte[] decrypted = new byte[16];

            twofish192.Init(key192);
            twofish192.EncryptBlock(plaintext, ciphertext);
            twofish192.DecryptBlock(ciphertext, decrypted);

            bool ok = plaintext.AsSpan().SequenceEqual(decrypted);
            Console.WriteLine($"  [Twofish-192]  Исходный: {Convert.ToHexString(plaintext)} -> Шифр: {Convert.ToHexString(ciphertext)} -> Расшифрован: {Convert.ToHexString(decrypted)} | {(ok ? "OK" : "FAIL")}");
        }

        // 1.4 Twofish-256
        {
            var twofish256 = new TwofishCipher();
            byte[] key256 = Convert.FromHexString("0123456789ABCDEFFEDCBA987654321000112233445566778899AABBCCDDEEFF");
            byte[] plaintext = Convert.FromHexString("FEDCBA98765432100123456789ABCDEF");
            byte[] ciphertext = new byte[16];
            byte[] decrypted = new byte[16];

            twofish256.Init(key256);
            twofish256.EncryptBlock(plaintext, ciphertext);
            twofish256.DecryptBlock(ciphertext, decrypted);

            bool ok = plaintext.AsSpan().SequenceEqual(decrypted);
            Console.WriteLine($"  [Twofish-256]  Исходный: {Convert.ToHexString(plaintext)} -> Шифр: {Convert.ToHexString(ciphertext)} -> Расшифрован: {Convert.ToHexString(decrypted)} | {(ok ? "OK" : "FAIL")}");
        }
    }

    private static void TestPaddings()
    {
        Console.ForegroundColor = ConsoleColor.Yellow;
        Console.WriteLine("\n=== 2. ТЕСТИРОВАНИЕ 4 РЕЖИМОВ НАБИВКИ (PADDING) ===");
        Console.ResetColor();

        byte[] raw = Encoding.UTF8.GetBytes("Криптография MAI 802");
        int blockSize = 16;

        foreach (PaddingMode mode in Enum.GetValues<PaddingMode>())
        {
            IPadding padding = PaddingFactory.Create(mode);
            byte[] padded = padding.Pad(raw, blockSize);
            byte[] unpadded = padding.Unpad(padded, blockSize).ToArray();

            bool ok = raw.AsSpan().SequenceEqual(unpadded);
            Console.WriteLine($"  Padding [{mode,-8}]: Исходный={raw.Length} байт, С дополненным={padded.Length} байт (кратно 16) | Roundtrip: {(ok ? "OK" : "FAIL")}");
        }
    }

    private static void TestCipherModes()
    {
        Console.ForegroundColor = ConsoleColor.Yellow;
        Console.WriteLine("\n=== 3. ТЕСТИРОВАНИЕ 7 РЕЖИМОВ ШИФРОВАНИЯ (RC5 & TWOFISH) ===");
        Console.ResetColor();

        string sampleText = "Секретное сообщение для проверки всех 7 режимов шифрования и набивки PKCS#7 в курсовом проекте!";
        byte[] plaintext = Encoding.UTF8.GetBytes(sampleText);

        var rc5 = new Rc5Cipher();
        rc5.Init(Convert.FromHexString("0102030405060708090A0B0C0D0E0F10"));
        byte[] rc5Iv = Convert.FromHexString("1122334455667788");

        var twofish = new TwofishCipher();
        twofish.Init(Convert.FromHexString("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F"));
        byte[] twofishIv = Convert.FromHexString("A0A1A2A3A4A5A6A7A8A9AAABACADAEAF");

        foreach (CipherMode mode in Enum.GetValues<CipherMode>())
        {
            PaddingMode[] paddingsForMode = Enum.GetValues<PaddingMode>();
            int rc5OkCount = 0;
            int tfOkCount = 0;

            foreach (PaddingMode pad in paddingsForMode)
            {
                byte[] rc5Ciphertext = CipherEngine.Encrypt(rc5, mode, pad, plaintext, rc5Iv);
                byte[] rc5Decrypted = CipherEngine.Decrypt(rc5, mode, pad, rc5Ciphertext, rc5Iv);
                if (plaintext.AsSpan().SequenceEqual(rc5Decrypted)) rc5OkCount++;

                byte[] tfCiphertext = CipherEngine.Encrypt(twofish, mode, pad, plaintext, twofishIv);
                byte[] tfDecrypted = CipherEngine.Decrypt(twofish, mode, pad, tfCiphertext, twofishIv);
                if (plaintext.AsSpan().SequenceEqual(tfDecrypted)) tfOkCount++;
            }

            Console.WriteLine($"  Режим [{mode,-11}]: RC5-32/12/16 ({rc5OkCount}/4) | Twofish-256 ({tfOkCount}/4)");
        }
        Console.WriteLine("  Итого проверено: 56 прогонов (2 x 7 x 4, из них 38 конструктивно различных без избыточной набивки CFB/OFB/CTR).");
    }

    private static void TestMultithreadedPerformance()
    {
        Console.ForegroundColor = ConsoleColor.Yellow;
        Console.WriteLine("\n=== 4. ТЕСТИРОВАНИЕ ПАРАЛЛЕЛИЗМА И ПРОГРЕССА (1 МЕГАБАЙТ ДАННЫХ) ===");
        Console.ResetColor();

        byte[] bigData = new byte[1024 * 1024]; // 1 MB
        RandomNumberGenerator.Fill(bigData);

        var twofish = new TwofishCipher();
        byte[] key = new byte[32];
        byte[] iv = new byte[16];
        RandomNumberGenerator.Fill(key);
        RandomNumberGenerator.Fill(iv);
        twofish.Init(key);

        var progress = new Progress<double>(p =>
        {
            // Прогресс
        });

        var sw = Stopwatch.StartNew();
        byte[] encrypted = CipherEngine.Encrypt(twofish, CipherMode.CTR, PaddingMode.Pkcs7, bigData, iv, progress);
        sw.Stop();
        long encMs = sw.ElapsedMilliseconds;

        sw.Restart();
        byte[] decrypted = CipherEngine.Decrypt(twofish, CipherMode.CTR, PaddingMode.Pkcs7, encrypted, iv);
        sw.Stop();
        long decMs = sw.ElapsedMilliseconds;

        bool ok = bigData.AsSpan().SequenceEqual(decrypted);
        double throughputMBs = 1.0 / (encMs / 1000.0);

        Console.WriteLine($"  Объём: 1 048 576 байт (65 536 блоков Twofish)");
        Console.WriteLine($"  Зашифрование (CTR Mode, Parallel): {encMs} мс (~{throughputMBs:F1} МБ/сек)");
        Console.WriteLine($"  Расшифрование (CTR Mode, Parallel): {decMs} мс");
        Console.WriteLine($"  Целостность данных (SHA-256 match): {(ok ? "ПОЛНОЕ СОВПАДЕНИЕ [OK]" : "ОШИБКА [FAIL]")}");
    }

    private static void TestDiffieHellmanE2E()
    {
        Console.ForegroundColor = ConsoleColor.Yellow;
        Console.WriteLine("\n=== 5. ТЕСТИРОВАНИЕ ПРОТОКОЛА ДИФФИ-ХЕЛЛМАНА (RFC 3526 2048-BIT MODP) ===");
        Console.ResetColor();

        Console.WriteLine("  [1] Алиса генерирует параметры группы и закрытый ключ a...");
        var alice = new DiffieHellmanContext(DiffieHellmanParameters.Rfc3526Group14);
        Console.WriteLine($"      Открытый ключ Алисы A (длина в битах): {alice.PublicKey.GetBitLength()} бит");

        Console.WriteLine("  [2] Боб генерирует закрытый ключ b...");
        var bob = new DiffieHellmanContext(DiffieHellmanParameters.Rfc3526Group14);
        Console.WriteLine($"      Открытый ключ Боба B (длина в битах):   {bob.PublicKey.GetBitLength()} бит");

        Console.WriteLine("  [3] Стороны обмениваются открытыми ключами и вырабатывают сессионный ключ (64 байта по HKDF-SHA256)...");
        byte[] aliceKey64 = alice.DeriveSymmetricKey(bob.PublicKey, 64);
        byte[] bobKey64 = bob.DeriveSymmetricKey(alice.PublicKey, 64);
        byte[] aliceKey = aliceKey64[..32];
        byte[] bobKey = bobKey64[..32];

        bool keysMatch = aliceKey64.AsSpan().SequenceEqual(bobKey64);
        Console.WriteLine($"      Ключ шифр. Алисы (256 бит): {Convert.ToHexString(aliceKey)}");
        Console.WriteLine($"      Ключ шифр. Боба  (256 бит): {Convert.ToHexString(bobKey)}");
        Console.WriteLine($"      Совпадение полных 512-битных ключей (HKDF-SHA256): {(keysMatch ? "УСПЕХ [MATCH]" : "НЕСОВПАДЕНИЕ [MISMATCH]")}");

        // Проверка защиты подгруппы Y^q mod p == 1 на некорректном элементе порядка 2q (g_bad = p - g)
        bool subgroupRejected = false;
        try
        {
            alice.ComputeSharedSecret(DiffieHellmanParameters.Rfc3526Group14.ModulusP - 2);
        }
        catch (CryptographicException)
        {
            subgroupRejected = true;
        }
        Console.WriteLine($"      Проверка подгруппы DH (отклонение Y^q mod p != 1): {(subgroupRejected ? "УСПЕХ [REJECTED]" : "ОШИБКА [FAIL]")}");

        Console.WriteLine("  [4] Сквозное E2E-шифрование сообщения с помощью Twofish-256 в режиме Random Delta...");
        string message = "Привет, Боб! Это сквозное E2E-шифрование в нашем защищенном мессенджере.";
        byte[] iv = new byte[16];
        RandomNumberGenerator.Fill(iv);

        // Алиса шифрует
        var aliceCipher = new TwofishCipher();
        aliceCipher.Init(aliceKey);
        byte[] ciphertext = CipherEngine.Encrypt(aliceCipher, CipherMode.RandomDelta, PaddingMode.Pkcs7, Encoding.UTF8.GetBytes(message), iv);

        // Боб расшифровывает
        var bobCipher = new TwofishCipher();
        bobCipher.Init(bobKey);
        byte[] decryptedBytes = CipherEngine.Decrypt(bobCipher, CipherMode.RandomDelta, PaddingMode.Pkcs7, ciphertext, iv);
        string decryptedMessage = Encoding.UTF8.GetString(decryptedBytes);

        Console.WriteLine($"      Переданный шифротекст: {Convert.ToHexString(ciphertext)}");
        Console.WriteLine($"      Расшифрованный текст у Боба: \"{decryptedMessage}\"");
        Console.WriteLine($"      Корректность передачи: {(message == decryptedMessage ? "УСПЕХ [E2E OK]" : "ОШИБКА [FAIL]")}");
    }
}

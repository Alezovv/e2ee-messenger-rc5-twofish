using System;
using System.Buffers.Binary;
using System.Threading;
using System.Threading.Tasks;
using CryptoCourseWork.Core.Abstractions;
using CryptoCourseWork.Core.Enums;
using CryptoCourseWork.Core.Padding;
using CipherMode = CryptoCourseWork.Core.Enums.CipherMode;
using PaddingMode = CryptoCourseWork.Core.Enums.PaddingMode;

namespace CryptoCourseWork.Core.Modes;

/// <summary>
/// Универсальный высокопроизводительный движок блочных режимов шифрования (NIST SP 800-38A + доп.)
/// Поддерживает:
/// - 7 режимов: ECB, CBC, PCBC, CFB, OFB, CTR, Random Delta
/// - 4 режима набивки: Zeros, PKCS#7, ANSI X.923, ISO 10126
/// - Параллельные вычисления (Parallel.For) для параллелизуемых режимов (ECB, CTR, RandomDelta, CBC decrypt)
/// - Отслеживание прогресса (IProgress) и отмену операций (CancellationToken)
/// </summary>
public static class CipherEngine
{
    private const int ParallelThresholdBlocks = 16;

    /// <summary>
    /// Зашифрование массива байтов с применением указанного режима шифрования и дополнения данных
    /// </summary>
    public static byte[] Encrypt(
        ISymmetricCipher cipher,
        CipherMode mode,
        PaddingMode paddingMode,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> iv,
        IProgress<double>? progress = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(cipher);

        int blockSize = cipher.BlockSizeBytes;
        ValidateIv(mode, iv, blockSize);

        // 1. Применяем набивку данных
        IPadding padding = PaddingFactory.Create(paddingMode);
        byte[] paddedData = padding.Pad(plaintext, blockSize);
        int blockCount = paddedData.Length / blockSize;

        byte[] ciphertext = new byte[paddedData.Length];

        // 2. Шифруем в соответствии с выбранным режимом
        switch (mode)
        {
            case CipherMode.ECB:
                EncryptEcb(cipher, paddedData, ciphertext, blockSize, blockCount, progress, cancellationToken);
                break;

            case CipherMode.CBC:
                EncryptCbc(cipher, paddedData, ciphertext, iv, blockSize, blockCount, progress, cancellationToken);
                break;

            case CipherMode.PCBC:
                EncryptPcbc(cipher, paddedData, ciphertext, iv, blockSize, blockCount, progress, cancellationToken);
                break;

            case CipherMode.CFB:
                EncryptCfb(cipher, paddedData, ciphertext, iv, blockSize, blockCount, progress, cancellationToken);
                break;

            case CipherMode.OFB:
                EncryptOfb(cipher, paddedData, ciphertext, iv, blockSize, blockCount, progress, cancellationToken);
                break;

            case CipherMode.CTR:
                ProcessCtr(cipher, paddedData, ciphertext, iv, blockSize, blockCount, progress, cancellationToken);
                break;

            case CipherMode.RandomDelta:
                EncryptRandomDelta(cipher, paddedData, ciphertext, iv, blockSize, blockCount, progress, cancellationToken);
                break;

            default:
                throw new ArgumentOutOfRangeException(nameof(mode), $"Unsupported cipher mode: {mode}");
        }

        progress?.Report(1.0);
        return ciphertext;
    }

    /// <summary>
    /// Расшифрование массива байтов с применением указанного режима шифрования и снятием дополнения данных.
    /// Для Zeros-набивки поддерживает необязательный параметр originalLength для точного восстановления бинарных данных с завершающими 0x00.
    /// </summary>
    public static byte[] Decrypt(
        ISymmetricCipher cipher,
        CipherMode mode,
        PaddingMode paddingMode,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> iv,
        IProgress<double>? progress = null,
        CancellationToken cancellationToken = default,
        int? originalLength = null)
    {
        ArgumentNullException.ThrowIfNull(cipher);

        int blockSize = cipher.BlockSizeBytes;
        ValidateIv(mode, iv, blockSize);

        if (ciphertext.Length == 0 || ciphertext.Length % blockSize != 0)
            throw new InvalidOperationException("Ciphertext length must be a non-zero multiple of block size.");

        int blockCount = ciphertext.Length / blockSize;
        byte[] decryptedPadded = new byte[ciphertext.Length];

        switch (mode)
        {
            case CipherMode.ECB:
                DecryptEcb(cipher, ciphertext, decryptedPadded, blockSize, blockCount, progress, cancellationToken);
                break;

            case CipherMode.CBC:
                DecryptCbc(cipher, ciphertext, decryptedPadded, iv, blockSize, blockCount, progress, cancellationToken);
                break;

            case CipherMode.PCBC:
                DecryptPcbc(cipher, ciphertext, decryptedPadded, iv, blockSize, blockCount, progress, cancellationToken);
                break;

            case CipherMode.CFB:
                DecryptCfb(cipher, ciphertext, decryptedPadded, iv, blockSize, blockCount, progress, cancellationToken);
                break;

            case CipherMode.OFB:
                EncryptOfb(cipher, ciphertext, decryptedPadded, iv, blockSize, blockCount, progress, cancellationToken);
                break;

            case CipherMode.CTR:
                ProcessCtr(cipher, ciphertext, decryptedPadded, iv, blockSize, blockCount, progress, cancellationToken);
                break;

            case CipherMode.RandomDelta:
                DecryptRandomDelta(cipher, ciphertext, decryptedPadded, iv, blockSize, blockCount, progress, cancellationToken);
                break;

            default:
                throw new ArgumentOutOfRangeException(nameof(mode), $"Unsupported cipher mode: {mode}");
        }

        // 3. Снимаем набивку данных
        ReadOnlySpan<byte> unpadded;
        if (paddingMode == PaddingMode.Zeros && originalLength.HasValue)
        {
            unpadded = new ZerosPadding().Unpad(decryptedPadded, blockSize, originalLength.Value);
        }
        else
        {
            IPadding padding = PaddingFactory.Create(paddingMode);
            unpadded = padding.Unpad(decryptedPadded, blockSize);
        }

        progress?.Report(1.0);
        return unpadded.ToArray();
    }

    private static void ValidateIv(CipherMode mode, ReadOnlySpan<byte> iv, int blockSize)
    {
        if (mode == CipherMode.ECB)
            return; // Для ECB вектор инициализации не требуется

        if (iv.Length != blockSize)
            throw new ArgumentException($"IV length ({iv.Length} bytes) must match block size ({blockSize} bytes).", nameof(iv));
    }

    #region ECB Mode

    private static void EncryptEcb(
        ISymmetricCipher cipher,
        byte[] input,
        byte[] output,
        int blockSize,
        int blockCount,
        IProgress<double>? progress,
        CancellationToken cancellationToken)
    {
        if (blockCount >= ParallelThresholdBlocks)
        {
            int completed = 0;
            Parallel.For(0, blockCount, (i, loopState) =>
            {
                if (cancellationToken.IsCancellationRequested)
                {
                    loopState.Stop();
                    return;
                }

                int offset = i * blockSize;
                cipher.EncryptBlock(input.AsSpan(offset, blockSize), output.AsSpan(offset, blockSize));

                int count = Interlocked.Increment(ref completed);
                if (count % 32 == 0 || count == blockCount)
                    progress?.Report((double)count / blockCount);
            });
            cancellationToken.ThrowIfCancellationRequested();
        }
        else
        {
            for (int i = 0; i < blockCount; i++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                int offset = i * blockSize;
                cipher.EncryptBlock(input.AsSpan(offset, blockSize), output.AsSpan(offset, blockSize));
                progress?.Report((double)(i + 1) / blockCount);
            }
        }
    }

    private static void DecryptEcb(
        ISymmetricCipher cipher,
        ReadOnlySpan<byte> input,
        byte[] output,
        int blockSize,
        int blockCount,
        IProgress<double>? progress,
        CancellationToken cancellationToken)
    {
        byte[] inputCopy = input.ToArray();
        if (blockCount >= ParallelThresholdBlocks)
        {
            int completed = 0;
            Parallel.For(0, blockCount, (i, loopState) =>
            {
                if (cancellationToken.IsCancellationRequested)
                {
                    loopState.Stop();
                    return;
                }

                int offset = i * blockSize;
                cipher.DecryptBlock(inputCopy.AsSpan(offset, blockSize), output.AsSpan(offset, blockSize));

                int count = Interlocked.Increment(ref completed);
                if (count % 32 == 0 || count == blockCount)
                    progress?.Report((double)count / blockCount);
            });
            cancellationToken.ThrowIfCancellationRequested();
        }
        else
        {
            for (int i = 0; i < blockCount; i++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                int offset = i * blockSize;
                cipher.DecryptBlock(inputCopy.AsSpan(offset, blockSize), output.AsSpan(offset, blockSize));
                progress?.Report((double)(i + 1) / blockCount);
            }
        }
    }

    #endregion

    #region CBC Mode

    private static void EncryptCbc(
        ISymmetricCipher cipher,
        byte[] input,
        byte[] output,
        ReadOnlySpan<byte> iv,
        int blockSize,
        int blockCount,
        IProgress<double>? progress,
        CancellationToken cancellationToken)
    {
        Span<byte> prevBlock = stackalloc byte[blockSize];
        iv.CopyTo(prevBlock);
        Span<byte> xorBuffer = stackalloc byte[blockSize];

        for (int i = 0; i < blockCount; i++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            int offset = i * blockSize;
            ReadOnlySpan<byte> plainBlock = input.AsSpan(offset, blockSize);

            for (int b = 0; b < blockSize; b++)
                xorBuffer[b] = (byte)(plainBlock[b] ^ prevBlock[b]);

            Span<byte> cipherBlock = output.AsSpan(offset, blockSize);
            cipher.EncryptBlock(xorBuffer, cipherBlock);
            cipherBlock.CopyTo(prevBlock);

            progress?.Report((double)(i + 1) / blockCount);
        }
    }

    private static void DecryptCbc(
        ISymmetricCipher cipher,
        ReadOnlySpan<byte> input,
        byte[] output,
        ReadOnlySpan<byte> iv,
        int blockSize,
        int blockCount,
        IProgress<double>? progress,
        CancellationToken cancellationToken)
    {
        byte[] inputCopy = input.ToArray();
        byte[] ivCopy = iv.ToArray();

        // Дешифрование CBC можно полностью распараллелить, т.к. входной блок i-1 известен заранее!
        if (blockCount >= ParallelThresholdBlocks)
        {
            int completed = 0;
            Parallel.For(0, blockCount, (i, loopState) =>
            {
                if (cancellationToken.IsCancellationRequested)
                {
                    loopState.Stop();
                    return;
                }

                int offset = i * blockSize;
                ReadOnlySpan<byte> prev = i == 0 ? ivCopy : inputCopy.AsSpan(offset - blockSize, blockSize);

                Span<byte> decryptedBlock = stackalloc byte[blockSize];
                cipher.DecryptBlock(inputCopy.AsSpan(offset, blockSize), decryptedBlock);

                Span<byte> outBlock = output.AsSpan(offset, blockSize);
                for (int b = 0; b < blockSize; b++)
                    outBlock[b] = (byte)(decryptedBlock[b] ^ prev[b]);

                int count = Interlocked.Increment(ref completed);
                if (count % 32 == 0 || count == blockCount)
                    progress?.Report((double)count / blockCount);
            });
            cancellationToken.ThrowIfCancellationRequested();
        }
        else
        {
            Span<byte> decryptedBlock = stackalloc byte[blockSize];
            for (int i = 0; i < blockCount; i++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                int offset = i * blockSize;
                ReadOnlySpan<byte> prev = i == 0 ? iv : inputCopy.AsSpan(offset - blockSize, blockSize);

                cipher.DecryptBlock(inputCopy.AsSpan(offset, blockSize), decryptedBlock);

                Span<byte> outBlock = output.AsSpan(offset, blockSize);
                for (int b = 0; b < blockSize; b++)
                    outBlock[b] = (byte)(decryptedBlock[b] ^ prev[b]);

                progress?.Report((double)(i + 1) / blockCount);
            }
        }
    }

    #endregion

    #region PCBC Mode

    private static void EncryptPcbc(
        ISymmetricCipher cipher,
        byte[] input,
        byte[] output,
        ReadOnlySpan<byte> iv,
        int blockSize,
        int blockCount,
        IProgress<double>? progress,
        CancellationToken cancellationToken)
    {
        Span<byte> feedback = stackalloc byte[blockSize];
        iv.CopyTo(feedback);
        Span<byte> xorBuffer = stackalloc byte[blockSize];

        for (int i = 0; i < blockCount; i++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            int offset = i * blockSize;
            ReadOnlySpan<byte> plainBlock = input.AsSpan(offset, blockSize);

            for (int b = 0; b < blockSize; b++)
                xorBuffer[b] = (byte)(plainBlock[b] ^ feedback[b]);

            Span<byte> cipherBlock = output.AsSpan(offset, blockSize);
            cipher.EncryptBlock(xorBuffer, cipherBlock);

            // Обратная связь: P_i XOR C_i
            for (int b = 0; b < blockSize; b++)
                feedback[b] = (byte)(plainBlock[b] ^ cipherBlock[b]);

            progress?.Report((double)(i + 1) / blockCount);
        }
    }

    private static void DecryptPcbc(
        ISymmetricCipher cipher,
        ReadOnlySpan<byte> input,
        byte[] output,
        ReadOnlySpan<byte> iv,
        int blockSize,
        int blockCount,
        IProgress<double>? progress,
        CancellationToken cancellationToken)
    {
        Span<byte> feedback = stackalloc byte[blockSize];
        iv.CopyTo(feedback);
        Span<byte> decryptedBlock = stackalloc byte[blockSize];

        for (int i = 0; i < blockCount; i++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            int offset = i * blockSize;
            ReadOnlySpan<byte> cipherBlock = input.Slice(offset, blockSize);

            cipher.DecryptBlock(cipherBlock, decryptedBlock);

            Span<byte> plainBlock = output.AsSpan(offset, blockSize);
            for (int b = 0; b < blockSize; b++)
                plainBlock[b] = (byte)(decryptedBlock[b] ^ feedback[b]);

            // Обратная связь: P_i XOR C_i
            for (int b = 0; b < blockSize; b++)
                feedback[b] = (byte)(plainBlock[b] ^ cipherBlock[b]);

            progress?.Report((double)(i + 1) / blockCount);
        }
    }

    #endregion

    #region CFB Mode

    private static void EncryptCfb(
        ISymmetricCipher cipher,
        byte[] input,
        byte[] output,
        ReadOnlySpan<byte> iv,
        int blockSize,
        int blockCount,
        IProgress<double>? progress,
        CancellationToken cancellationToken)
    {
        Span<byte> shiftRegister = stackalloc byte[blockSize];
        iv.CopyTo(shiftRegister);
        Span<byte> gamma = stackalloc byte[blockSize];

        for (int i = 0; i < blockCount; i++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            int offset = i * blockSize;
            ReadOnlySpan<byte> plainBlock = input.AsSpan(offset, blockSize);

            cipher.EncryptBlock(shiftRegister, gamma);

            Span<byte> cipherBlock = output.AsSpan(offset, blockSize);
            for (int b = 0; b < blockSize; b++)
                cipherBlock[b] = (byte)(plainBlock[b] ^ gamma[b]);

            cipherBlock.CopyTo(shiftRegister);
            progress?.Report((double)(i + 1) / blockCount);
        }
    }

    private static void DecryptCfb(
        ISymmetricCipher cipher,
        ReadOnlySpan<byte> input,
        byte[] output,
        ReadOnlySpan<byte> iv,
        int blockSize,
        int blockCount,
        IProgress<double>? progress,
        CancellationToken cancellationToken)
    {
        byte[] inputCopy = input.ToArray();
        byte[] ivCopy = iv.ToArray();

        // CFB дешифрование также может быть параллельным, так как shiftRegister[i] = C_{i-1}
        if (blockCount >= ParallelThresholdBlocks)
        {
            int completed = 0;
            Parallel.For(0, blockCount, (i, loopState) =>
            {
                if (cancellationToken.IsCancellationRequested)
                {
                    loopState.Stop();
                    return;
                }

                int offset = i * blockSize;
                ReadOnlySpan<byte> reg = i == 0 ? ivCopy : inputCopy.AsSpan(offset - blockSize, blockSize);

                Span<byte> gamma = stackalloc byte[blockSize];
                cipher.EncryptBlock(reg, gamma);

                ReadOnlySpan<byte> cipherBlock = inputCopy.AsSpan(offset, blockSize);
                Span<byte> plainBlock = output.AsSpan(offset, blockSize);
                for (int b = 0; b < blockSize; b++)
                    plainBlock[b] = (byte)(cipherBlock[b] ^ gamma[b]);

                int count = Interlocked.Increment(ref completed);
                if (count % 32 == 0 || count == blockCount)
                    progress?.Report((double)count / blockCount);
            });
            cancellationToken.ThrowIfCancellationRequested();
        }
        else
        {
            Span<byte> gamma = stackalloc byte[blockSize];
            for (int i = 0; i < blockCount; i++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                int offset = i * blockSize;
                ReadOnlySpan<byte> reg = i == 0 ? iv : inputCopy.AsSpan(offset - blockSize, blockSize);

                cipher.EncryptBlock(reg, gamma);

                ReadOnlySpan<byte> cipherBlock = inputCopy.AsSpan(offset, blockSize);
                Span<byte> plainBlock = output.AsSpan(offset, blockSize);
                for (int b = 0; b < blockSize; b++)
                    plainBlock[b] = (byte)(cipherBlock[b] ^ gamma[b]);

                progress?.Report((double)(i + 1) / blockCount);
            }
        }
    }

    #endregion

    #region OFB Mode

    private static void EncryptOfb(
        ISymmetricCipher cipher,
        ReadOnlySpan<byte> input,
        byte[] output,
        ReadOnlySpan<byte> iv,
        int blockSize,
        int blockCount,
        IProgress<double>? progress,
        CancellationToken cancellationToken)
    {
        Span<byte> gamma = stackalloc byte[blockSize];
        iv.CopyTo(gamma);

        for (int i = 0; i < blockCount; i++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            int offset = i * blockSize;
            ReadOnlySpan<byte> inBlock = input.Slice(offset, blockSize);

            // Следующий блок гаммы: O_i = E(O_{i-1})
            cipher.EncryptBlock(gamma, gamma);

            Span<byte> outBlock = output.AsSpan(offset, blockSize);
            for (int b = 0; b < blockSize; b++)
                outBlock[b] = (byte)(inBlock[b] ^ gamma[b]);

            progress?.Report((double)(i + 1) / blockCount);
        }
    }

    #endregion

    #region CTR Mode

    private static void ProcessCtr(
        ISymmetricCipher cipher,
        ReadOnlySpan<byte> input,
        byte[] output,
        ReadOnlySpan<byte> iv,
        int blockSize,
        int blockCount,
        IProgress<double>? progress,
        CancellationToken cancellationToken)
    {
        byte[] inputCopy = input.ToArray();
        byte[] ivCopy = iv.ToArray();

        if (blockCount >= ParallelThresholdBlocks)
        {
            int completed = 0;
            Parallel.For(0, blockCount, (i, loopState) =>
            {
                if (cancellationToken.IsCancellationRequested)
                {
                    loopState.Stop();
                    return;
                }

                int offset = i * blockSize;
                Span<byte> counterBlock = stackalloc byte[blockSize];
                ComputeCtrBlock(ivCopy, i, counterBlock);

                Span<byte> gamma = stackalloc byte[blockSize];
                cipher.EncryptBlock(counterBlock, gamma);

                ReadOnlySpan<byte> inBlock = inputCopy.AsSpan(offset, blockSize);
                Span<byte> outBlock = output.AsSpan(offset, blockSize);
                for (int b = 0; b < blockSize; b++)
                    outBlock[b] = (byte)(inBlock[b] ^ gamma[b]);

                int count = Interlocked.Increment(ref completed);
                if (count % 32 == 0 || count == blockCount)
                    progress?.Report((double)count / blockCount);
            });
            cancellationToken.ThrowIfCancellationRequested();
        }
        else
        {
            Span<byte> counterBlock = stackalloc byte[blockSize];
            Span<byte> gamma = stackalloc byte[blockSize];

            for (int i = 0; i < blockCount; i++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                int offset = i * blockSize;
                ComputeCtrBlock(ivCopy, i, counterBlock);

                cipher.EncryptBlock(counterBlock, gamma);

                ReadOnlySpan<byte> inBlock = inputCopy.AsSpan(offset, blockSize);
                Span<byte> outBlock = output.AsSpan(offset, blockSize);
                for (int b = 0; b < blockSize; b++)
                    outBlock[b] = (byte)(inBlock[b] ^ gamma[b]);

                progress?.Report((double)(i + 1) / blockCount);
            }
        }
    }

    private static void ComputeCtrBlock(ReadOnlySpan<byte> iv, long counter, Span<byte> result)
    {
        iv.CopyTo(result);
        long carry = counter;
        for (int j = result.Length - 1; j >= 0 && carry > 0; j--)
        {
            long sum = result[j] + (carry & 0xFF);
            result[j] = (byte)sum;
            carry = (carry >> 8) + (sum >> 8);
        }
    }

    #endregion

    #region Random Delta Mode

    private static void EncryptRandomDelta(
        ISymmetricCipher cipher,
        byte[] input,
        byte[] output,
        ReadOnlySpan<byte> iv,
        int blockSize,
        int blockCount,
        IProgress<double>? progress,
        CancellationToken cancellationToken)
    {
        byte[] delta = new byte[blockSize];
        cipher.EncryptBlock(iv, delta); // Дельта вычисляется псевдослучайно из IV: delta = E(IV)

        byte[] ivCopy = iv.ToArray();

        if (blockCount >= ParallelThresholdBlocks)
        {
            int completed = 0;
            Parallel.For(0, blockCount, (i, loopState) =>
            {
                if (cancellationToken.IsCancellationRequested)
                {
                    loopState.Stop();
                    return;
                }

                int offset = i * blockSize;
                Span<byte> mask = stackalloc byte[blockSize];
                ComputeDeltaMask(ivCopy, delta, i, mask);

                Span<byte> maskedIn = stackalloc byte[blockSize];
                ReadOnlySpan<byte> plainBlock = input.AsSpan(offset, blockSize);
                for (int b = 0; b < blockSize; b++)
                    maskedIn[b] = (byte)(plainBlock[b] ^ mask[b]);

                Span<byte> cipherBlock = output.AsSpan(offset, blockSize);
                cipher.EncryptBlock(maskedIn, cipherBlock);

                for (int b = 0; b < blockSize; b++)
                    cipherBlock[b] ^= mask[b];

                int count = Interlocked.Increment(ref completed);
                if (count % 32 == 0 || count == blockCount)
                    progress?.Report((double)count / blockCount);
            });
            cancellationToken.ThrowIfCancellationRequested();
        }
        else
        {
            Span<byte> mask = stackalloc byte[blockSize];
            Span<byte> maskedIn = stackalloc byte[blockSize];

            for (int i = 0; i < blockCount; i++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                int offset = i * blockSize;
                ComputeDeltaMask(ivCopy, delta, i, mask);

                ReadOnlySpan<byte> plainBlock = input.AsSpan(offset, blockSize);
                for (int b = 0; b < blockSize; b++)
                    maskedIn[b] = (byte)(plainBlock[b] ^ mask[b]);

                Span<byte> cipherBlock = output.AsSpan(offset, blockSize);
                cipher.EncryptBlock(maskedIn, cipherBlock);

                for (int b = 0; b < blockSize; b++)
                    cipherBlock[b] ^= mask[b];

                progress?.Report((double)(i + 1) / blockCount);
            }
        }
    }

    private static void DecryptRandomDelta(
        ISymmetricCipher cipher,
        ReadOnlySpan<byte> input,
        byte[] output,
        ReadOnlySpan<byte> iv,
        int blockSize,
        int blockCount,
        IProgress<double>? progress,
        CancellationToken cancellationToken)
    {
        byte[] delta = new byte[blockSize];
        cipher.EncryptBlock(iv, delta);

        byte[] inputCopy = input.ToArray();
        byte[] ivCopy = iv.ToArray();

        if (blockCount >= ParallelThresholdBlocks)
        {
            int completed = 0;
            Parallel.For(0, blockCount, (i, loopState) =>
            {
                if (cancellationToken.IsCancellationRequested)
                {
                    loopState.Stop();
                    return;
                }

                int offset = i * blockSize;
                Span<byte> mask = stackalloc byte[blockSize];
                ComputeDeltaMask(ivCopy, delta, i, mask);

                Span<byte> maskedCipher = stackalloc byte[blockSize];
                ReadOnlySpan<byte> cipherBlock = inputCopy.AsSpan(offset, blockSize);
                for (int b = 0; b < blockSize; b++)
                    maskedCipher[b] = (byte)(cipherBlock[b] ^ mask[b]);

                Span<byte> decryptedBlock = stackalloc byte[blockSize];
                cipher.DecryptBlock(maskedCipher, decryptedBlock);

                Span<byte> plainBlock = output.AsSpan(offset, blockSize);
                for (int b = 0; b < blockSize; b++)
                    plainBlock[b] = (byte)(decryptedBlock[b] ^ mask[b]);

                int count = Interlocked.Increment(ref completed);
                if (count % 32 == 0 || count == blockCount)
                    progress?.Report((double)count / blockCount);
            });
            cancellationToken.ThrowIfCancellationRequested();
        }
        else
        {
            Span<byte> mask = stackalloc byte[blockSize];
            Span<byte> maskedCipher = stackalloc byte[blockSize];
            Span<byte> decryptedBlock = stackalloc byte[blockSize];

            for (int i = 0; i < blockCount; i++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                int offset = i * blockSize;
                ComputeDeltaMask(ivCopy, delta, i, mask);

                ReadOnlySpan<byte> cipherBlock = inputCopy.AsSpan(offset, blockSize);
                for (int b = 0; b < blockSize; b++)
                    maskedCipher[b] = (byte)(cipherBlock[b] ^ mask[b]);

                cipher.DecryptBlock(maskedCipher, decryptedBlock);

                Span<byte> plainBlock = output.AsSpan(offset, blockSize);
                for (int b = 0; b < blockSize; b++)
                    plainBlock[b] = (byte)(decryptedBlock[b] ^ mask[b]);

                progress?.Report((double)(i + 1) / blockCount);
            }
        }
    }

    /// <summary>
    /// Нестандартный учебный режим RandomDelta: маска i-го блока вычисляется как mask_i = (IV + i * E_K(IV)) mod 2^(8*blockSize),
    /// шифрование/дешифрование блока выполняется по схеме C_i = E_K(P_i XOR mask_i) XOR mask_i.
    /// Не входит в стандарт NIST SP 800-38A.
    /// </summary>
    private static void ComputeDeltaMask(ReadOnlySpan<byte> iv, ReadOnlySpan<byte> delta, int blockIndex, Span<byte> mask)
    {
        if (iv.Length == 8)
        {
            ulong ivVal = BinaryPrimitives.ReadUInt64BigEndian(iv);
            ulong deltaVal = BinaryPrimitives.ReadUInt64BigEndian(delta);
            ulong maskVal = ivVal + ((ulong)blockIndex * deltaVal);
            BinaryPrimitives.WriteUInt64BigEndian(mask, maskVal);
        }
        else if (iv.Length == 16)
        {
            UInt128 ivVal = BinaryPrimitives.ReadUInt128BigEndian(iv);
            UInt128 deltaVal = BinaryPrimitives.ReadUInt128BigEndian(delta);
            UInt128 maskVal = ivVal + ((UInt128)blockIndex * deltaVal);
            BinaryPrimitives.WriteUInt128BigEndian(mask, maskVal);
        }
        else
        {
            // Обобщённая арифметика big-endian (IV + i * delta) mod 2^(8*L)
            iv.CopyTo(mask);
            ulong carry = 0;
            ulong factor = (ulong)blockIndex;
            for (int b = mask.Length - 1; b >= 0; b--)
            {
                ulong sum = mask[b] + factor * delta[b] + carry;
                mask[b] = (byte)(sum & 0xFF);
                carry = sum >> 8;
            }
        }
    }

    #endregion
}

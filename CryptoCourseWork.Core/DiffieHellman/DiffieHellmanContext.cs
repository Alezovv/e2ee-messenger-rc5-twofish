using System;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;

namespace CryptoCourseWork.Core.DiffieHellman;

/// <summary>
/// Реализация участника протокола Диффи-Хеллмана (Diffie-Hellman Key Exchange)
/// с проверкой подгруппы (RFC 2785 / NIST SP 800-56A) и выработкой ключей по стандарту HKDF-SHA256 (RFC 5869).
/// </summary>
public sealed class DiffieHellmanContext : IDisposable
{
    private readonly DiffieHellmanParameters _parameters;
    private BigInteger _privateKey;
    private readonly BigInteger _publicKey;
    private bool _disposed;

    public DiffieHellmanParameters Parameters => _parameters;

    /// <summary>
    /// Открытый ключ участника A = g^a mod p
    /// </summary>
    public BigInteger PublicKey
    {
        get
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            return _publicKey;
        }
    }

    /// <summary>
    /// Конструктор с валидацией параметров группы и генерацией эфемерной пары ключей
    /// </summary>
    public DiffieHellmanContext(DiffieHellmanParameters? parameters = null)
    {
        _parameters = parameters ?? DiffieHellmanParameters.Rfc3526Group14;

        if (_parameters.ModulusP <= 3)
            throw new ArgumentException("Modulus P must be > 3.", nameof(parameters));
        if (_parameters.GeneratorG <= 1 || _parameters.GeneratorG >= _parameters.ModulusP - 1)
            throw new ArgumentException("Generator G must lie in [2, P - 2].", nameof(parameters));

        BigInteger subgroupOrderQ = _parameters.SafePrimeSubgroupOrderQ;
        if (subgroupOrderQ <= 3)
            throw new ArgumentException("Subgroup order Q must be > 3.", nameof(parameters));

        // Закрытый ключ: случайное число a в диапазоне подгруппы [2, q - 2]
        _privateKey = PrimeUtilities.GenerateRandomInRange(2, subgroupOrderQ - 2);

        // Открытый ключ: A = g^a mod p
        _publicKey = BigInteger.ModPow(_parameters.GeneratorG, _privateKey, _parameters.ModulusP);
    }

    /// <summary>
    /// Вычисление общего секрета S = B^a mod p по открытому ключу собеседника B
    /// с проверкой допустимого диапазона [2, p - 2] и принадлежности главной подгруппе (RFC 2785 / NIST SP 800-56A)
    /// </summary>
    public BigInteger ComputeSharedSecret(BigInteger peerPublicKey)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        // 1. Валидация диапазона открытого ключа собеседника: 2 <= Y <= p - 2
        if (peerPublicKey <= 1 || peerPublicKey >= _parameters.ModulusP - 1)
        {
            throw new CryptographicException("Invalid peer public key: outside of valid range [2, p - 2].");
        }

        // 2. Проверка принадлежности подгруппе порядка q: Y^q mod p == 1 (блокирует элементы порядка 2 и 2q)
        BigInteger q = _parameters.SafePrimeSubgroupOrderQ;
        if (BigInteger.ModPow(peerPublicKey, q, _parameters.ModulusP) != BigInteger.One)
        {
            throw new CryptographicException("Invalid peer public key: failed subgroup order validation (Y^q mod p != 1).");
        }

        // Вычисляем S = peerPublicKey^a mod p
        return BigInteger.ModPow(peerPublicKey, _privateKey, _parameters.ModulusP);
    }

    /// <summary>
    /// Выработка ключевого материала заданной длины с использованием стандарта HKDF-SHA256 (RFC 5869).
    /// </summary>
    public byte[] DeriveKeyHkdf(
        BigInteger peerPublicKey,
        int keySizeBytes,
        ReadOnlySpan<byte> salt = default,
        ReadOnlySpan<byte> info = default)
    {
        if (keySizeBytes <= 0 || keySizeBytes > 32 * 255)
            throw new ArgumentOutOfRangeException(nameof(keySizeBytes));

        BigInteger sharedSecret = ComputeSharedSecret(peerPublicKey);
        byte[] secretBytes = sharedSecret.ToByteArray(isUnsigned: true, isBigEndian: true);
        try
        {
            byte[] derivedKey = new byte[keySizeBytes];
            HKDF.DeriveKey(HashAlgorithmName.SHA256, secretBytes, derivedKey, salt, info);
            return derivedKey;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secretBytes);
        }
    }

    /// <summary>
    /// Выработка симметричного ключа заданной длины (16, 24, 32 или 64 байта) на базе HKDF-SHA256.
    /// </summary>
    public byte[] DeriveSymmetricKey(BigInteger peerPublicKey, int keySizeBytes, ReadOnlySpan<byte> salt = default)
    {
        if (keySizeBytes is not (16 or 24 or 32 or 64))
            throw new ArgumentOutOfRangeException(nameof(keySizeBytes), "Supported key sizes are 16, 24, 32 or 64 bytes.");

        ReadOnlySpan<byte> defaultInfo = "CryptoCourseWork|DH|SessionMaster"u8;
        return DeriveKeyHkdf(peerPublicKey, keySizeBytes, salt, defaultInfo);
    }

    public void Dispose()
    {
        _privateKey = BigInteger.Zero;
        _disposed = true;
    }
}

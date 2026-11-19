using System;
using System.Numerics;
using System.Security.Cryptography;
using CryptoCourseWork.Client.Crypto;
using CryptoCourseWork.Contracts.Enums;
using CryptoCourseWork.Core.DiffieHellman;
using Xunit;

namespace CryptoCourseWork.Tests;

public sealed class DiffieHellmanAndKdfTests
{
    [Fact]
    public void DiffieHellman_Rfc3526Group14_BothSidesDeriveSameKeys()
    {
        using var alice = new DiffieHellmanContext(DiffieHellmanParameters.Rfc3526Group14);
        using var bob = new DiffieHellmanContext(DiffieHellmanParameters.Rfc3526Group14);

        byte[] aliceSecret = alice.DeriveSymmetricKey(bob.PublicKey, 64);
        byte[] bobSecret = bob.DeriveSymmetricKey(alice.PublicKey, 64);

        Assert.Equal(aliceSecret, bobSecret);
        Assert.Equal(64, aliceSecret.Length);

        CryptoService.DeriveKeys(aliceSecret, AlgorithmType.Twofish, out byte[] aliceEnc, out byte[] aliceMac, "ROOM123");
        CryptoService.DeriveKeys(bobSecret, AlgorithmType.Twofish, out byte[] bobEnc, out byte[] bobMac, "ROOM123");

        Assert.Equal(aliceEnc, bobEnc);
        Assert.Equal(aliceMac, bobMac);
        Assert.NotEqual(aliceEnc, aliceMac);

        // Domain separation across different rooms and algorithms
        CryptoService.DeriveKeys(aliceSecret, AlgorithmType.Twofish, out byte[] otherRoomEnc, out byte[] otherRoomMac, "ROOM999");
        CryptoService.DeriveKeys(aliceSecret, AlgorithmType.Rc5, out byte[] rc5Enc, out _, "ROOM123");

        Assert.NotEqual(aliceEnc, otherRoomEnc);
        Assert.NotEqual(aliceMac, otherRoomMac);
        Assert.Equal(16, rc5Enc.Length);
        Assert.NotEqual(aliceEnc[..16], rc5Enc);
    }

    [Fact]
    public void DiffieHellman_Rejects_InvalidRange_And_SmallSubgroupElements()
    {
        using var ctx = new DiffieHellmanContext(DiffieHellmanParameters.Rfc3526Group14);
        BigInteger p = ctx.Parameters.ModulusP;

        Assert.Throws<CryptographicException>(() => ctx.ComputeSharedSecret(BigInteger.Zero));
        Assert.Throws<CryptographicException>(() => ctx.ComputeSharedSecret(BigInteger.One));
        Assert.Throws<CryptographicException>(() => ctx.ComputeSharedSecret(p - 1));
        Assert.Throws<CryptographicException>(() => ctx.ComputeSharedSecret(p));

        // Значение Y = p - 2: проверим, что элемент вне подгруппы порядка q отклоняется (Y^q mod p != 1)
        BigInteger candidateOutsideSubgroup = p - 2;
        if (BigInteger.ModPow(candidateOutsideSubgroup, ctx.Parameters.SafePrimeSubgroupOrderQ, p) != BigInteger.One)
        {
            Assert.Throws<CryptographicException>(() => ctx.ComputeSharedSecret(candidateOutsideSubgroup));
        }

        // Невалидный параметр генератора / простого модуля
        Assert.Throws<ArgumentException>(() => new DiffieHellmanContext(new DiffieHellmanParameters(3, 2)));
        Assert.Throws<ArgumentException>(() => new DiffieHellmanContext(new DiffieHellmanParameters(p, 1)));
    }

    [Fact]
    public void DiffieHellman_SimultaneousInit_DeterministicTieBreaker_ConvergesToSingleKey()
    {
        // Моделируем одновременный DhInit со стороны alice и bob:
        // Лексикографически меньшее имя ("alice" < "bob") сохраняет роль инициатора;
        // "bob" уступает свою начальную попытку и отвечает на alice.PublicKey своим новым B.
        string aliceName = "alice";
        string bobName = "bob";

        using var aliceInit = new DiffieHellmanContext();
        using var bobInit = new DiffieHellmanContext();

        bool aliceKeepsInitiator = string.Compare(aliceName, bobName, StringComparison.OrdinalIgnoreCase) < 0;
        bool bobKeepsInitiator = string.Compare(bobName, aliceName, StringComparison.OrdinalIgnoreCase) < 0;

        Assert.True(aliceKeepsInitiator);
        Assert.False(bobKeepsInitiator);

        bobInit.Dispose();
        using var bobResponder = new DiffieHellmanContext();

        byte[] bobKey = bobResponder.DeriveSymmetricKey(aliceInit.PublicKey, 64);
        byte[] aliceKey = aliceInit.DeriveSymmetricKey(bobResponder.PublicKey, 64);

        Assert.Equal(aliceKey, bobKey);
    }

    [Fact]
    public void DiffieHellman_Dispose_ZeroesPrivateState()
    {
        var ctx = new DiffieHellmanContext();
        ctx.Dispose();
        Assert.Throws<ObjectDisposedException>(() => _ = ctx.PublicKey);
        Assert.Throws<ObjectDisposedException>(() => ctx.ComputeSharedSecret(2));
    }

    [Theory]
    [InlineData(2, true)]
    [InlineData(3, true)]
    [InlineData(17, true)]
    [InlineData(104729, true)]
    [InlineData(2147483647, true)]
    [InlineData(-7, false)]
    [InlineData(0, false)]
    [InlineData(1, false)]
    [InlineData(4, false)]
    [InlineData(15, false)]
    [InlineData(561, false)]   // Число Кармайкла
    [InlineData(1105, false)]  // Число Кармайкла
    [InlineData(1729, false)]  // Число Кармайкла (Харди-Рамануджана)
    [InlineData(2465, false)]  // Число Кармайкла
    [InlineData(2821, false)]  // Число Кармайкла
    [InlineData(6601, false)]  // Число Кармайкла
    [InlineData(8911, false)]  // Число Кармайкла
    public void PrimeUtilities_MillerRabin_ClassifiesPrimesCompositesAndCarmichaelNumbers(long n, bool expected)
    {
        Assert.Equal(expected, PrimeUtilities.IsProbablePrime(n, rounds: 25));
    }

    [Fact]
    public void PrimeUtilities_Throws_When_Rounds_NonPositive_And_Generates_Valid_Prime()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => PrimeUtilities.IsProbablePrime(17, rounds: 0));
        Assert.Throws<ArgumentOutOfRangeException>(() => PrimeUtilities.IsProbablePrime(17, rounds: -3));
        Assert.Throws<ArgumentOutOfRangeException>(() => PrimeUtilities.GenerateProbablePrime(32, rounds: 0));

        BigInteger p64 = PrimeUtilities.GenerateProbablePrime(64, rounds: 25);
        Assert.Equal(64, p64.GetBitLength());
        Assert.True(PrimeUtilities.IsProbablePrime(p64, 25));
    }
}

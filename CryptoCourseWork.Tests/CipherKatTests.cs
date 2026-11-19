using System;
using System.Security.Cryptography;
using CryptoCourseWork.Core.Algorithms.Rc5;
using CryptoCourseWork.Core.Algorithms.Twofish;
using Xunit;

namespace CryptoCourseWork.Tests;

public sealed class CipherKatTests
{
    [Fact]
    public void Rc5_Rfc2040_ZeroKey_And_NonZeroKey_KnownAnswerTests()
    {
        // Vector 1: RC5-32/12/16 (RFC 2040 Section 5)
        // Key = 00..00 (16B), PT = 00000000 00000000 -> CT = 21 A5 DB EE 15 4B 8F 6D (words EEDBA521 6D8F4B15)
        byte[] key1 = new byte[16];
        byte[] pt1 = new byte[8];
        byte[] expectedCt1 = Convert.FromHexString("21A5DBEE154B8F6D");

        using var rc5 = new Rc5Cipher(12);
        rc5.Init(key1);
        byte[] ct1 = new byte[8];
        byte[] dec1 = new byte[8];
        rc5.EncryptBlock(pt1, ct1);
        rc5.DecryptBlock(ct1, dec1);

        Assert.Equal(expectedCt1, ct1);
        Assert.Equal(pt1, dec1);

        // Vector 2: RC5-32/12/16 (RFC 2040)
        // Key = 915F4619BE41B2516355A50110A9CE91, PT = EEDBA521 6D8F4B15 -> CT = AC13C0F7 52892B5B
        byte[] key2 = Convert.FromHexString("915F4619BE41B2516355A50110A9CE91");
        byte[] pt2 = expectedCt1;
        byte[] expectedCt2 = Convert.FromHexString("F7C013AC5B2B8952");

        rc5.Init(key2);
        byte[] ct2 = new byte[8];
        byte[] dec2 = new byte[8];
        rc5.EncryptBlock(pt2, ct2);
        rc5.DecryptBlock(ct2, dec2);

        Assert.Equal(expectedCt2, ct2);
        Assert.Equal(pt2, dec2);
    }

    [Theory]
    [InlineData(8)]
    [InlineData(16)]
    [InlineData(24)]
    [InlineData(32)]
    public void Rc5_Supports_ValidKeySizes_And_Rejects_Invalid(int keySize)
    {
        using var rc5 = new Rc5Cipher(12);
        byte[] key = RandomNumberGenerator.GetBytes(keySize);
        rc5.Init(key);
        Assert.Equal(keySize, rc5.KeySizeBytes);

        byte[] pt = Convert.FromHexString("0123456789ABCDEF");
        byte[] ct = new byte[8];
        byte[] rt = new byte[8];
        rc5.EncryptBlock(pt, ct);
        rc5.DecryptBlock(ct, rt);
        Assert.Equal(pt, rt);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(7)]
    [InlineData(15)]
    [InlineData(64)]
    public void Rc5_Rejects_UnsupportedKeySize(int badLen)
    {
        using var rc5 = new Rc5Cipher();
        Assert.Throws<ArgumentException>(() => rc5.Init(new byte[badLen]));
    }

    [Fact]
    public void Twofish_128_192_256_OfficialSchneier_KnownAnswerTests()
    {
        // Twofish-128: KEY = 00..00 (16B), PT = 00..00 -> CT = 9F589F5CF6122C32B6BFEC2F2AE8C35A
        using var tf = new TwofishCipher();

        tf.Init(new byte[16]);
        Assert.Equal("Twofish-128", tf.Name);
        byte[] ct128 = new byte[16];
        byte[] dec128 = new byte[16];
        tf.EncryptBlock(new byte[16], ct128);
        tf.DecryptBlock(ct128, dec128);
        Assert.Equal(Convert.FromHexString("9F589F5CF6122C32B6BFEC2F2AE8C35A"), ct128);
        Assert.Equal(new byte[16], dec128);

        // Twofish-192 (I=1 & I=2 from ecb_ival.txt)
        tf.Init(new byte[24]);
        Assert.Equal("Twofish-192", tf.Name);
        byte[] ct192_1 = new byte[16];
        tf.EncryptBlock(new byte[16], ct192_1);
        Assert.Equal(Convert.FromHexString("EFA71F788965BD4453F860178FC19101"), ct192_1);

        byte[] ct192_2 = new byte[16];
        byte[] dec192_2 = new byte[16];
        tf.EncryptBlock(ct192_1, ct192_2);
        tf.DecryptBlock(ct192_2, dec192_2);
        Assert.Equal(Convert.FromHexString("88B2B2706B105E36B446BB6D731A1E88"), ct192_2);
        Assert.Equal(ct192_1, dec192_2);

        // Twofish-256 (I=1 & I=2 from ecb_ival.txt)
        tf.Init(new byte[32]);
        Assert.Equal("Twofish-256", tf.Name);
        byte[] ct256_1 = new byte[16];
        tf.EncryptBlock(new byte[16], ct256_1);
        Assert.Equal(Convert.FromHexString("57FF739D4DC92C1BD7FC01700CC8216F"), ct256_1);

        byte[] ct256_2 = new byte[16];
        byte[] dec256_2 = new byte[16];
        tf.EncryptBlock(ct256_1, ct256_2);
        tf.DecryptBlock(ct256_2, dec256_2);
        Assert.Equal(Convert.FromHexString("D43BB7556EA32E46F2A282B7D45B4E0D"), ct256_2);
        Assert.Equal(ct256_1, dec256_2);
    }

    [Fact]
    public void Ciphers_ClearSchedule_And_Dispose_PreventUsageAfterDispose()
    {
        var rc5 = new Rc5Cipher();
        var tf = new TwofishCipher();

        Assert.Throws<InvalidOperationException>(() => rc5.EncryptBlock(new byte[8], new byte[8]));
        Assert.Throws<InvalidOperationException>(() => tf.EncryptBlock(new byte[16], new byte[16]));

        rc5.Init(new byte[16]);
        tf.Init(new byte[32]);
        rc5.Dispose();
        tf.Dispose();

        Assert.Throws<InvalidOperationException>(() => rc5.EncryptBlock(new byte[8], new byte[8]));
        Assert.Throws<InvalidOperationException>(() => tf.DecryptBlock(new byte[16], new byte[16]));
    }
}

using System;
using System.Globalization;
using System.Numerics;

namespace CryptoCourseWork.Core.DiffieHellman;

/// <summary>
/// Параметры группы Диффи-Хеллмана (простой модуль P и генератор G)
/// </summary>
public sealed record DiffieHellmanParameters(
    BigInteger ModulusP,
    BigInteger GeneratorG,
    BigInteger? SubgroupOrderQ = null)
{
    public BigInteger SafePrimeSubgroupOrderQ => SubgroupOrderQ ?? ((ModulusP - 1) >> 1);
    /// <summary>
    /// Стандартная 1024-битная MODP группа (RFC 2409, Group 2) для быстрого обмена ключами
    /// </summary>
    public static readonly DiffieHellmanParameters Rfc2409Group2 = new(
        ModulusP: BigInteger.Parse(
            "00" +
            "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1" +
            "29024E088A67CC74020BBEA63B139B22514A08798E3404DD" +
            "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245" +
            "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" +
            "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381" +
            "FFFFFFFFFFFFFFFF",
            NumberStyles.HexNumber,
            CultureInfo.InvariantCulture),
        GeneratorG: 2
    );

    /// <summary>
    /// Высокозащищённая 2048-битная MODP группа (RFC 3526, Group 14)
    /// </summary>
    public static readonly DiffieHellmanParameters Rfc3526Group14 = new(
        ModulusP: BigInteger.Parse(
            "00" +
            "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1" +
            "29024E088A67CC74020BBEA63B139B22514A08798E3404DD" +
            "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245" +
            "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" +
            "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D" +
            "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F" +
            "83655D23DCA3AD961C62F356208552BB9ED529077096966D" +
            "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B" +
            "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9" +
            "DE2BCBF6955817183995497CEA956AE515D2261898FA0510" +
            "15728E5A8AACAA68FFFFFFFFFFFFFFFF",
            NumberStyles.HexNumber,
            CultureInfo.InvariantCulture),
        GeneratorG: 2
    );
}

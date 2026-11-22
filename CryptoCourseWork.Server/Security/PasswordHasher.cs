using System;
using System.Globalization;
using System.Security.Cryptography;

namespace CryptoCourseWork.Server.Security;

public static class PasswordHasher
{
    private const int SaltSize = 32;
    private const int LegacyIterations = 100_000;
    public const int DefaultIterations = 600_000;
    public const int MinIterations = 100_000;
    private const int HashSize = 32;
    private const string PrefixV2 = "pbkdf2-sha256:v2:";

    public static (string Hash, string Salt) Hash(string password, int iterations = DefaultIterations)
    {
        int effectiveIterations = Math.Max(MinIterations, iterations);
        byte[] salt = RandomNumberGenerator.GetBytes(SaltSize);
        byte[] hash = Rfc2898DeriveBytes.Pbkdf2(
            password,
            salt,
            effectiveIterations,
            HashAlgorithmName.SHA256,
            HashSize);

        string formatted = $"{PrefixV2}{effectiveIterations}:{Convert.ToHexString(hash)}";
        return (formatted, Convert.ToHexString(salt));
    }

    public static bool Verify(
        string password,
        string storedHash,
        string saltHex,
        out bool needsRehash,
        int targetIterations = DefaultIterations)
    {
        needsRehash = false;
        if (string.IsNullOrWhiteSpace(storedHash) || string.IsNullOrWhiteSpace(saltHex))
            return false;

        int iterations;
        string expectedHex;

        if (storedHash.StartsWith(PrefixV2, StringComparison.Ordinal))
        {
            string rest = storedHash[PrefixV2.Length..];
            int sep = rest.IndexOf(':');
            if (sep <= 0 ||
                !int.TryParse(rest[..sep], NumberStyles.None, CultureInfo.InvariantCulture, out iterations) ||
                iterations < MinIterations)
            {
                return false;
            }
            expectedHex = rest[(sep + 1)..];
            needsRehash = iterations < Math.Max(MinIterations, targetIterations);
        }
        else
        {
            // Обратная совместимость со старым форматом (100 000 итераций без префикса)
            iterations = LegacyIterations;
            expectedHex = storedHash;
            needsRehash = true;
        }

        try
        {
            byte[] salt = Convert.FromHexString(saltHex);
            byte[] expected = Convert.FromHexString(expectedHex);
            byte[] actual = Rfc2898DeriveBytes.Pbkdf2(
                password,
                salt,
                iterations,
                HashAlgorithmName.SHA256,
                expected.Length);

            return CryptographicOperations.FixedTimeEquals(actual, expected);
        }
        catch (FormatException)
        {
            return false;
        }
    }

    public static bool Verify(string password, string storedHash, string saltHex) =>
        Verify(password, storedHash, saltHex, out _);
}

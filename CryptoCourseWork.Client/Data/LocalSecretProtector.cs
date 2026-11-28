using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace CryptoCourseWork.Client.Data;

/// <summary>
/// Защита чувствительных данных локальной SQLite БД (ключей сессий и истории сообщений)
/// с опорой на системное хранилище секретов ОС (Windows DPAPI CurrentUser) и стандартный AES-256-GCM.
/// </summary>
internal sealed class LocalSecretProtector : IDisposable
{
    private const string Prefix = "dpapi-aesgcm:v1:";
    private const int NonceSize = 12;
    private const int TagSize = 16;

    public static bool IsProtectedFormat(string? value) =>
        value is not null && value.StartsWith(Prefix, StringComparison.Ordinal);

    private readonly byte[] _dbMasterKey;

    public LocalSecretProtector(string? keyFilePath = null)
    {
        string path = keyFilePath ?? GetDefaultKeyFilePath();
        _dbMasterKey = LoadOrCreateMasterKey(path);
    }

    private static string GetDefaultKeyFilePath()
    {
        string appData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (string.IsNullOrWhiteSpace(appData))
            appData = AppDomain.CurrentDomain.BaseDirectory;

        string dir = Path.Combine(appData, "CryptoCourseWork");
        Directory.CreateDirectory(dir);
        return Path.Combine(dir, "local_db_key.bin");
    }

    private static byte[] LoadOrCreateMasterKey(string path)
    {
        string? dir = Path.GetDirectoryName(path);
        if (!string.IsNullOrWhiteSpace(dir))
            Directory.CreateDirectory(dir);

        if (File.Exists(path))
        {
            byte[] stored = File.ReadAllBytes(path);
            if (OperatingSystem.IsWindows())
            {
                byte[] unwrapped;
                try
                {
                    unwrapped = ProtectedData.Unprotect(stored, optionalEntropy: null, DataProtectionScope.CurrentUser);
                }
                catch (CryptographicException ex)
                {
                    throw new CryptographicException(
                        $"Мастер-ключ локального хранилища '{path}' повреждён или не может быть расшифрован через DPAPI.", ex);
                }

                if (unwrapped.Length == 32)
                    return unwrapped;

                int actualLen = unwrapped.Length;
                CryptographicOperations.ZeroMemory(unwrapped);
                throw new CryptographicException(
                    $"Мастер-ключ локального хранилища '{path}' имеет некорректную длину после расшифровки DPAPI ({actualLen} байт вместо 32).");
            }
            else
            {
                if (stored.Length == 32)
                    return stored;

                int actualLen = stored.Length;
                CryptographicOperations.ZeroMemory(stored);
                throw new CryptographicException(
                    $"Файл мастер-ключа '{path}' повреждён (ожидалось 32 байта, получено {actualLen}).");
            }
        }

        byte[] newKey = RandomNumberGenerator.GetBytes(32);
        byte[] toWrite = OperatingSystem.IsWindows()
            ? ProtectedData.Protect(newKey, optionalEntropy: null, DataProtectionScope.CurrentUser)
            : newKey;

        File.WriteAllBytes(path, toWrite);
        if (!OperatingSystem.IsWindows())
        {
            try
            {
                File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            }
            catch (PlatformNotSupportedException)
            {
            }
        }

        return newKey;
    }

    public string ProtectString(string plaintext, string associatedContext)
    {
        byte[] plainBytes = Encoding.UTF8.GetBytes(plaintext);
        byte[] aad = Encoding.UTF8.GetBytes(associatedContext);
        byte[] nonce = RandomNumberGenerator.GetBytes(NonceSize);
        byte[] ciphertext = new byte[plainBytes.Length];
        byte[] tag = new byte[TagSize];

        try
        {
            using var aes = new AesGcm(_dbMasterKey, TagSize);
            aes.Encrypt(nonce, plainBytes, ciphertext, tag, aad);

            byte[] packed = new byte[NonceSize + TagSize + ciphertext.Length];
            Buffer.BlockCopy(nonce, 0, packed, 0, NonceSize);
            Buffer.BlockCopy(tag, 0, packed, NonceSize, TagSize);
            Buffer.BlockCopy(ciphertext, 0, packed, NonceSize + TagSize, ciphertext.Length);

            return Prefix + Convert.ToBase64String(packed);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plainBytes);
        }
    }

    public string UnprotectString(string stored, string associatedContext)
    {
        if (!stored.StartsWith(Prefix, StringComparison.Ordinal))
        {
            // Обратная совместимость для немигрированных записей прежней версии
            return stored;
        }

        byte[] packed = Convert.FromBase64String(stored[Prefix.Length..]);
        if (packed.Length < NonceSize + TagSize)
            throw new CryptographicException("Повреждённая защищённая запись в локальной БД.");

        ReadOnlySpan<byte> nonce = packed.AsSpan(0, NonceSize);
        ReadOnlySpan<byte> tag = packed.AsSpan(NonceSize, TagSize);
        ReadOnlySpan<byte> ciphertext = packed.AsSpan(NonceSize + TagSize);
        byte[] plain = new byte[ciphertext.Length];
        byte[] aad = Encoding.UTF8.GetBytes(associatedContext);

        try
        {
            using var aes = new AesGcm(_dbMasterKey, TagSize);
            aes.Decrypt(nonce, ciphertext, tag, plain, aad);
            return Encoding.UTF8.GetString(plain);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
        }
    }

    public void Dispose()
    {
        CryptographicOperations.ZeroMemory(_dbMasterKey);
    }
}

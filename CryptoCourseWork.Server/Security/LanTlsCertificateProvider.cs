using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace CryptoCourseWork.Server.Security;

/// <summary>
/// Формирует и кэширует самоподписанный TLS-сертификат сервера с полным списком
/// локальных и LAN IP-адресов (Subject Alternative Name) для работы по HTTPS в одной сети.
/// </summary>
public sealed class LanTlsCertificateProvider : IDisposable
{
    public sealed record NicAddressInfo(IPAddress Address, IPAddress Mask);

    public X509Certificate2 Certificate { get; }
    public string FingerprintSha256 { get; }
    public string FormattedFingerprint { get; }
    public IReadOnlyList<IPAddress> LanIpv4Addresses { get; }

    private LanTlsCertificateProvider(X509Certificate2 certificate, IReadOnlyList<IPAddress> lanIpv4)
    {
        Certificate = certificate;
        LanIpv4Addresses = lanIpv4;
        FingerprintSha256 = Convert.ToHexString(certificate.GetCertHash(HashAlgorithmName.SHA256));
        FormattedFingerprint = FormatFingerprint(FingerprintSha256);
    }

    public static LanTlsCertificateProvider LoadOrCreate(string storageDirectory)
    {
        Directory.CreateDirectory(storageDirectory);

        var ipv4Infos = GetActiveLanIpv4Addresses();
        var ipv6Addrs = GetActiveLanIpv6Addresses();
        var sanSignature = BuildSanSignature(ipv4Infos.Select(x => x.Address), ipv6Addrs);

        string pfxPath = Path.Combine(storageDirectory, "server-tls.pfx");
        string sigPath = Path.Combine(storageDirectory, "server-tls.san.txt");
        string keyPath = Path.Combine(storageDirectory, "server-tls.key");

        string pfxPassword = LoadOrCreatePfxPassword(keyPath);

        if (File.Exists(pfxPath) && File.Exists(sigPath))
        {
            try
            {
                string cachedSig = File.ReadAllText(sigPath, Encoding.UTF8).Trim();
                if (string.Equals(cachedSig, sanSignature, StringComparison.Ordinal))
                {
                    byte[] rawPfx = File.ReadAllBytes(pfxPath);
                    var loaded = LoadPkcs12ForKestrel(rawPfx, pfxPassword);
                    if (loaded.NotAfter.ToUniversalTime() > DateTime.UtcNow.AddDays(7) &&
                        loaded.NotBefore.ToUniversalTime() <= DateTime.UtcNow)
                    {
                        return new LanTlsCertificateProvider(loaded, ipv4Infos.Select(x => x.Address).ToArray());
                    }
                    loaded.Dispose();
                }
            }
            catch
            {
                // Повреждённый или устаревший файл пересоздаётся ниже.
            }
        }

        byte[] newPfx = CreateSelfSignedPfx(ipv4Infos.Select(x => x.Address), ipv6Addrs, pfxPassword);
        File.WriteAllBytes(pfxPath, newPfx);
        File.WriteAllText(sigPath, sanSignature, Encoding.UTF8);

        var cert = LoadPkcs12ForKestrel(newPfx, pfxPassword);
        return new LanTlsCertificateProvider(cert, ipv4Infos.Select(x => x.Address).ToArray());
    }

    public static IReadOnlyList<NicAddressInfo> GetActiveLanIpv4Addresses()
    {
        var result = new List<NicAddressInfo>();
        try
        {
            foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (ni.OperationalStatus != OperationalStatus.Up ||
                    ni.NetworkInterfaceType == NetworkInterfaceType.Loopback ||
                    ni.NetworkInterfaceType == NetworkInterfaceType.Tunnel)
                {
                    continue;
                }

                IPInterfaceProperties props = ni.GetIPProperties();
                foreach (UnicastIPAddressInformation uni in props.UnicastAddresses)
                {
                    if (uni.Address.AddressFamily != AddressFamily.InterNetwork)
                        continue;

                    byte[] bytes = uni.Address.GetAddressBytes();
                    // Пропускаем link-local APIPA (169.254.x.x) и loopback
                    if (IPAddress.IsLoopback(uni.Address) || (bytes[0] == 169 && bytes[1] == 254))
                        continue;

                    IPAddress mask = uni.IPv4Mask ?? IPAddress.Parse("255.255.255.0");
                    result.Add(new NicAddressInfo(uni.Address, mask));
                }
            }
        }
        catch
        {
            // Fallback ниже, если сетевые интерфейсы недоступны
        }

        return result
            .GroupBy(x => x.Address.ToString())
            .Select(g => g.First())
            .ToArray();
    }

    public static IReadOnlyList<IPAddress> GetActiveLanIpv6Addresses()
    {
        var result = new List<IPAddress>();
        try
        {
            foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (ni.OperationalStatus != OperationalStatus.Up ||
                    ni.NetworkInterfaceType == NetworkInterfaceType.Loopback ||
                    ni.NetworkInterfaceType == NetworkInterfaceType.Tunnel)
                {
                    continue;
                }

                foreach (UnicastIPAddressInformation uni in ni.GetIPProperties().UnicastAddresses)
                {
                    if (uni.Address.AddressFamily != AddressFamily.InterNetworkV6)
                        continue;
                    if (IPAddress.IsLoopback(uni.Address) || uni.Address.IsIPv6LinkLocal)
                        continue;

                    result.Add(uni.Address);
                }
            }
        }
        catch
        {
            // Игнорируем сбой перечисления IPv6
        }

        return result
            .GroupBy(x => x.ToString())
            .Select(g => g.First())
            .ToArray();
    }

    /// <summary>
    /// Подбирает локальный IPv4-адрес сервера в той же подсети, что и клиентский узел.
    /// </summary>
    public static IPAddress? SelectBestLanIpForRemote(IPAddress remoteAddress)
    {
        if (remoteAddress.IsIPv4MappedToIPv6)
            remoteAddress = remoteAddress.MapToIPv4();

        if (IPAddress.IsLoopback(remoteAddress))
            return IPAddress.Loopback;

        var candidates = GetActiveLanIpv4Addresses();
        if (candidates.Count == 0)
            return null;

        if (remoteAddress.AddressFamily == AddressFamily.InterNetwork)
        {
            byte[] remoteBytes = remoteAddress.GetAddressBytes();
            NicAddressInfo? bestMatch = null;
            int bestMaskBits = -1;

            foreach (var nic in candidates)
            {
                byte[] localBytes = nic.Address.GetAddressBytes();
                byte[] maskBytes = nic.Mask.GetAddressBytes();

                bool sameSubnet = true;
                int maskBits = 0;
                for (int i = 0; i < 4; i++)
                {
                    if ((localBytes[i] & maskBytes[i]) != (remoteBytes[i] & maskBytes[i]))
                    {
                        sameSubnet = false;
                        break;
                    }
                    maskBits += int.PopCount(maskBytes[i]);
                }

                if (sameSubnet && maskBits > bestMaskBits)
                {
                    bestMaskBits = maskBits;
                    bestMatch = nic;
                }
            }

            if (bestMatch is not null)
                return bestMatch.Address;
        }

        // Fallback: предпочитаем частные подсети 192.168.x.x / 10.x.x.x / 172.16-31.x.x
        return candidates
            .OrderByDescending(c => ScoreLanAddress(c.Address))
            .First()
            .Address;
    }

    private static int ScoreLanAddress(IPAddress addr)
    {
        byte[] b = addr.GetAddressBytes();
        if (b[0] == 192 && b[1] == 168) return 3;
        if (b[0] == 10) return 2;
        if (b[0] == 172 && b[1] >= 16 && b[1] <= 31) return 2;
        return 1;
    }

    public static string FormatFingerprint(string hex)
    {
        if (string.IsNullOrWhiteSpace(hex))
            return "";
        return string.Join(":", Enumerable.Range(0, hex.Length / 2).Select(i => hex.Substring(i * 2, 2)));
    }

    private static string BuildSanSignature(IEnumerable<IPAddress> ipv4, IEnumerable<IPAddress> ipv6)
    {
        var items = new SortedSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "DNS:localhost",
            $"DNS:{Dns.GetHostName()}",
            $"DNS:{Environment.MachineName}",
            "IP:127.0.0.1",
            "IP:::1"
        };

        foreach (var ip in ipv4)
            items.Add($"IP:{ip}");
        foreach (var ip in ipv6)
            items.Add($"IP:{ip}");

        return string.Join(";", items);
    }

    private static string LoadOrCreatePfxPassword(string keyPath)
    {
        try
        {
            if (File.Exists(keyPath))
            {
                byte[] stored = File.ReadAllBytes(keyPath);
                byte[] raw = OperatingSystem.IsWindows()
                    ? ProtectedData.Unprotect(stored, null, DataProtectionScope.CurrentUser)
                    : stored;
                string pwd = Encoding.UTF8.GetString(raw);
                if (!string.IsNullOrWhiteSpace(pwd))
                    return pwd;
            }
        }
        catch
        {
            // При смене пользователя/профиля сгенерируем новый ключ ниже
        }

        string generated = Convert.ToBase64String(RandomNumberGenerator.GetBytes(24));
        byte[] plain = Encoding.UTF8.GetBytes(generated);
        byte[] toWrite = OperatingSystem.IsWindows()
            ? ProtectedData.Protect(plain, null, DataProtectionScope.CurrentUser)
            : plain;
        File.WriteAllBytes(keyPath, toWrite);
        return generated;
    }

    private static byte[] CreateSelfSignedPfx(
        IEnumerable<IPAddress> ipv4Addresses,
        IEnumerable<IPAddress> ipv6Addresses,
        string pfxPassword)
    {
        using RSA rsa = RSA.Create(2048);
        var req = new CertificateRequest(
            "CN=CryptoMessenger LAN Server",
            rsa,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);

        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment,
            critical: true));
        req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, // Server Authentication
            critical: false));

        var san = new SubjectAlternativeNameBuilder();
        var addedDns = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (string dns in new[] { "localhost", Dns.GetHostName(), Environment.MachineName })
        {
            if (!string.IsNullOrWhiteSpace(dns) && addedDns.Add(dns))
                san.AddDnsName(dns);
        }

        var addedIps = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "127.0.0.1", "::1" };
        san.AddIpAddress(IPAddress.Loopback);
        san.AddIpAddress(IPAddress.IPv6Loopback);

        foreach (IPAddress ip in ipv4Addresses.Concat(ipv6Addresses))
        {
            if (addedIps.Add(ip.ToString()))
                san.AddIpAddress(ip);
        }

        req.CertificateExtensions.Add(san.Build());

        DateTimeOffset now = DateTimeOffset.UtcNow;
        using X509Certificate2 transientCert = req.CreateSelfSigned(now.AddMinutes(-5), now.AddDays(365));
        return transientCert.Export(X509ContentType.Pkcs12, pfxPassword);
    }

    private static X509Certificate2 LoadPkcs12ForKestrel(byte[] pfxBytes, string password)
    {
        return X509CertificateLoader.LoadPkcs12(
            pfxBytes,
            password,
            X509KeyStorageFlags.UserKeySet | X509KeyStorageFlags.Exportable);
    }

    public void Dispose()
    {
        Certificate.Dispose();
    }
}

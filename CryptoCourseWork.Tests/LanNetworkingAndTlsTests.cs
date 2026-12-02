using System;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using CryptoCourseWork.Client.Network;
using CryptoCourseWork.Server.Security;
using Xunit;

namespace CryptoCourseWork.Tests;

public sealed class LanNetworkingAndTlsTests : IDisposable
{
    private readonly string _tempDir;

    public LanNetworkingAndTlsTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"CryptoLanTest_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
    }

    [Theory]
    [InlineData("localhost", true)]
    [InlineData("127.0.0.1", true)]
    [InlineData("::1", true)]
    [InlineData("192.168.1.42", true)]
    [InlineData("10.0.0.5", true)]
    [InlineData("172.16.5.10", true)]
    [InlineData("172.31.255.1", true)]
    [InlineData("169.254.12.3", true)]
    [InlineData("fe80::1", true)]
    [InlineData("fd12:3456:789a::1", true)]
    [InlineData("laptop.local", true)]
    [InlineData("MY-WORKSTATION", true)]
    [InlineData("example.com", false)]
    [InlineData("8.8.8.8", false)]
    [InlineData("172.32.0.1", false)]
    [InlineData("192.169.1.1", false)]
    public void IsPrivateOrLocalHost_Classifies_Lan_Vs_Internet_Correctly(string host, bool expected)
    {
        Assert.Equal(expected, KnownServersStore.IsPrivateOrLocalHost(host));
    }

    [Fact]
    public void KnownServersStore_TofuPinning_DetectsMitmAndSupportsReset()
    {
        string storePath = Path.Combine(_tempDir, "client_network.json");
        var store = new KnownServersStore(storePath);

        Assert.Equal(KnownServersStore.DefaultServerUrl, store.GetLastServerUrl());

        string fp1 = new string('A', 64);
        string fp2 = new string('B', 64);

        var first = store.VerifyOrPin("192.168.1.42:5051", fp1);
        Assert.True(first.Accepted);
        Assert.True(first.NewlyPinned);

        // Повторное подключение с тем же сертификатом разрешается
        var repeat = store.VerifyOrPin("192.168.1.42:5051", fp1.ToLowerInvariant());
        Assert.True(repeat.Accepted);
        Assert.False(repeat.NewlyPinned);

        // Подмена сертификата (MITM) должна жёстко отклоняться
        var mitm = store.VerifyOrPin("192.168.1.42:5051", fp2);
        Assert.False(mitm.Accepted);
        Assert.Equal(fp1, mitm.ExpectedSha256);

        // После перезагрузки с диска пин и последний URL сохраняются
        store.SaveLastServerUrl("https://192.168.1.42:5051/");
        var reloaded = new KnownServersStore(storePath);
        Assert.Equal("https://192.168.1.42:5051", reloaded.GetLastServerUrl());
        Assert.False(reloaded.VerifyOrPin("192.168.1.42:5051", fp2).Accepted);

        // Сброс пина позволяет перепривязать новый сертификат
        Assert.True(reloaded.ForgetPin("192.168.1.42:5051"));
        Assert.True(reloaded.VerifyOrPin("192.168.1.42:5051", fp2).Accepted);

        // Тихая перезапись существующего пина через Pin(..., allowOverwrite: false) запрещена
        Assert.Throws<InvalidOperationException>(() => reloaded.Pin("192.168.1.42:5051", fp1));
    }

    [Fact]
    public void ServerApiClient_NormalizeUrl_EnforcesHttpsForLanAndRemoteHosts()
    {
        Assert.Throws<InvalidOperationException>(() => ServerApiClient.NormalizeUrl("http://192.168.1.50:5051"));
        Assert.Throws<InvalidOperationException>(() => ServerApiClient.NormalizeUrl("http://example.com:5051"));

        Assert.Equal("https://192.168.1.50:5051/", ServerApiClient.NormalizeUrl("192.168.1.50:5051"));
        Assert.Equal("https://192.168.1.50:5051/", ServerApiClient.NormalizeUrl("https://192.168.1.50:5051"));
        Assert.Equal("http://localhost:5039/", ServerApiClient.NormalizeUrl("http://localhost:5039"));
        Assert.Equal("http://127.0.0.1:5039/", ServerApiClient.NormalizeUrl("http://127.0.0.1:5039"));
        Assert.Equal("http://192.168.1.50:5039/", ServerApiClient.NormalizeUrl("http://192.168.1.50:5039", allowInsecureHttp: true));
    }

    [Fact]
    public void LanTlsCertificateProvider_CreatesAndPersistsValidSanCertificate()
    {
        string certDir = Path.Combine(_tempDir, "certs");
        using var provider1 = LanTlsCertificateProvider.LoadOrCreate(certDir);

        Assert.NotNull(provider1.Certificate);
        Assert.True(provider1.Certificate.HasPrivateKey);
        Assert.Equal(64, provider1.FingerprintSha256.Length);

        var sanExt = provider1.Certificate.Extensions
            .OfType<System.Security.Cryptography.X509Certificates.X509SubjectAlternativeNameExtension>()
            .Single();
        string[] dnsNames = sanExt.EnumerateDnsNames().ToArray();
        string[] ipAddrs = sanExt.EnumerateIPAddresses().Select(ip => ip.ToString()).ToArray();

        Assert.Contains("localhost", dnsNames);
        Assert.Contains("127.0.0.1", ipAddrs);
        Assert.Contains("::1", ipAddrs);

        // Повторная загрузка при тех же сетевых интерфейсах переиспользует сохранённый сертификат
        using var provider2 = LanTlsCertificateProvider.LoadOrCreate(certDir);
        Assert.Equal(provider1.FingerprintSha256, provider2.FingerprintSha256);
    }

    [Fact]
    public void ValidateServerCertificate_EnforcesPinAndExpectedSha_EvenWhenSslPolicyErrorsNone()
    {
        string storePath = Path.Combine(_tempDir, "tls_pin_test.json");
        var store = new KnownServersStore(storePath);

        using var rsa = RSA.Create(2048);
        var req = new CertificateRequest("CN=myserver.local", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));

        string actualSha = Convert.ToHexString(cert.GetCertHash(HashAlgorithmName.SHA256));
        string wrongPin = new string('D', 64);
        var serverUri = new Uri("https://myserver.local:5051/");

        // Даже при SslPolicyErrors.None несовпадение закреплённого пина обязано блокировать соединение
        store.Pin("myserver.local:5051", wrongPin, allowOverwrite: true);
        Assert.False(ServerApiClient.ValidateServerCertificate(store, serverUri, cert, SslPolicyErrors.None, null, out string? pinErr));
        Assert.False(string.IsNullOrWhiteSpace(pinErr));

        // При верном пине, но несовпадающем ExpectedCertSha256 (например подмена при CA-сертификате), тоже отказ
        store.Pin("myserver.local:5051", actualSha, allowOverwrite: true);
        Assert.False(ServerApiClient.ValidateServerCertificate(store, serverUri, cert, SslPolicyErrors.None, wrongPin, out string? expErr));
        Assert.False(string.IsNullOrWhiteSpace(expErr));

        // Совпадение и пина, и ExpectedCertSha256 при SslPolicyErrors.None разрешается
        Assert.True(ServerApiClient.ValidateServerCertificate(store, serverUri, cert, SslPolicyErrors.None, actualSha, out string? okErr));
        Assert.Null(okErr);
    }

    [Fact]
    public void LanServerDiscovery_RejectsExternalAndSpoofedIpResponses()
    {
        var senderIp = IPAddress.Parse("192.168.1.42");

        string spoofedDifferentIp = """{"service":"CryptoMessenger","url":"https://192.168.1.99:5051","certSha256":"AABB"}""";
        Assert.Null(LanServerDiscovery.TryParseAndValidateDiscoveryResponse(spoofedDifferentIp, senderIp));

        string spoofedExternalHost = """{"service":"CryptoMessenger","url":"https://evil.example.com:5051","certSha256":"AABB"}""";
        Assert.Null(LanServerDiscovery.TryParseAndValidateDiscoveryResponse(spoofedExternalHost, senderIp));

        string spoofedPublicIp = """{"service":"CryptoMessenger","url":"https://8.8.8.8:5051","certSha256":"AABB"}""";
        Assert.Null(LanServerDiscovery.TryParseAndValidateDiscoveryResponse(spoofedPublicIp, IPAddress.Parse("8.8.8.8")));

        string validLan = """{"service":"CryptoMessenger","url":"https://192.168.1.42:5051","host":"WORKSTATION","certSha256":"AABB"}""";
        var parsed = LanServerDiscovery.TryParseAndValidateDiscoveryResponse(validLan, senderIp);
        Assert.NotNull(parsed);
        Assert.Equal("https://192.168.1.42:5051", parsed!.Url);
        Assert.Equal("AABB", parsed.CertSha256);
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_tempDir))
                Directory.Delete(_tempDir, recursive: true);
        }
        catch
        {
            // Ignore temp cleanup races
        }
    }
}

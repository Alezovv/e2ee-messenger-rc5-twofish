using System;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using CryptoCourseWork.Server.Security;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Hosting;

namespace CryptoCourseWork.Server.Messaging;

/// <summary>
/// UDP-служба автообнаружения сервера в локальной сети (порт 5052).
/// Отвечает клиентам подходящим IPv4-адресом в их подсети и SHA-256 отпечатком TLS-сертификата.
/// </summary>
public sealed class LanDiscoveryService : BackgroundService
{
    public const int DefaultDiscoveryPort = 5052;
    public const string ProbePayload = "CRYPTO_MESSENGER_DISCOVER_V1";

    private readonly IConfiguration _cfg;
    private readonly LanTlsCertificateProvider? _tlsProvider;
    private readonly IServer _server;

    public LanDiscoveryService(IConfiguration cfg, LanTlsCertificateProvider? tlsProvider, IServer server)
    {
        _cfg = cfg;
        _tlsProvider = tlsProvider;
        _server = server;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!_cfg.GetValue("Server:EnableLanDiscovery", true))
            return;

        if (_server.GetType().Name.Contains("TestServer", StringComparison.OrdinalIgnoreCase))
            return;

        string rawUrl = (_cfg["Server:Url"] ?? "https://0.0.0.0:5051")
            .Replace("://*:", "://0.0.0.0:")
            .Replace("://+:", "://0.0.0.0:");
        var uri = new Uri(rawUrl);
        string scheme = uri.Scheme;
        int apiPort = uri.Port > 0 ? uri.Port : (string.Equals(scheme, "https", StringComparison.OrdinalIgnoreCase) ? 5051 : 5050);
        int discoveryPort = _cfg.GetValue("Server:DiscoveryPort", DefaultDiscoveryPort);
        string certSha256 = _tlsProvider?.FingerprintSha256 ?? "";

        UdpClient? udp = null;
        try
        {
            udp = new UdpClient();
            udp.Client.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
            udp.Client.Bind(new IPEndPoint(IPAddress.Any, discoveryPort));
            udp.EnableBroadcast = true;
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[Network] UDP-автообнаружение на порту {discoveryPort} отключено: {ex.Message}");
            udp?.Dispose();
            return;
        }

        using (udp)
        {
            while (!stoppingToken.IsCancellationRequested)
            {
                try
                {
                    UdpReceiveResult received = await udp.ReceiveAsync(stoppingToken);
                    string text = Encoding.UTF8.GetString(received.Buffer).Trim();
                    if (!string.Equals(text, ProbePayload, StringComparison.Ordinal))
                        continue;

                    IPAddress? bestIp = LanTlsCertificateProvider.SelectBestLanIpForRemote(received.RemoteEndPoint.Address);
                    if (bestIp is null)
                        continue;

                    string url = $"{scheme}://{bestIp}:{apiPort}";
                    var replyObj = new
                    {
                        service = "CryptoMessenger",
                        version = 1,
                        host = Environment.MachineName,
                        scheme,
                        port = apiPort,
                        ip = bestIp.ToString(),
                        url,
                        certSha256
                    };

                    byte[] replyBytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(replyObj));
                    await udp.SendAsync(replyBytes, replyBytes.Length, received.RemoteEndPoint);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch
                {
                    // Не останавливаем UDP-слушатель из-за единичного некорректного пакета.
                }
            }
        }
    }
}

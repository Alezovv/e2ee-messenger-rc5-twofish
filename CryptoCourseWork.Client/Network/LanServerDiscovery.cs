using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace CryptoCourseWork.Client.Network;

public sealed record DiscoveredServer(
    string Url,
    string Host,
    string Ip,
    int Port,
    string CertSha256);

/// <summary>
/// Поиск запущенных серверов CryptoMessenger в локальной сети (LAN) через UDP-широковещательный запрос.
/// </summary>
public static class LanServerDiscovery
{
    public const int DefaultDiscoveryPort = 5052;
    public const string ProbePayload = "CRYPTO_MESSENGER_DISCOVER_V1";

    public static async Task<IReadOnlyList<DiscoveredServer>> DiscoverAsync(
        int discoveryPort = DefaultDiscoveryPort,
        int timeoutMs = 1500,
        CancellationToken ct = default)
    {
        var results = new Dictionary<string, DiscoveredServer>(StringComparer.OrdinalIgnoreCase);

        using var udp = new UdpClient(new IPEndPoint(IPAddress.Any, 0));
        udp.EnableBroadcast = true;

        byte[] probeBytes = Encoding.UTF8.GetBytes(ProbePayload);
        foreach (IPEndPoint target in GetBroadcastTargets(discoveryPort))
        {
            try
            {
                await udp.SendAsync(probeBytes, probeBytes.Length, target);
            }
            catch
            {
                // Недоступный интерфейс пропускается
            }
        }

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(timeoutMs);

        while (!timeoutCts.IsCancellationRequested)
        {
            try
            {
                UdpReceiveResult recv = await udp.ReceiveAsync(timeoutCts.Token);
                string json = Encoding.UTF8.GetString(recv.Buffer);
                var parsed = TryParseAndValidateDiscoveryResponse(json, recv.RemoteEndPoint.Address);
                if (parsed is not null)
                {
                    results[parsed.Url] = parsed;
                }
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch
            {
                // Игнорируем случайные ответы других устройств/протоколов
            }
        }

        // Сортируем так, чтобы LAN-адреса шли первыми (удобнее при демонстрации между устройствами)
        return results.Values
            .OrderBy(s => string.Equals(s.Ip, "127.0.0.1", StringComparison.Ordinal) ? 1 : 0)
            .ThenBy(s => s.Url, StringComparer.OrdinalIgnoreCase)
            .ToArray();
    }

    public static DiscoveredServer? TryParseAndValidateDiscoveryResponse(string json, IPAddress remoteSenderIp)
    {
        if (string.IsNullOrWhiteSpace(json) || remoteSenderIp is null)
            return null;

        IPAddress normalizedSender = remoteSenderIp.IsIPv4MappedToIPv6
            ? remoteSenderIp.MapToIPv4()
            : remoteSenderIp;

        if (!KnownServersStore.IsPrivateOrLocalHost(normalizedSender.ToString()))
            return null;

        try
        {
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;

            string? service = root.TryGetProperty("service", out var svcProp) ? svcProp.GetString() : null;
            if (!string.Equals(service, "CryptoMessenger", StringComparison.Ordinal))
                return null;

            string rawUrl = root.TryGetProperty("url", out var urlProp) ? urlProp.GetString() ?? "" : "";
            if (!Uri.TryCreate(rawUrl, UriKind.Absolute, out Uri? uri))
                return null;

            if (!string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase))
            {
                return null;
            }

            if (!KnownServersStore.IsPrivateOrLocalHost(uri.Host))
                return null;

            // Хост/IP в URL обязан совпадать с реальным IP-адресом отправителя UDP-ответа (защита от подмены на сторонний хост)
            if (!IPAddress.TryParse(uri.Host, out IPAddress? urlIp))
                return null;

            if (urlIp.IsIPv4MappedToIPv6)
                urlIp = urlIp.MapToIPv4();

            if (!urlIp.Equals(normalizedSender))
                return null;

            string host = root.TryGetProperty("host", out var hostProp) ? hostProp.GetString() ?? "" : "";
            int port = uri.Port > 0
                ? uri.Port
                : (root.TryGetProperty("port", out var portProp) && portProp.TryGetInt32(out int p) ? p : 5051);
            string sha = root.TryGetProperty("certSha256", out var shaProp) ? shaProp.GetString() ?? "" : "";

            return new DiscoveredServer(rawUrl.TrimEnd('/'), host, urlIp.ToString(), port, sha);
        }
        catch
        {
            return null;
        }
    }

    private static IReadOnlyList<IPEndPoint> GetBroadcastTargets(int discoveryPort)
    {
        var targets = new List<IPEndPoint>
        {
            new(IPAddress.Broadcast, discoveryPort),
            new(IPAddress.Loopback, discoveryPort)
        };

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
                    if (uni.Address.AddressFamily != AddressFamily.InterNetwork || uni.IPv4Mask is null)
                        continue;

                    byte[] ip = uni.Address.GetAddressBytes();
                    if (ip[0] == 169 && ip[1] == 254)
                        continue;

                    byte[] mask = uni.IPv4Mask.GetAddressBytes();
                    byte[] bcast = new byte[4];
                    for (int i = 0; i < 4; i++)
                        bcast[i] = (byte)(ip[i] | ~mask[i]);

                    var bcastAddr = new IPAddress(bcast);
                    if (!bcastAddr.Equals(IPAddress.Broadcast))
                        targets.Add(new IPEndPoint(bcastAddr, discoveryPort));
                }
            }
        }
        catch
        {
            // Оставляем общий broadcast + loopback
        }

        return targets
            .GroupBy(ep => ep.Address.ToString())
            .Select(g => g.First())
            .ToArray();
    }
}

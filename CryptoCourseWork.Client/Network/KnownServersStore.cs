using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;

namespace CryptoCourseWork.Client.Network;

public readonly record struct TofuCheckResult(bool Accepted, string? ExpectedSha256, bool NewlyPinned);

/// <summary>
/// Локальное хранилище настроек подключения и привязанных TLS-отпечатков (TOFU - Trust On First Use)
/// для серверов локальной сети (LAN).
/// </summary>
public sealed class KnownServersStore
{
    public const string DefaultServerUrl = "https://localhost:5051";

    private sealed class PersistedState
    {
        public string? LastServerUrl { get; set; }
        public Dictionary<string, string> PinnedCerts { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    }

    private readonly object _sync = new();
    private readonly string _filePath;
    private PersistedState _state;

    public KnownServersStore(string? filePath = null)
    {
        if (string.IsNullOrWhiteSpace(filePath))
        {
            string dir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "CryptoCourseWork");
            _filePath = Path.Combine(dir, "client_network.json");
        }
        else
        {
            _filePath = filePath;
        }

        _state = LoadFromDisk();
    }

    public string GetLastServerUrl()
    {
        lock (_sync)
        {
            return string.IsNullOrWhiteSpace(_state.LastServerUrl)
                ? DefaultServerUrl
                : _state.LastServerUrl!;
        }
    }

    public void SaveLastServerUrl(string url)
    {
        if (string.IsNullOrWhiteSpace(url))
            return;

        lock (_sync)
        {
            _state.LastServerUrl = url.Trim().TrimEnd('/');
            SaveToDiskUnsafe();
        }
    }

    public string? GetPinnedFingerprint(string hostAndPort)
    {
        lock (_sync)
        {
            return _state.PinnedCerts.TryGetValue(hostAndPort, out string? fp) ? fp : null;
        }
    }

    public TofuCheckResult VerifyOrPin(string hostAndPort, string actualSha256Hex)
    {
        string normalizedActual = NormalizeHex(actualSha256Hex);
        if (string.IsNullOrEmpty(normalizedActual))
            return new TofuCheckResult(false, null, false);

        lock (_sync)
        {
            if (_state.PinnedCerts.TryGetValue(hostAndPort, out string? existing))
            {
                bool match = string.Equals(NormalizeHex(existing), normalizedActual, StringComparison.OrdinalIgnoreCase);
                return new TofuCheckResult(match, NormalizeHex(existing), false);
            }

            _state.PinnedCerts[hostAndPort] = normalizedActual;
            SaveToDiskUnsafe();
            return new TofuCheckResult(true, normalizedActual, true);
        }
    }

    public void Pin(string hostAndPort, string sha256Hex, bool allowOverwrite = false)
    {
        string normalized = NormalizeHex(sha256Hex);
        if (string.IsNullOrWhiteSpace(hostAndPort) || string.IsNullOrEmpty(normalized))
            return;

        lock (_sync)
        {
            if (_state.PinnedCerts.TryGetValue(hostAndPort, out string? existing) &&
                !string.Equals(NormalizeHex(existing), normalized, StringComparison.OrdinalIgnoreCase))
            {
                if (!allowOverwrite)
                {
                    throw new InvalidOperationException(
                        $"TLS-отпечаток сервера {hostAndPort} уже закреплён ({FormatFingerprint(existing)}). Тихая перезапись запрещена.");
                }
            }

            _state.PinnedCerts[hostAndPort] = normalized;
            SaveToDiskUnsafe();
        }
    }

    public static bool IsLoopbackHost(string? host)
    {
        if (string.IsNullOrWhiteSpace(host))
            return false;

        string trimmed = host.Trim().Trim('[', ']');
        if (string.Equals(trimmed, "localhost", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(trimmed, "localhost.localdomain", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return IPAddress.TryParse(trimmed, out IPAddress? ip) && IPAddress.IsLoopback(ip);
    }

    public bool ForgetPin(string hostAndPort)
    {
        lock (_sync)
        {
            bool removed = _state.PinnedCerts.Remove(hostAndPort);
            if (removed)
                SaveToDiskUnsafe();
            return removed;
        }
    }

    /// <summary>
    /// Разрешает TOFU/pinning только для loopback, односложных локальных имён (.local / NetBIOS) и частных LAN-подсетей.
    /// Публичные интернет-домены всегда обязаны проходить стандартную проверку УЦ ОС.
    /// </summary>
    public static bool IsPrivateOrLocalHost(string? host)
    {
        if (string.IsNullOrWhiteSpace(host))
            return false;

        string trimmed = host.Trim().Trim('[', ']');
        if (string.Equals(trimmed, "localhost", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(trimmed, "localhost.localdomain", StringComparison.OrdinalIgnoreCase) ||
            trimmed.EndsWith(".local", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (IPAddress.TryParse(trimmed, out IPAddress? ip))
        {
            if (ip.IsIPv4MappedToIPv6)
                ip = ip.MapToIPv4();

            if (IPAddress.IsLoopback(ip))
                return true;

            if (ip.AddressFamily == AddressFamily.InterNetwork)
            {
                byte[] b = ip.GetAddressBytes();
                // 10.0.0.0/8
                if (b[0] == 10) return true;
                // 172.16.0.0/12
                if (b[0] == 172 && b[1] >= 16 && b[1] <= 31) return true;
                // 192.168.0.0/16
                if (b[0] == 192 && b[1] == 168) return true;
                // 169.254.0.0/16 (Link-Local)
                if (b[0] == 169 && b[1] == 254) return true;
                // 100.64.0.0/10 (CGNAT / VPN mesh вроде Tailscale)
                if (b[0] == 100 && b[1] >= 64 && b[1] <= 127) return true;
                return false;
            }

            if (ip.AddressFamily == AddressFamily.InterNetworkV6)
            {
                if (ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal)
                    return true;
                byte[] b = ip.GetAddressBytes();
                // fc00::/7 (ULA)
                return (b[0] & 0xFE) == 0xFC;
            }

            return false;
        }

        // Односложное имя хоста в локальной сети (без точек, например DESKTOP-XYZ)
        return !trimmed.Contains('.');
    }

    public static string NormalizeHex(string? hex)
    {
        if (string.IsNullOrWhiteSpace(hex))
            return "";
        return new string(hex.Where(Uri.IsHexDigit).Select(char.ToUpperInvariant).ToArray());
    }

    public static string FormatFingerprint(string hex)
    {
        string clean = NormalizeHex(hex);
        if (clean.Length < 2)
            return clean;
        return string.Join(":", Enumerable.Range(0, clean.Length / 2).Select(i => clean.Substring(i * 2, 2)));
    }

    private PersistedState LoadFromDisk()
    {
        try
        {
            if (File.Exists(_filePath))
            {
                string json = File.ReadAllText(_filePath);
                var parsed = JsonSerializer.Deserialize<PersistedState>(json);
                if (parsed is not null)
                {
                    parsed.PinnedCerts = new Dictionary<string, string>(
                        parsed.PinnedCerts ?? new Dictionary<string, string>(),
                        StringComparer.OrdinalIgnoreCase);
                    return parsed;
                }
            }
        }
        catch
        {
            // При ошибке чтения используем чистые настройки по умолчанию
        }
        return new PersistedState();
    }

    private void SaveToDiskUnsafe()
    {
        try
        {
            string? dir = Path.GetDirectoryName(_filePath);
            if (!string.IsNullOrEmpty(dir))
                Directory.CreateDirectory(dir);
            string json = JsonSerializer.Serialize(_state, new JsonSerializerOptions { WriteIndented = true });
            File.WriteAllText(_filePath, json);
        }
        catch
        {
            // Ошибка записи настроек в AppData не должна ронять клиент
        }
    }
}

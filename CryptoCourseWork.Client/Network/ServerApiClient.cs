using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using CryptoCourseWork.Contracts.Auth;
using CryptoCourseWork.Contracts.DiffieHellman;
using CryptoCourseWork.Contracts.Friends;
using CryptoCourseWork.Contracts.Messaging;

namespace CryptoCourseWork.Client.Network;

public sealed class ServerApiClient : IDisposable
{
    private sealed class TlsPinState
    {
        public readonly KnownServersStore Store;
        public volatile string? ExpectedCertSha256;
        public volatile string? LastTlsError;

        public TlsPinState(KnownServersStore store)
        {
            Store = store;
        }
    }

    private readonly HttpClient _http;
    private readonly bool _ownsHttp;
    private readonly bool _allowInsecureHttp;
    private readonly TlsPinState _tlsState;
    private volatile Uri _baseUri;
    private volatile string? _token;

    public string? Token => _token;
    public KnownServersStore KnownServers => _tlsState.Store;
    public string BaseUrl => _baseUri.ToString().TrimEnd('/');
    public string? LastTlsError => _tlsState.LastTlsError;

    public ServerApiClient(string baseUrl, KnownServersStore? knownServers = null, bool allowInsecureHttp = false)
        : this(knownServers ?? new KnownServersStore(), baseUrl, allowInsecureHttp)
    {
    }

    private ServerApiClient(KnownServersStore store, string baseUrl, bool allowInsecureHttp)
    {
        _tlsState = new TlsPinState(store);
        _http = CreateLanAwareHttpClient(_tlsState);
        _ownsHttp = true;
        _allowInsecureHttp = allowInsecureHttp;
        _baseUri = new Uri(NormalizeUrl(baseUrl, allowInsecureHttp));
    }

    public ServerApiClient(HttpClient httpClient, string baseUrl, bool ownsHttp = false, bool allowInsecureHttp = false)
    {
        _http = httpClient ?? throw new ArgumentNullException(nameof(httpClient));
        _ownsHttp = ownsHttp;
        _allowInsecureHttp = allowInsecureHttp;
        _tlsState = new TlsPinState(new KnownServersStore());
        _baseUri = new Uri(NormalizeUrl(baseUrl, allowInsecureHttp));
    }

    public static bool ValidateServerCertificate(
        KnownServersStore store,
        Uri? requestUri,
        X509Certificate2? cert,
        SslPolicyErrors sslErrors,
        string? expectedCertSha256,
        out string? errorMessage)
    {
        errorMessage = null;

        // Никогда не отключаем проверку соответствия имени/IP в SAN и наличие сертификата
        if ((sslErrors & ~SslPolicyErrors.RemoteCertificateChainErrors) != SslPolicyErrors.None)
        {
            errorMessage = $"Сертификат сервера не соответствует адресу «{requestUri?.Host}» ({sslErrors}).";
            return false;
        }

        if (cert is null)
        {
            errorMessage = "Сервер не предоставил TLS-сертификат.";
            return false;
        }

        DateTime nowUtc = DateTime.UtcNow;
        if (nowUtc < cert.NotBefore.ToUniversalTime() || nowUtc > cert.NotAfter.ToUniversalTime())
        {
            errorMessage = "Срок действия TLS-сертификата сервера ещё не наступил или истёк.";
            return false;
        }

        string actualSha = Convert.ToHexString(cert.GetCertHash(HashAlgorithmName.SHA256));
        string host = requestUri?.Host ?? "";
        int port = requestUri?.Port ?? 443;
        string serverKey = $"{host.ToLowerInvariant()}:{port}";

        // 1. Всегда (даже при SslPolicyErrors.None) сверяем с уже закреплённым TOFU pin
        string? existingPin = store.GetPinnedFingerprint(serverKey);
        if (!string.IsNullOrWhiteSpace(existingPin) &&
            !string.Equals(KnownServersStore.NormalizeHex(existingPin), actualSha, StringComparison.OrdinalIgnoreCase))
        {
            errorMessage =
                $"ВНИМАНИЕ (TLS TOFU): отпечаток сервера {serverKey} изменился! Ожидался {KnownServersStore.FormatFingerprint(existingPin)}, получен {KnownServersStore.FormatFingerprint(actualSha)}. Возможна подмена сервера (MITM).";
            return false;
        }

        // 2. Всегда (даже при SslPolicyErrors.None) сверяем с явно ожидаемым отпечатком
        if (!string.IsNullOrWhiteSpace(expectedCertSha256))
        {
            string expected = KnownServersStore.NormalizeHex(expectedCertSha256);
            if (!string.Equals(actualSha, expected, StringComparison.OrdinalIgnoreCase))
            {
                errorMessage =
                    $"Отпечаток TLS-сертификата ({KnownServersStore.FormatFingerprint(actualSha)}) не совпадает с ожидаемым ({KnownServersStore.FormatFingerprint(expected)}).";
                return false;
            }
        }

        // 3. Для валидной цепочки системного УЦ и отсутствия конфликтов с pin разрешаем соединение
        if (sslErrors == SslPolicyErrors.None)
            return true;

        // 4. Самоподписанный сертификат допустим ТОЛЬКО для локальных и приватных LAN-узлов по политике TOFU
        if (!KnownServersStore.IsPrivateOrLocalHost(host))
        {
            errorMessage = $"Самоподписанный сертификат не допускается для внешнего домена «{host}».";
            return false;
        }

        var tofu = store.VerifyOrPin(serverKey, actualSha);
        if (!tofu.Accepted)
        {
            errorMessage =
                $"ВНИМАНИЕ (TLS TOFU): отпечаток сервера {serverKey} изменился! Ожидался {KnownServersStore.FormatFingerprint(tofu.ExpectedSha256 ?? "")}, получен {KnownServersStore.FormatFingerprint(actualSha)}. Возможна подмена сервера (MITM).";
            return false;
        }

        return true;
    }

    private static HttpClient CreateLanAwareHttpClient(TlsPinState tlsState)
    {
        var handler = new HttpClientHandler
        {
            ServerCertificateCustomValidationCallback = (req, cert, _, sslErrors) =>
            {
                bool ok = ValidateServerCertificate(
                    tlsState.Store,
                    req.RequestUri,
                    cert,
                    sslErrors,
                    tlsState.ExpectedCertSha256,
                    out string? err);
                tlsState.LastTlsError = err;
                return ok;
            }
        };

        return new HttpClient(handler, disposeHandler: true)
        {
            Timeout = TimeSpan.FromSeconds(30)
        };
    }

    public void SetBaseUrl(string baseUrl, string? expectedCertSha256 = null)
    {
        _tlsState.LastTlsError = null;
        _tlsState.ExpectedCertSha256 = string.IsNullOrWhiteSpace(expectedCertSha256)
            ? null
            : KnownServersStore.NormalizeHex(expectedCertSha256);
        _baseUri = new Uri(NormalizeUrl(baseUrl, _allowInsecureHttp));
    }

    public bool ForgetCurrentServerPin()
    {
        _tlsState.LastTlsError = null;
        _tlsState.ExpectedCertSha256 = null;
        string serverKey = $"{_baseUri.Host.ToLowerInvariant()}:{_baseUri.Port}";
        return _tlsState.Store.ForgetPin(serverKey);
    }

    public static string NormalizeUrl(string baseUrl, bool allowInsecureHttp = false)
    {
        if (string.IsNullOrWhiteSpace(baseUrl))
            baseUrl = "https://localhost:5051";
        string cleaned = baseUrl.Trim();
        if (!cleaned.StartsWith("http://", StringComparison.OrdinalIgnoreCase) &&
            !cleaned.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
        {
            cleaned = "https://" + cleaned;
        }

        if (!Uri.TryCreate(cleaned, UriKind.Absolute, out Uri? parsed))
            throw new InvalidOperationException($"Некорректный URL сервера: «{baseUrl}».");

        if (string.Equals(parsed.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) &&
            !allowInsecureHttp &&
            !KnownServersStore.IsLoopbackHost(parsed.Host))
        {
            throw new InvalidOperationException(
                "Незащищённый протокол http:// запрещён для удалённых и сетевых серверов. Используйте https://.");
        }

        return parsed.ToString().TrimEnd('/') + "/";
    }

    private Uri Endpoint(string relativePath) => new(_baseUri, relativePath.TrimStart('/'));

    public void SetToken(string? token)
    {
        _token = token;
    }

    private HttpRequestMessage CreateRequest(HttpMethod method, string relativePath, HttpContent? content = null)
    {
        var req = new HttpRequestMessage(method, Endpoint(relativePath));
        string? tok = _token;
        if (!string.IsNullOrWhiteSpace(tok))
        {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", tok);
        }
        if (content is not null)
        {
            req.Content = content;
        }
        return req;
    }

    private static async Task EnsureSuccessWithDetailAsync(HttpResponseMessage resp, CancellationToken ct)
    {
        if (resp.IsSuccessStatusCode)
            return;

        string body = await resp.Content.ReadAsStringAsync(ct);
        string message = resp.ReasonPhrase ?? $"HTTP {(int)resp.StatusCode}";
        if (!string.IsNullOrWhiteSpace(body))
        {
            try
            {
                using var doc = JsonDocument.Parse(body);
                if (doc.RootElement.ValueKind == JsonValueKind.Object &&
                    (doc.RootElement.TryGetProperty("error", out var errProp) ||
                     doc.RootElement.TryGetProperty("Error", out errProp) ||
                     doc.RootElement.TryGetProperty("detail", out errProp)))
                {
                    message = errProp.GetString() ?? message;
                }
                else if (doc.RootElement.ValueKind == JsonValueKind.String)
                {
                    message = doc.RootElement.GetString() ?? message;
                }
                else
                {
                    message = body.Trim('"');
                }
            }
            catch (JsonException)
            {
                message = body.Trim('"');
            }
        }
        throw new InvalidOperationException(message);
    }

    public async Task<AuthResponse> RegisterAsync(string username, string password, CancellationToken ct = default)
    {
        using var req = CreateRequest(HttpMethod.Post, "/auth/register", JsonContent.Create(new RegisterRequest(username, password)));
        using var resp = await _http.SendAsync(req, ct);
        string raw = await resp.Content.ReadAsStringAsync(ct);

        if (!string.IsNullOrWhiteSpace(raw))
        {
            try
            {
                var parsed = JsonSerializer.Deserialize<AuthResponse>(raw, new JsonSerializerOptions(JsonSerializerDefaults.Web));
                if (parsed is not null)
                    return parsed;
            }
            catch (JsonException)
            {
            }
        }

        return new AuthResponse(
            false,
            null,
            string.IsNullOrWhiteSpace(raw)
                ? $"Ошибка сервера ({(int)resp.StatusCode} {resp.ReasonPhrase})."
                : raw.Trim('"'));
    }

    public async Task<AuthResponse> LoginAsync(string username, string password, CancellationToken ct = default)
    {
        using var req = CreateRequest(HttpMethod.Post, "/auth/login", JsonContent.Create(new LoginRequest(username, password)));
        using var resp = await _http.SendAsync(req, ct);
        string raw = await resp.Content.ReadAsStringAsync(ct);

        if (!resp.IsSuccessStatusCode)
        {
            return new AuthResponse(
                false,
                null,
                resp.StatusCode == System.Net.HttpStatusCode.Unauthorized
                    ? "Неверный логин или пароль."
                    : $"Ошибка сервера ({(int)resp.StatusCode} {resp.ReasonPhrase}).");
        }

        if (string.IsNullOrWhiteSpace(raw))
            return new AuthResponse(false, null, "Пустой ответ сервера.");

        return JsonSerializer.Deserialize<AuthResponse>(raw, new JsonSerializerOptions(JsonSerializerDefaults.Web))
            ?? new AuthResponse(false, null, "Пустой ответ сервера.");
    }

    public async Task<IReadOnlyList<string>> GetFriendsAsync(CancellationToken ct = default)
    {
        using var req = CreateRequest(HttpMethod.Get, "/friends");
        using var resp = await _http.SendAsync(req, ct);
        await EnsureSuccessWithDetailAsync(resp, ct);
        return (await resp.Content.ReadFromJsonAsync<List<string>>(ct)) ?? [];
    }

    public async Task<FriendsOverviewDto> GetFriendsOverviewAsync(CancellationToken ct = default)
    {
        using var req = CreateRequest(HttpMethod.Get, "/friends/overview");
        using var resp = await _http.SendAsync(req, ct);
        await EnsureSuccessWithDetailAsync(resp, ct);
        return (await resp.Content.ReadFromJsonAsync<FriendsOverviewDto>(ct)) ?? new FriendsOverviewDto([], [], []);
    }

    public async Task<string> AddFriendAsync(string username, CancellationToken ct = default)
    {
        using var req = CreateRequest(HttpMethod.Post, "/friends/add", JsonContent.Create(username));
        using var resp = await _http.SendAsync(req, ct);
        await EnsureSuccessWithDetailAsync(resp, ct);

        string raw = await resp.Content.ReadAsStringAsync(ct);
        using var doc = JsonDocument.Parse(raw);
        if (doc.RootElement.TryGetProperty("status", out var st) || doc.RootElement.TryGetProperty("Status", out st))
            return st.GetString() ?? "sent";
        return "sent";
    }

    public async Task RespondFriendRequestAsync(string requesterUsername, bool accept, CancellationToken ct = default)
    {
        using var req = CreateRequest(HttpMethod.Post, "/friends/respond", JsonContent.Create(new FriendRespondRequest(requesterUsername, accept)));
        using var resp = await _http.SendAsync(req, ct);
        await EnsureSuccessWithDetailAsync(resp, ct);
    }

    public async Task RemoveFriendAsync(string username, CancellationToken ct = default)
    {
        using var req = CreateRequest(HttpMethod.Delete, $"/friends/{Uri.EscapeDataString(username)}");
        using var resp = await _http.SendAsync(req, ct);
        await EnsureSuccessWithDetailAsync(resp, ct);
    }

    public async Task<IReadOnlyList<ChatRoomDto>> GetChatRoomsAsync(CancellationToken ct = default)
    {
        using var req = CreateRequest(HttpMethod.Get, "/chats");
        using var resp = await _http.SendAsync(req, ct);
        await EnsureSuccessWithDetailAsync(resp, ct);
        return (await resp.Content.ReadFromJsonAsync<List<ChatRoomDto>>(ct)) ?? [];
    }

    public async Task<ChatRoomDto> CreateChatRoomAsync(CreateChatRoomRequest body, CancellationToken ct = default)
    {
        using var req = CreateRequest(HttpMethod.Post, "/chats/create", JsonContent.Create(body));
        using var resp = await _http.SendAsync(req, ct);
        await EnsureSuccessWithDetailAsync(resp, ct);
        return (await resp.Content.ReadFromJsonAsync<ChatRoomDto>(ct))!;
    }

    public async Task<ChatRoomDto> JoinChatRoomAsync(string roomId, CancellationToken ct = default)
    {
        using var req = CreateRequest(HttpMethod.Post, "/chats/join", JsonContent.Create(new ChatRoomActionRequest(roomId)));
        using var resp = await _http.SendAsync(req, ct);
        await EnsureSuccessWithDetailAsync(resp, ct);
        return (await resp.Content.ReadFromJsonAsync<ChatRoomDto>(ct))!;
    }

    public async Task LeaveChatRoomAsync(string roomId, CancellationToken ct = default)
    {
        using var req = CreateRequest(HttpMethod.Post, "/chats/leave", JsonContent.Create(new ChatRoomActionRequest(roomId)));
        using var resp = await _http.SendAsync(req, ct);
        await EnsureSuccessWithDetailAsync(resp, ct);
    }

    public async Task CloseChatRoomAsync(string roomId, CancellationToken ct = default)
    {
        using var req = CreateRequest(HttpMethod.Post, "/chats/close", JsonContent.Create(new ChatRoomActionRequest(roomId)));
        using var resp = await _http.SendAsync(req, ct);
        await EnsureSuccessWithDetailAsync(resp, ct);
    }

    public async Task InitDhAsync(DhInitRequest body, CancellationToken ct = default)
    {
        using var req = CreateRequest(HttpMethod.Post, "/dh/init", JsonContent.Create(body));
        using var resp = await _http.SendAsync(req, ct);
        await EnsureSuccessWithDetailAsync(resp, ct);
    }

    public async Task RespondDhAsync(DhResponseMessage body, CancellationToken ct = default)
    {
        using var req = CreateRequest(HttpMethod.Post, "/dh/respond", JsonContent.Create(body));
        using var resp = await _http.SendAsync(req, ct);
        await EnsureSuccessWithDetailAsync(resp, ct);
    }

    public async Task SendMessageAsync(EncryptedPayloadMessage msg, CancellationToken ct = default)
    {
        using var req = CreateRequest(HttpMethod.Post, "/messages/send", JsonContent.Create(msg));
        using var resp = await _http.SendAsync(req, ct);
        await EnsureSuccessWithDetailAsync(resp, ct);
    }

    public async Task<PollDeliveryResult?> PollAsync(CancellationToken ct = default)
    {
        using var req = CreateRequest(HttpMethod.Get, "/messages/poll");
        using var resp = await _http.SendAsync(req, ct);
        if (resp.StatusCode == System.Net.HttpStatusCode.NoContent)
            return null;

        await EnsureSuccessWithDetailAsync(resp, ct);
        string body = await resp.Content.ReadAsStringAsync(ct);

        string? deliveryId = resp.Headers.TryGetValues("X-Delivery-Id", out var ids) ? ids.FirstOrDefault() : null;
        string? brokerMode = resp.Headers.TryGetValues("X-Broker-Mode", out var modes) ? modes.FirstOrDefault() : null;
        bool isDegraded = string.Equals(brokerMode, "degraded-in-memory", StringComparison.OrdinalIgnoreCase);

        return new PollDeliveryResult(deliveryId, body, isDegraded);
    }

    public async Task AckMessageAsync(string deliveryId, bool requeue = false, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(deliveryId))
            return;

        using var req = CreateRequest(HttpMethod.Post, "/messages/ack", JsonContent.Create(new DeliveryAckRequest(deliveryId, requeue)));
        using var resp = await _http.SendAsync(req, ct);
        await EnsureSuccessWithDetailAsync(resp, ct);
    }

    public void Dispose()
    {
        if (_ownsHttp)
            _http.Dispose();
    }
}

using System.Net;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading.RateLimiting;
using CryptoCourseWork.Contracts.Auth;
using CryptoCourseWork.Contracts.DiffieHellman;
using CryptoCourseWork.Contracts.Enums;
using CryptoCourseWork.Contracts.Friends;
using CryptoCourseWork.Contracts.Messaging;
using CryptoCourseWork.Server.Data;
using CryptoCourseWork.Server.Messaging;
using CryptoCourseWork.Server.Security;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;

var builder = WebApplication.CreateBuilder(args);

string ephemeralDevSecret = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
bool loggedEphemeral = false;

string ResolveJwtSecret(IConfiguration cfg, IHostEnvironment env)
{
    string? configured = cfg["Jwt:Secret"] ?? Environment.GetEnvironmentVariable("CRYPTO_JWT_SECRET");
    if (!string.IsNullOrWhiteSpace(configured) && Encoding.UTF8.GetByteCount(configured) >= 32)
        return configured;

    bool isDev = env.IsDevelopment() ||
                 string.Equals(env.EnvironmentName?.Trim(), "Development", StringComparison.OrdinalIgnoreCase);
    if (isDev)
    {
        if (!loggedEphemeral)
        {
            loggedEphemeral = true;
            Console.ForegroundColor = ConsoleColor.Yellow;
            Console.WriteLine("[Security] Jwt:Secret не задан. Сгенерирован эфемерный 256-битный ключ для среды Development.");
            Console.ResetColor();
        }
        return ephemeralDevSecret;
    }

    throw new InvalidOperationException(
        "Критический сбой конфигурации: задайте переменную среды Jwt__Secret или CRYPTO_JWT_SECRET длиной не менее 32 байт.");
}

// Dependency Injection (IoC контейнер с отложенным разрешением конфигурации)
builder.Services.AddSingleton(sp =>
{
    var cfg = sp.GetRequiredService<IConfiguration>();
    return new ServerDatabase(cfg["Database:Path"] ?? "server.db");
});

builder.Services.AddSingleton(sp =>
{
    var cfg = sp.GetRequiredService<IConfiguration>();
    var env = sp.GetRequiredService<IHostEnvironment>();
    string secret = ResolveJwtSecret(cfg, env);
    string issuer = cfg["Jwt:Issuer"] ?? "CryptoCourseWork";
    string audience = cfg["Jwt:Audience"] ?? "CryptoCourseWork.Client";
    return new JwtTokenService(secret, issuer, audience);
});

builder.Services.AddSingleton(sp =>
{
    var cfg = sp.GetRequiredService<IConfiguration>();
    string host = cfg["RabbitMq:HostName"] ?? "localhost";
    string? user = cfg["RabbitMq:UserName"] ?? Environment.GetEnvironmentVariable("RABBITMQ_USER");
    string? pass = cfg["RabbitMq:Password"] ?? Environment.GetEnvironmentVariable("RABBITMQ_PASS");
    int port = int.TryParse(cfg["RabbitMq:Port"], out int p) ? p : 5672;
    int maxQueueDepth = cfg.GetValue("Limits:MaxQueueDepthPerUser", 2000);
    return new RabbitMqService(host, user, pass, port, maxQueueDepthPerUser: maxQueueDepth);
});

builder.Services.AddSingleton<DhSessionStore>();

builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme).AddJwtBearer();
builder.Services.AddSingleton<IConfigureOptions<JwtBearerOptions>>(sp =>
{
    var cfg = sp.GetRequiredService<IConfiguration>();
    var env = sp.GetRequiredService<IHostEnvironment>();
    return new ConfigureNamedOptions<JwtBearerOptions>(JwtBearerDefaults.AuthenticationScheme, opt =>
    {
        string secret = ResolveJwtSecret(cfg, env);
        string issuer = cfg["Jwt:Issuer"] ?? "CryptoCourseWork";
        string audience = cfg["Jwt:Audience"] ?? "CryptoCourseWork.Client";
        string url = cfg["Server:Url"] ?? "https://0.0.0.0:5051";

        opt.RequireHttpsMetadata = url.StartsWith("https://", StringComparison.OrdinalIgnoreCase);
        opt.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuer = issuer,
            ValidateAudience = true,
            ValidAudience = audience,
            ValidateLifetime = true,
            RequireExpirationTime = true,
            ValidateIssuerSigningKey = true,
            ClockSkew = TimeSpan.FromSeconds(30),
            IssuerSigningKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(secret))
        };
    });
});

builder.Services.AddSingleton(sp =>
{
    var cfg = sp.GetRequiredService<IConfiguration>();
    string dbFullPath = Path.GetFullPath(cfg["Database:Path"] ?? "server.db");
    string tlsDir = Path.GetDirectoryName(dbFullPath) ?? AppContext.BaseDirectory;
    return LanTlsCertificateProvider.LoadOrCreate(tlsDir);
});

builder.WebHost.ConfigureKestrel(kestrel =>
{
    var cfg = kestrel.ApplicationServices.GetRequiredService<IConfiguration>();
    string rawUrl = (cfg["Server:Url"] ?? "https://0.0.0.0:5051")
        .Replace("://*:", "://0.0.0.0:")
        .Replace("://+:", "://0.0.0.0:");
    var parsedUri = new Uri(rawUrl);
    bool useHttps = string.Equals(parsedUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase);
    int listenPort = parsedUri.Port > 0 ? parsedUri.Port : (useHttps ? 5051 : 5050);
    bool listenAny = parsedUri.Host is "0.0.0.0" or "::" or "[::]";

    var tlsProvider = useHttps ? kestrel.ApplicationServices.GetRequiredService<LanTlsCertificateProvider>() : null;

    void ConfigureListen(Microsoft.AspNetCore.Server.Kestrel.Core.ListenOptions listenOpts)
    {
        if (useHttps && tlsProvider is not null)
            listenOpts.UseHttps(tlsProvider.Certificate);
    }

    if (listenAny)
        kestrel.ListenAnyIP(listenPort, ConfigureListen);
    else if (IPAddress.TryParse(parsedUri.Host, out var explicitIp))
        kestrel.Listen(explicitIp, listenPort, ConfigureListen);
    else
        kestrel.ListenLocalhost(listenPort, ConfigureListen);
});

builder.Services.AddHostedService<LanDiscoveryService>();

builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    options.AddPolicy("auth", context =>
    {
        string ip = context.Connection.RemoteIpAddress?.ToString() ?? "local";
        return RateLimitPartition.GetFixedWindowLimiter(ip, _ => new FixedWindowRateLimiterOptions
        {
            PermitLimit = 30,
            Window = TimeSpan.FromMinutes(1),
            QueueLimit = 0
        });
    });
    options.AddPolicy("dh", context =>
    {
        string key = context.User.Identity?.Name ?? context.Connection.RemoteIpAddress?.ToString() ?? "local";
        return RateLimitPartition.GetFixedWindowLimiter(key.ToLowerInvariant(), _ => new FixedWindowRateLimiterOptions
        {
            PermitLimit = 60,
            Window = TimeSpan.FromMinutes(1),
            QueueLimit = 0
        });
    });
    options.AddPolicy("send", context =>
    {
        string key = context.User.Identity?.Name ?? context.Connection.RemoteIpAddress?.ToString() ?? "local";
        return RateLimitPartition.GetFixedWindowLimiter(key.ToLowerInvariant(), _ => new FixedWindowRateLimiterOptions
        {
            PermitLimit = 1200,
            Window = TimeSpan.FromMinutes(1),
            QueueLimit = 0
        });
    });
});

builder.Services.AddAuthorization();

var app = builder.Build();

app.UseAuthentication();
app.UseAuthorization();
app.UseRateLimiter();

app.MapGet("/health", async (RabbitMqService mq, IConfiguration cfg, LanTlsCertificateProvider tls, CancellationToken ct) =>
{
    string rawUrl = (cfg["Server:Url"] ?? "https://0.0.0.0:5051")
        .Replace("://*:", "://0.0.0.0:")
        .Replace("://+:", "://0.0.0.0:");
    var uri = new Uri(rawUrl);
    int port = uri.Port > 0 ? uri.Port : (uri.Scheme == "https" ? 5051 : 5050);
    var lanUrls = LanTlsCertificateProvider.GetActiveLanIpv4Addresses()
        .Select(nic => $"{uri.Scheme}://{nic.Address}:{port}")
        .ToArray();

    return Results.Ok(new
    {
        status = "ok",
        broker = await mq.ProbeBrokerConnectedAsync(ct) ? "rabbitmq" : "degraded-in-memory",
        host = Environment.MachineName,
        lanUrls,
        tlsFingerprintSha256 = tls.FormattedFingerprint,
        timestampUtc = DateTimeOffset.UtcNow
    });
});

// =====================================================================
// AUTH ENDPOINTS
// =====================================================================

app.MapPost("/auth/register", (RegisterRequest req, ServerDatabase db, IConfiguration cfg) =>
{
    string cleanUser = req.Username?.Trim() ?? "";
    if (string.IsNullOrWhiteSpace(cleanUser) || string.IsNullOrWhiteSpace(req.Password) || req.Password.Length < 6)
        return Results.BadRequest(new AuthResponse(false, null, "Некорректный логин или пароль (минимум 6 символов)."));

    int iterations = Math.Max(
        PasswordHasher.MinIterations,
        cfg.GetValue("PasswordHashing:Iterations", PasswordHasher.DefaultIterations));
    var (hash, salt) = PasswordHasher.Hash(req.Password, iterations);
    bool ok = db.TryRegister(cleanUser, hash, salt);

    return ok
        ? Results.Ok(new AuthResponse(true, null, null))
        : Results.Conflict(new AuthResponse(false, null, "Пользователь с таким именем уже существует."));
}).RequireRateLimiting("auth");

app.MapPost("/auth/login", (LoginRequest req, ServerDatabase db, JwtTokenService jwt, IConfiguration cfg) =>
{
    string cleanUser = req.Username?.Trim() ?? "";
    var account = db.GetAccountForLogin(cleanUser);
    int targetIterations = Math.Max(
        PasswordHasher.MinIterations,
        cfg.GetValue("PasswordHashing:Iterations", PasswordHasher.DefaultIterations));

    if (account is null ||
        !PasswordHasher.Verify(req.Password, account.Hash, account.Salt, out bool needsRehash, targetIterations))
    {
        return Results.Unauthorized();
    }

    if (needsRehash)
    {
        var (upgradedHash, upgradedSalt) = PasswordHasher.Hash(req.Password, targetIterations);
        db.UpgradePasswordHash(account.Id, upgradedHash, upgradedSalt);
    }

    string token = jwt.Generate(account.Username, account.Id);
    return Results.Ok(new AuthResponse(true, token, null));
}).RequireRateLimiting("auth");

// =====================================================================
// CONTACTS & FRIEND REQUESTS ENDPOINTS
// =====================================================================

app.MapGet("/friends", (ClaimsPrincipal user, ServerDatabase db) =>
{
    string myName = user.Identity?.Name ?? "";
    int? uid = db.GetUserId(myName);
    if (uid is null)
        return Results.Unauthorized();

    return Results.Ok(db.GetFriends(uid.Value));
}).RequireAuthorization();

app.MapGet("/friends/overview", (ClaimsPrincipal user, ServerDatabase db) =>
{
    string myName = user.Identity?.Name ?? "";
    int? uid = db.GetUserId(myName);
    if (uid is null)
        return Results.Unauthorized();

    var overview = new FriendsOverviewDto(
        db.GetFriends(uid.Value),
        db.GetIncomingFriendRequests(uid.Value),
        db.GetOutgoingFriendRequests(uid.Value));
    return Results.Ok(overview);
}).RequireAuthorization();

app.MapPost("/friends/add", async (
    [FromBody] string targetUsername,
    ClaimsPrincipal user,
    ServerDatabase db,
    RabbitMqService mq) =>
{
    string myName = user.Identity?.Name ?? "";
    string cleanTarget = targetUsername.Trim();
    if (string.Equals(myName, cleanTarget, StringComparison.OrdinalIgnoreCase))
        return Results.BadRequest("Нельзя добавить самого себя в контакты.");

    int? myId = db.GetUserId(myName);
    int? theirId = db.GetUserId(cleanTarget);

    if (myId is null || theirId is null)
        return Results.NotFound("Пользователь не найден.");

    string status = db.SendFriendRequest(myId.Value, theirId.Value);

    if (status == "sent")
    {
        var envelope = new { Type = "FriendRequestReceived", From = myName };
        await mq.PublishAsync(cleanTarget, JsonSerializer.Serialize(envelope));
    }
    else if (status == "accepted_mutual")
    {
        var envelope = new { Type = "FriendRequestResponded", From = myName, Accepted = true };
        await mq.PublishAsync(cleanTarget, JsonSerializer.Serialize(envelope));
    }

    return Results.Ok(new { Status = status });
}).RequireAuthorization();

app.MapPost("/friends/respond", async (
    FriendRespondRequest req,
    ClaimsPrincipal user,
    ServerDatabase db,
    RabbitMqService mq) =>
{
    string myName = user.Identity?.Name ?? "";
    int? myId = db.GetUserId(myName);
    int? reqId = db.GetUserId(req.RequesterUsername.Trim());

    if (myId is null || reqId is null)
        return Results.NotFound("Пользователь не найден.");

    bool ok = db.RespondFriendRequest(myId.Value, reqId.Value, req.Accept);
    if (!ok)
        return Results.NotFound("Заявка в контакты не найдена.");

    var envelope = new { Type = "FriendRequestResponded", From = myName, Accepted = req.Accept };
    await mq.PublishAsync(req.RequesterUsername.Trim(), JsonSerializer.Serialize(envelope));

    return Results.Ok();
}).RequireAuthorization();

app.MapDelete("/friends/{username}", async (
    string username,
    ClaimsPrincipal user,
    ServerDatabase db,
    RabbitMqService mq) =>
{
    string myName = user.Identity?.Name ?? "";
    int? myId = db.GetUserId(myName);
    int? targetId = db.GetUserId(username.Trim());

    if (myId is null || targetId is null)
        return Results.NotFound("Пользователь не найден.");

    bool removed = db.RemoveFriend(myId.Value, targetId.Value);
    if (removed)
    {
        var envelope = new { Type = "FriendRemoved", From = myName };
        await mq.PublishAsync(username.Trim(), JsonSerializer.Serialize(envelope));
    }

    return Results.Ok(new { Removed = removed });
}).RequireAuthorization();

// =====================================================================
// SECRET CHAT ROOMS ENDPOINTS
// =====================================================================

app.MapGet("/chats", (ClaimsPrincipal user, ServerDatabase db) =>
{
    string myName = user.Identity?.Name ?? "";
    int? myId = db.GetUserId(myName);
    if (myId is null)
        return Results.Unauthorized();

    return Results.Ok(db.GetActiveChatRooms(myId.Value));
}).RequireAuthorization();

app.MapPost("/chats/create", async (
    CreateChatRoomRequest req,
    ClaimsPrincipal user,
    ServerDatabase db,
    RabbitMqService mq) =>
{
    string myName = user.Identity?.Name ?? "";
    int? myId = db.GetUserId(myName);
    int? peerId = db.GetUserId(req.PeerUsername.Trim());

    if (myId is null || peerId is null)
        return Results.NotFound("Собеседник не найден.");

    if (myId == peerId)
        return Results.BadRequest("Нельзя создать секретный чат с самим собой.");

    if (!Enum.IsDefined(req.Algorithm) || !Enum.IsDefined(req.Mode) || !Enum.IsDefined(req.Padding))
        return Results.BadRequest("Указаны недопустимые параметры шифрования.");

    if (!db.AreFriends(myId.Value, peerId.Value))
        return Results.Json(new { error = "Секретный чат можно создать только с подтверждённым контактом." }, statusCode: 403);

    string canonicalPeer = db.GetUsername(peerId.Value) ?? req.PeerUsername.Trim();
    var room = db.CreateOrUpdateChatRoom(
        myId.Value,
        peerId.Value,
        myName,
        canonicalPeer,
        req.Algorithm,
        req.Mode,
        req.Padding);

    var envelope = new
    {
        Type = "ChatRoomCreated",
        From = myName,
        RoomId = room.RoomId,
        Algorithm = (int)room.Algorithm,
        Mode = (int)room.Mode,
        Padding = (int)room.Padding
    };
    await mq.PublishAsync(canonicalPeer, JsonSerializer.Serialize(envelope));

    return Results.Ok(room);
}).RequireAuthorization();

app.MapPost("/chats/join", async (
    ChatRoomActionRequest req,
    ClaimsPrincipal user,
    ServerDatabase db,
    RabbitMqService mq) =>
{
    string myName = user.Identity?.Name ?? "";
    int? myId = db.GetUserId(myName);
    if (myId is null)
        return Results.Unauthorized();

    var (room, peerName) = db.SetChatConnection(req.RoomId, myId.Value, true);
    if (room is null || peerName is null)
        return Results.NotFound("Секретный чат не найден или закрыт.");

    var envelope = new { Type = "ChatRoomJoined", From = myName, RoomId = req.RoomId };
    await mq.PublishAsync(peerName, JsonSerializer.Serialize(envelope));

    return Results.Ok(room);
}).RequireAuthorization();

app.MapPost("/chats/leave", async (
    ChatRoomActionRequest req,
    ClaimsPrincipal user,
    ServerDatabase db,
    RabbitMqService mq) =>
{
    string myName = user.Identity?.Name ?? "";
    int? myId = db.GetUserId(myName);
    if (myId is null)
        return Results.Unauthorized();

    var (room, peerName) = db.SetChatConnection(req.RoomId, myId.Value, false);
    if (room is null || peerName is null)
        return Results.NotFound("Секретный чат не найден или закрыт.");

    var envelope = new { Type = "ChatRoomLeft", From = myName, RoomId = req.RoomId };
    await mq.PublishAsync(peerName, JsonSerializer.Serialize(envelope));

    return Results.Ok(room);
}).RequireAuthorization();

app.MapPost("/chats/close", async (
    ChatRoomActionRequest req,
    ClaimsPrincipal user,
    ServerDatabase db,
    RabbitMqService mq) =>
{
    string myName = user.Identity?.Name ?? "";
    int? myId = db.GetUserId(myName);
    if (myId is null)
        return Results.Unauthorized();

    string? peerName = db.CloseChatRoom(req.RoomId, myId.Value);
    if (peerName is null)
        return Results.NotFound("Секретный чат не найден или уже закрыт.");

    var envelope = new { Type = "ChatRoomClosed", From = myName, RoomId = req.RoomId };
    await mq.PublishAsync(peerName, JsonSerializer.Serialize(envelope));

    return Results.Ok();
}).RequireAuthorization();

// =====================================================================
// DIFFIE-HELLMAN KEY EXCHANGE ENDPOINTS
// =====================================================================

app.MapPost("/dh/init", async (
    DhInitRequest req,
    ClaimsPrincipal user,
    ServerDatabase db,
    RabbitMqService mq,
    DhSessionStore store) =>
{
    string from = user.Identity?.Name ?? "";
    int? fromId = db.GetUserId(from);
    int? toId = db.GetUserId(req.TargetUsername?.Trim() ?? "");
    if (fromId is null)
        return Results.Unauthorized();
    if (toId is null)
        return Results.NotFound("Целевой пользователь не найден.");

    if (string.IsNullOrWhiteSpace(req.RoomId))
        return Results.BadRequest("Требуется идентификатор комнаты секретного чата (RoomId).");

    if (!Enum.IsDefined(req.Algorithm) || !Enum.IsDefined(req.Mode) || !Enum.IsDefined(req.Padding))
        return Results.BadRequest("Указаны недопустимые параметры шифрования для DH-обмена.");

    if (!db.AreFriends(fromId.Value, toId.Value))
        return Results.Json(new { error = "Обмен ключами доступен только между подтверждёнными контактами." }, statusCode: 403);

    var access = db.CheckRoomAccess(req.RoomId, fromId.Value, toId.Value);
    if (!access.Exists)
        return Results.NotFound("Комната секретного чата не найдена.");
    if (access.IsClosed)
        return Results.Conflict("Секретный чат закрыт.");
    if (!access.IsMember)
        return Results.Forbid();
    if (req.Algorithm != access.Algorithm || req.Mode != access.Mode || req.Padding != access.Padding)
    {
        return Results.Conflict(
            $"Параметры DH-инициализации ({req.Algorithm}/{req.Mode}/{req.Padding}) не соответствуют политике комнаты ({access.Algorithm}/{access.Mode}/{access.Padding}).");
    }

    string canonicalFrom = db.GetUsername(fromId.Value) ?? from;
    string canonicalTarget = db.GetUsername(toId.Value) ?? req.TargetUsername!.Trim();
    var boundReq = req with { TargetUsername = canonicalTarget, RoomId = req.RoomId.Trim() };

    store.StorePending(canonicalFrom, canonicalTarget, boundReq);

    var envelope = new { Type = "DhInit", From = canonicalFrom, Data = boundReq };
    try
    {
        await mq.PublishAsync(canonicalTarget, JsonSerializer.Serialize(envelope));
    }
    catch (InvalidOperationException ex)
    {
        store.TryTakePending(canonicalFrom, canonicalTarget, boundReq.RoomId);
        return Results.Json(new { error = ex.Message }, statusCode: StatusCodes.Status429TooManyRequests);
    }
    catch
    {
        store.TryTakePending(canonicalFrom, canonicalTarget, boundReq.RoomId);
        throw;
    }
    return Results.Accepted();
}).RequireAuthorization().RequireRateLimiting("dh");

app.MapPost("/dh/respond", async (
    DhResponseMessage resp,
    ClaimsPrincipal user,
    ServerDatabase db,
    RabbitMqService mq,
    DhSessionStore store) =>
{
    string from = user.Identity?.Name ?? "";
    int? fromId = db.GetUserId(from);
    int? toId = db.GetUserId(resp.FromUsername?.Trim() ?? "");
    if (fromId is null)
        return Results.Unauthorized();
    if (toId is null)
        return Results.NotFound("Получатель не найден.");

    if (string.IsNullOrWhiteSpace(resp.RoomId))
        return Results.BadRequest("Требуется идентификатор комнаты секретного чата (RoomId).");

    if (!db.AreFriends(fromId.Value, toId.Value))
        return Results.Json(new { error = "Обмен ключами доступен только между подтверждёнными контактами." }, statusCode: 403);

    var access = db.CheckRoomAccess(resp.RoomId, fromId.Value, toId.Value);
    if (!access.Exists)
        return Results.NotFound("Комната секретного чата не найдена.");
    if (access.IsClosed)
        return Results.Conflict("Секретный чат закрыт.");
    if (!access.IsMember)
        return Results.Forbid();

    string canonicalResponder = db.GetUsername(fromId.Value) ?? from;
    string canonicalInitiator = db.GetUsername(toId.Value) ?? resp.FromUsername!.Trim();

    var pendingEntry = store.TryTakePending(canonicalInitiator, canonicalResponder, resp.RoomId);
    if (pendingEntry is null)
        return Results.Conflict("Ожидающий DH-запрос для данной комнаты не найден, просрочен или уже использован.");

    if (pendingEntry.Init.Algorithm != access.Algorithm ||
        pendingEntry.Init.Mode != access.Mode ||
        pendingEntry.Init.Padding != access.Padding)
    {
        return Results.Conflict(
            $"Ожидающий DH-запрос ({pendingEntry.Init.Algorithm}/{pendingEntry.Init.Mode}/{pendingEntry.Init.Padding}) устарел относительно политики комнаты ({access.Algorithm}/{access.Mode}/{access.Padding}).");
    }

    var boundResp = resp with { FromUsername = canonicalInitiator, RoomId = pendingEntry.Init.RoomId };
    var envelope = new { Type = "DhResponse", From = canonicalResponder, Data = boundResp };
    try
    {
        await mq.PublishAsync(canonicalInitiator, JsonSerializer.Serialize(envelope));
    }
    catch (InvalidOperationException ex)
    {
        store.RestorePending(canonicalInitiator, canonicalResponder, pendingEntry);
        return Results.Json(new { error = ex.Message }, statusCode: StatusCodes.Status429TooManyRequests);
    }
    catch
    {
        store.RestorePending(canonicalInitiator, canonicalResponder, pendingEntry);
        throw;
    }
    return Results.Accepted();
}).RequireAuthorization().RequireRateLimiting("dh");

// =====================================================================
// MESSAGING ENDPOINTS (Zero Retention via RabbitMQ + Manual Client ACK)
// =====================================================================

app.MapPost("/messages/send", async (
    EncryptedPayloadMessage msg,
    ClaimsPrincipal user,
    ServerDatabase db,
    RabbitMqService mq,
    IConfiguration cfg) =>
{
    string caller = user.Identity?.Name ?? "";
    if (!string.Equals(caller, msg.FromUsername, StringComparison.OrdinalIgnoreCase))
        return Results.Forbid();

    if (string.IsNullOrWhiteSpace(msg.RoomId))
        return Results.BadRequest("Требуется идентификатор комнаты секретного чата (RoomId).");

    if (string.IsNullOrWhiteSpace(msg.HmacBase64))
        return Results.BadRequest("Требуется обязательная имитовставка (HmacBase64).");

    if (!Enum.IsDefined(msg.Algorithm) || !Enum.IsDefined(msg.Mode) ||
        !Enum.IsDefined(msg.Padding) || !Enum.IsDefined(msg.ContentType))
    {
        return Results.BadRequest("Указаны недопустимые криптографические параметры или тип содержимого.");
    }

    int maxPayloadBytes = cfg.GetValue("Limits:MaxMessagePayloadBytes", 524_288);
    byte[] payloadBytes;
    try
    {
        payloadBytes = Convert.FromBase64String(msg.PayloadBase64 ?? "");
    }
    catch (FormatException)
    {
        return Results.BadRequest("Некорректный формат Base64 в PayloadBase64.");
    }

    if (payloadBytes.Length > maxPayloadBytes)
        return Results.BadRequest($"Размер одного сообщения/фрагмента превышает серверный лимит ({maxPayloadBytes} байт).");

    int? senderId = db.GetUserId(caller);
    int? receiverId = db.GetUserId(msg.ToUsername?.Trim() ?? "");
    if (senderId is null)
        return Results.Unauthorized();
    if (receiverId is null)
        return Results.NotFound("Получатель не найден.");

    if (!db.AreFriends(senderId.Value, receiverId.Value))
        return Results.Json(new { error = "Отправка сообщений разрешена только подтверждённым контактам." }, statusCode: 403);

    var access = db.CheckRoomAccess(msg.RoomId, senderId.Value, receiverId.Value);
    if (!access.Exists)
        return Results.NotFound("Комната секретного чата не найдена.");
    if (access.IsClosed)
        return Results.Conflict("Секретный чат уже закрыт.");
    if (!access.IsMember)
        return Results.Forbid();
    if (!access.SenderConnected)
        return Results.Json(new { error = "Отправитель не подключён к комнате секретного чата." }, statusCode: 403);
    if (msg.Algorithm != access.Algorithm || msg.Mode != access.Mode || msg.Padding != access.Padding)
    {
        return Results.Conflict(
            $"Криптопараметры сообщения ({msg.Algorithm}/{msg.Mode}/{msg.Padding}) не соответствуют политике комнаты ({access.Algorithm}/{access.Mode}/{access.Padding}).");
    }

    string canonicalReceiver = db.GetUsername(receiverId.Value) ?? msg.ToUsername!.Trim();
    var envelope = new { Type = "Message", Data = msg };
    try
    {
        await mq.PublishAsync(canonicalReceiver, JsonSerializer.Serialize(envelope));
    }
    catch (InvalidOperationException ex)
    {
        return Results.Json(new { error = ex.Message }, statusCode: StatusCodes.Status429TooManyRequests);
    }
    return Results.Accepted();
}).RequireAuthorization().RequireRateLimiting("send");

app.MapGet("/messages/poll", async (ClaimsPrincipal user, RabbitMqService mq, HttpResponse response, CancellationToken ct) =>
{
    string username = user.Identity?.Name ?? "";
    var result = await mq.TryDequeueAsync(username, ct);
    if (result is null || string.IsNullOrWhiteSpace(result.EnvelopeJson))
        return Results.NoContent();

    if (!string.IsNullOrWhiteSpace(result.DeliveryId))
        response.Headers["X-Delivery-Id"] = result.DeliveryId;
    response.Headers["X-Broker-Mode"] = result.IsDegradedInMemory ? "degraded-in-memory" : "rabbitmq";

    return Results.Text(result.EnvelopeJson, "application/json");
}).RequireAuthorization();

app.MapPost("/messages/ack", async (
    DeliveryAckRequest req,
    ClaimsPrincipal user,
    RabbitMqService mq,
    CancellationToken ct) =>
{
    string username = user.Identity?.Name ?? "";
    bool ok = await mq.AckAsync(username, req.DeliveryId, req.Requeue, ct);
    return ok ? Results.Ok() : Results.NotFound("DeliveryId не найден или уже подтверждён.");
}).RequireAuthorization();

app.Lifetime.ApplicationStarted.Register(() =>
{
    string rawUrl = (app.Configuration["Server:Url"] ?? "https://0.0.0.0:5051")
        .Replace("://*:", "://0.0.0.0:")
        .Replace("://+:", "://0.0.0.0:");
    var uri = new Uri(rawUrl);
    int port = uri.Port > 0 ? uri.Port : (uri.Scheme == "https" ? 5051 : 5050);
    var tls = app.Services.GetRequiredService<LanTlsCertificateProvider>();
    int discPort = app.Configuration.GetValue("Server:DiscoveryPort", LanDiscoveryService.DefaultDiscoveryPort);

    Console.ForegroundColor = ConsoleColor.Cyan;
    Console.WriteLine("======================================================================");
    Console.WriteLine($"[Network] Сервер CryptoMessenger запущен (хост: {Environment.MachineName})");
    Console.WriteLine($"  • Локально:   {uri.Scheme}://localhost:{port}");
    foreach (var ip in tls.LanIpv4Addresses)
        Console.WriteLine($"  • В локальной сети (LAN): {uri.Scheme}://{ip}:{port}");
    Console.WriteLine($"  • UDP-автообнаружение: порт {discPort}");
    Console.WriteLine($"[Security] Отпечаток TLS (SHA-256): {tls.FormattedFingerprint}");
    Console.WriteLine("======================================================================");
    Console.ResetColor();
});

app.Run();

public partial class Program { }

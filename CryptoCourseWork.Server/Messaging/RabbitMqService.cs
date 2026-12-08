using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using CryptoCourseWork.Contracts.Messaging;
using RabbitMQ.Client;

namespace CryptoCourseWork.Server.Messaging;

public sealed class RabbitMqService : IDisposable
{
    private sealed record InFlightDelivery(
        string DeliveryId,
        string Username,
        string MessageJson,
        string MessageKey,
        ulong? DeliveryTag,
        IModel? Channel,
        DateTimeOffset LeasedAtUtc,
        bool IsBroker);

    private readonly ConnectionFactory _factory;
    private readonly SemaphoreSlim _lock = new(1, 1);
    private readonly TimeSpan _reconnectCooldown = TimeSpan.FromSeconds(5);
    private readonly TimeSpan _ackTimeout;
    private readonly int _maxDeliveryAttempts;
    private readonly int _maxQueueDepthPerUser;
    private const int DlqMessageTtlMs = 60_000;

    private IConnection? _connection;
    private IModel? _publishChannel;
    private readonly ConcurrentDictionary<string, IModel> _consumerChannels = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, InFlightDelivery> _inFlight = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, int> _deliveryAttempts = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, ConcurrentQueue<string>> _memoryQueues = new(StringComparer.OrdinalIgnoreCase);

    private DateTimeOffset _nextReconnectUtc = DateTimeOffset.MinValue;
    private bool _isBrokerConnected;
    private bool _loggedUnavailable;

    public bool IsDegradedMode => !_isBrokerConnected;

    public async Task<bool> ProbeBrokerConnectedAsync(CancellationToken ct = default)
    {
        await _lock.WaitAsync(ct);
        try
        {
            return TryGetConnection() is { IsOpen: true };
        }
        finally
        {
            _lock.Release();
        }
    }

    public RabbitMqService(
        string hostName = "localhost",
        string? userName = null,
        string? password = null,
        int port = 5672,
        TimeSpan? ackTimeout = null,
        int maxDeliveryAttempts = 5,
        int maxQueueDepthPerUser = 2000)
    {
        _ackTimeout = ackTimeout ?? TimeSpan.FromSeconds(15);
        _maxDeliveryAttempts = Math.Max(1, maxDeliveryAttempts);
        _maxQueueDepthPerUser = Math.Max(1, maxQueueDepthPerUser);

        _factory = new ConnectionFactory
        {
            HostName = string.IsNullOrWhiteSpace(hostName) ? "localhost" : hostName,
            Port = port,
            RequestedConnectionTimeout = TimeSpan.FromSeconds(2),
            AutomaticRecoveryEnabled = true
        };

        if (!string.IsNullOrWhiteSpace(userName))
            _factory.UserName = userName;
        if (!string.IsNullOrWhiteSpace(password))
            _factory.Password = password;
    }

    private IConnection? TryGetConnection()
    {
        if (_connection is not null && _connection.IsOpen)
        {
            _isBrokerConnected = true;
            return _connection;
        }

        if (DateTimeOffset.UtcNow < _nextReconnectUtc)
        {
            _isBrokerConnected = false;
            return null;
        }

        try
        {
            DisposeChannels();
            _connection?.Dispose();
            _connection = _factory.CreateConnection();
            _isBrokerConnected = true;
            _loggedUnavailable = false;
            Console.ForegroundColor = ConsoleColor.Green;
            Console.WriteLine($"[RabbitMQ] Подключено к брокеру {_factory.HostName}:{_factory.Port}");
            Console.ResetColor();
            return _connection;
        }
        catch (Exception ex)
        {
            _isBrokerConnected = false;
            _nextReconnectUtc = DateTimeOffset.UtcNow.Add(_reconnectCooldown);
            if (!_loggedUnavailable)
            {
                _loggedUnavailable = true;
                Console.ForegroundColor = ConsoleColor.Yellow;
                Console.WriteLine($"[RabbitMQ] Брокер недоступен ({ex.Message}). Активен резервный режим DEGRADED In-Memory (без гарантии персистентности). Повторная попытка через {_reconnectCooldown.TotalSeconds:0} с.");
                Console.ResetColor();
            }
            return null;
        }
    }

    private void DisposeChannels()
    {
        try { _publishChannel?.Dispose(); } catch { /* closing broken channel */ }
        _publishChannel = null;

        foreach (var ch in _consumerChannels.Values)
        {
            try { ch.Dispose(); } catch { /* closing broken channel */ }
        }
        _consumerChannels.Clear();
    }

    private static string QueueName(string username) => $"chat.{username.Trim().ToLowerInvariant()}";
    private static string DlqName(string username) => $"chat.{username.Trim().ToLowerInvariant()}.dlq";

    private IModel GetOrCreateUserChannel(IConnection conn, string username)
    {
        string normalizedUser = username.Trim().ToLowerInvariant();
        if (_consumerChannels.TryGetValue(normalizedUser, out var existing) && existing.IsOpen)
            return existing;

        var ch = conn.CreateModel();
        ch.ConfirmSelect();
        ch.QueueDeclare(queue: QueueName(normalizedUser), durable: true, exclusive: false, autoDelete: false);
        _consumerChannels[normalizedUser] = ch;
        return ch;
    }

    public async Task PublishAsync(string toUsername, string messageJson, CancellationToken ct = default)
    {
        string normalizedUser = toUsername.Trim().ToLowerInvariant();
        await _lock.WaitAsync(ct);
        try
        {
            var conn = TryGetConnection();
            if (conn is not null && conn.IsOpen)
            {
                try
                {
                    if (_publishChannel is null || !_publishChannel.IsOpen)
                    {
                        _publishChannel?.Dispose();
                        _publishChannel = conn.CreateModel();
                        _publishChannel.ConfirmSelect();
                    }

                    string queue = QueueName(normalizedUser);
                    var queueOk = _publishChannel.QueueDeclare(queue: queue, durable: true, exclusive: false, autoDelete: false);
                    if (queueOk.MessageCount >= _maxQueueDepthPerUser)
                    {
                        throw new InvalidOperationException($"Очередь сообщений пользователя «{toUsername}» переполнена (лимит {_maxQueueDepthPerUser}).");
                    }

                    byte[] body = Encoding.UTF8.GetBytes(messageJson);
                    var props = _publishChannel.CreateBasicProperties();
                    props.Persistent = true;
                    props.DeliveryMode = 2;
                    props.MessageId = Guid.NewGuid().ToString("N");

                    _publishChannel.BasicPublish(exchange: "", routingKey: queue, basicProperties: props, body: body);
                    _publishChannel.WaitForConfirmsOrDie(TimeSpan.FromSeconds(5));
                    return;
                }
                catch (InvalidOperationException)
                {
                    throw;
                }
                catch (Exception ex)
                {
                    Console.ForegroundColor = ConsoleColor.Yellow;
                    Console.WriteLine($"[RabbitMQ Publish Error]: {ex.Message}. Переход в Degraded-режим.");
                    Console.ResetColor();
                    _isBrokerConnected = false;
                    _nextReconnectUtc = DateTimeOffset.UtcNow.Add(_reconnectCooldown);
                    DisposeChannels();
                }
            }

            // Резервный режим Degraded In-Memory (без гарантий персистентного брокера)
            var memQueue = _memoryQueues.GetOrAdd(normalizedUser, _ => new ConcurrentQueue<string>());
            if (memQueue.Count >= _maxQueueDepthPerUser)
            {
                throw new InvalidOperationException($"Очередь сообщений пользователя «{toUsername}» переполнена (лимит {_maxQueueDepthPerUser}).");
            }
            memQueue.Enqueue(messageJson);
        }
        finally
        {
            _lock.Release();
        }
    }

    public async Task<PollDeliveryResult?> TryDequeueAsync(string forUsername, CancellationToken ct = default)
    {
        string normalizedUser = forUsername.Trim().ToLowerInvariant();
        await _lock.WaitAsync(ct);
        try
        {
            ReclaimExpiredInFlightLocked();

            var conn = TryGetConnection();
            if (conn is not null && conn.IsOpen)
            {
                try
                {
                    var channel = GetOrCreateUserChannel(conn, normalizedUser);
                    string queue = QueueName(normalizedUser);
                    var result = channel.BasicGet(queue, autoAck: false);
                    if (result is not null)
                    {
                        string json = Encoding.UTF8.GetString(result.Body.Span);
                        string msgKey = !string.IsNullOrWhiteSpace(result.BasicProperties?.MessageId)
                            ? result.BasicProperties.MessageId
                            : $"{normalizedUser}:{Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(result.Body.Span))[..16]}";

                        int attempt = _deliveryAttempts.AddOrUpdate(msgKey, 1, (_, prev) => prev + 1);
                        if (attempt > _maxDeliveryAttempts)
                        {
                            MoveToDlqLocked(channel, normalizedUser, result.Body.ToArray(), result.DeliveryTag, msgKey);
                            return null;
                        }

                        string deliveryId = Guid.NewGuid().ToString("N");
                        _inFlight[deliveryId] = new InFlightDelivery(
                            deliveryId,
                            normalizedUser,
                            json,
                            msgKey,
                            result.DeliveryTag,
                            channel,
                            DateTimeOffset.UtcNow,
                            IsBroker: true);

                        return new PollDeliveryResult(deliveryId, json, IsDegradedInMemory: false);
                    }
                }
                catch (Exception ex)
                {
                    Console.ForegroundColor = ConsoleColor.Yellow;
                    Console.WriteLine($"[RabbitMQ Poll Error]: {ex.Message}");
                    Console.ResetColor();
                    _isBrokerConnected = false;
                    _nextReconnectUtc = DateTimeOffset.UtcNow.Add(_reconnectCooldown);
                    DisposeChannels();
                }
            }

            if (_memoryQueues.TryGetValue(normalizedUser, out var memQueue) && memQueue.TryDequeue(out string? item))
            {
                string msgKey = $"mem:{normalizedUser}:{Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(Encoding.UTF8.GetBytes(item)))[..16]}";
                int attempt = _deliveryAttempts.AddOrUpdate(msgKey, 1, (_, prev) => prev + 1);
                if (attempt > _maxDeliveryAttempts)
                {
                    _deliveryAttempts.TryRemove(msgKey, out _);
                    return null;
                }

                string deliveryId = Guid.NewGuid().ToString("N");
                _inFlight[deliveryId] = new InFlightDelivery(
                    deliveryId,
                    normalizedUser,
                    item,
                    msgKey,
                    null,
                    null,
                    DateTimeOffset.UtcNow,
                    IsBroker: false);

                return new PollDeliveryResult(deliveryId, item, IsDegradedInMemory: true);
            }

            return null;
        }
        finally
        {
            _lock.Release();
        }
    }

    public async Task<bool> AckAsync(string username, string deliveryId, bool requeue = false, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(deliveryId))
            return false;

        await _lock.WaitAsync(ct);
        try
        {
            if (!_inFlight.TryGetValue(deliveryId, out var delivery))
                return false;

            if (!string.Equals(delivery.Username, username, StringComparison.OrdinalIgnoreCase))
                return false;

            _inFlight.TryRemove(deliveryId, out _);
            FinishDeliveryLocked(delivery, requeue);
            return true;
        }
        finally
        {
            _lock.Release();
        }
    }

    private void ReclaimExpiredInFlightLocked()
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        List<InFlightDelivery>? expired = null;

        foreach (var kv in _inFlight)
        {
            if (now - kv.Value.LeasedAtUtc >= _ackTimeout)
            {
                expired ??= new List<InFlightDelivery>();
                expired.Add(kv.Value);
            }
        }

        if (expired is null)
            return;

        foreach (var item in expired)
        {
            if (_inFlight.TryRemove(item.DeliveryId, out _))
            {
                FinishDeliveryLocked(item, requeue: true);
            }
        }
    }

    private void FinishDeliveryLocked(InFlightDelivery delivery, bool requeue)
    {
        if (!requeue)
        {
            _deliveryAttempts.TryRemove(delivery.MessageKey, out _);
            if (delivery.IsBroker && delivery.Channel is { IsOpen: true } && delivery.DeliveryTag.HasValue)
            {
                delivery.Channel.BasicAck(delivery.DeliveryTag.Value, multiple: false);
            }
            return;
        }

        int currentAttempts = _deliveryAttempts.GetValueOrDefault(delivery.MessageKey, 1);
        if (currentAttempts >= _maxDeliveryAttempts)
        {
            if (delivery.IsBroker && delivery.Channel is { IsOpen: true } && delivery.DeliveryTag.HasValue)
            {
                try
                {
                    MoveToDlqLocked(delivery.Channel, delivery.Username, Encoding.UTF8.GetBytes(delivery.MessageJson), delivery.DeliveryTag.Value, delivery.MessageKey);
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"[RabbitMQ DLQ Error]: {ex.Message}");
                    try
                    {
                        if (delivery.Channel.IsOpen)
                            delivery.Channel.BasicNack(delivery.DeliveryTag.Value, multiple: false, requeue: true);
                    }
                    catch { }
                }
            }
            else
            {
                _deliveryAttempts.TryRemove(delivery.MessageKey, out _);
            }
            return;
        }

        if (delivery.IsBroker && delivery.Channel is { IsOpen: true } && delivery.DeliveryTag.HasValue)
        {
            delivery.Channel.BasicNack(delivery.DeliveryTag.Value, multiple: false, requeue: true);
        }
        else if (!delivery.IsBroker)
        {
            var memQueue = _memoryQueues.GetOrAdd(delivery.Username, _ => new ConcurrentQueue<string>());
            memQueue.Enqueue(delivery.MessageJson);
        }
    }

    private void MoveToDlqLocked(IModel channel, string username, byte[] body, ulong deliveryTag, string msgKey)
    {
        string dlq = DlqName(username);
        // Zero-Retention: ограничиваем жизнь poison-сообщений в DLQ коротким TTL (60 с),
        // чтобы недоставленные шифротексты не накапливались в брокере бессрочно.
        var dlqArgs = new Dictionary<string, object> { ["x-message-ttl"] = DlqMessageTtlMs };
        try
        {
            channel.QueueDeclare(queue: dlq, durable: true, exclusive: false, autoDelete: false, arguments: dlqArgs);
        }
        catch
        {
            // Если старая очередь DLQ была создана ранее без x-message-ttl - используем per-message Expiration ниже
        }
        var props = channel.CreateBasicProperties();
        props.Persistent = true;
        props.DeliveryMode = 2;
        props.Expiration = DlqMessageTtlMs.ToString();
        channel.BasicPublish(exchange: "", routingKey: dlq, basicProperties: props, body: body);
        channel.WaitForConfirmsOrDie(TimeSpan.FromSeconds(5));
        channel.BasicAck(deliveryTag, multiple: false);
        _deliveryAttempts.TryRemove(msgKey, out _);
        Console.WriteLine($"[RabbitMQ] Сообщение {msgKey} для {username} перемещено в DLQ ({dlq}, TTL {DlqMessageTtlMs / 1000} с) после превышения лимита попыток.");
    }

    public void Dispose()
    {
        DisposeChannels();
        _connection?.Dispose();
        _lock.Dispose();
    }
}

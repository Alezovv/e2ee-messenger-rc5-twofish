using System;
using CryptoCourseWork.Contracts.Enums;

namespace CryptoCourseWork.Contracts.Messaging;

public sealed record CreateChatRoomRequest(
    string PeerUsername,
    AlgorithmType Algorithm,
    CipherModeDto Mode,
    PaddingModeDto Padding
);

public sealed record ChatRoomActionRequest(string RoomId);

public sealed record DeliveryAckRequest(string DeliveryId, bool Requeue = false);

public sealed record PollDeliveryResult(
    string? DeliveryId,
    string? EnvelopeJson,
    bool IsDegradedInMemory = false
);

public sealed record ChatRoomDto(
    string RoomId,
    string PeerUsername,
    string CreatorUsername,
    AlgorithmType Algorithm,
    CipherModeDto Mode,
    PaddingModeDto Padding,
    bool IsConnected,
    bool PeerConnected,
    bool IsActive,
    string CreatedAt
);

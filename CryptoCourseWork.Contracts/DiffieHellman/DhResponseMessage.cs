namespace CryptoCourseWork.Contracts.DiffieHellman;

public sealed record DhResponseMessage(
    string FromUsername,
    string PublicKeyHex,
    string? RoomId = null
);

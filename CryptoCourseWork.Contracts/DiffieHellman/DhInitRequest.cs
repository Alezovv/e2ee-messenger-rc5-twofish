namespace CryptoCourseWork.Contracts.DiffieHellman;

using CryptoCourseWork.Contracts.Enums;

public sealed record DhInitRequest(
    string TargetUsername,
    string PublicKeyHex,
    AlgorithmType Algorithm,
    CipherModeDto Mode,
    PaddingModeDto Padding,
    string? RoomId = null
);

namespace CryptoCourseWork.Contracts.Auth;

public sealed record AuthResponse(bool Success, string? Token, string? Error);

namespace CryptoCourseWork.Contracts.Messaging;

using CryptoCourseWork.Contracts.Enums;

public enum MessageContentType
{
    Text,
    Image,
    File,
    ClearHistory,
    ReadReceipt,
    TransferAbort
}

public sealed record EncryptedPayloadMessage(
    string FromUsername,
    string ToUsername,
    AlgorithmType Algorithm,
    CipherModeDto Mode,
    PaddingModeDto Padding,
    string IvBase64,
    string PayloadBase64,
    MessageContentType ContentType,
    string? FileName,
    string? HmacBase64 = null,
    string? EncryptedCaptionBase64 = null,
    string? TransferId = null,
    int ChunkIndex = 0,
    int TotalChunks = 1,
    string? RoomId = null,
    string? CaptionIvBase64 = null,
    int? OriginalLength = null
);

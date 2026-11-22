using System.Collections.Generic;

namespace CryptoCourseWork.Contracts.Friends;

public sealed record AddFriendRequest(string TargetUsername);

public sealed record FriendRespondRequest(string RequesterUsername, bool Accept);

public sealed record FriendDto(string Username, bool Online);

public sealed record FriendRequestDto(string FromUsername, string CreatedAt);

public sealed record FriendsOverviewDto(
    IReadOnlyList<string> Friends,
    IReadOnlyList<FriendRequestDto> IncomingRequests,
    IReadOnlyList<string> OutgoingRequests
);

using System;
using System.Collections.Generic;
using CommunityToolkit.Mvvm.ComponentModel;
using CryptoCourseWork.Contracts.Enums;

namespace CryptoCourseWork.Client.ViewModels;

public sealed partial class NewChatViewModel : ObservableObject
{
    [ObservableProperty]
    private AlgorithmType _algorithm = AlgorithmType.Twofish;

    [ObservableProperty]
    private CipherModeDto _mode = CipherModeDto.CBC;

    [ObservableProperty]
    private PaddingModeDto _padding = PaddingModeDto.Pkcs7;

    public IReadOnlyList<AlgorithmType> Algorithms { get; } = Enum.GetValues<AlgorithmType>();
    public IReadOnlyList<CipherModeDto> Modes { get; } = Enum.GetValues<CipherModeDto>();
    public IReadOnlyList<PaddingModeDto> Paddings { get; } = Enum.GetValues<PaddingModeDto>();
}

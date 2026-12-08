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

    public string? ModeWarning => Mode switch
    {
        CipherModeDto.ECB => "ECB не скрывает повторяющиеся блоки — оставлен для демонстрации, для обычной переписки выберите CBC/CTR/CFB/OFB.",
        CipherModeDto.RandomDelta => "RandomDelta — экспериментальный режим; для стандартной защиты рекомендуется CBC или CTR.",
        _ => null
    };

    public bool HasModeWarning => ModeWarning is not null;

    partial void OnModeChanged(CipherModeDto value)
    {
        OnPropertyChanged(nameof(ModeWarning));
        OnPropertyChanged(nameof(HasModeWarning));
    }
}

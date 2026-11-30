using System;
using System.Globalization;
using Avalonia;
using Avalonia.Data.Converters;

namespace CryptoCourseWork.Client.Converters;

public sealed class BoolToCornerRadiusConverter : IValueConverter
{
    public static readonly BoolToCornerRadiusConverter Instance = new();

    public object? Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        bool isOutgoing = value is true;
        // Tail at bottom-right for outgoing, tail at bottom-left for incoming
        return isOutgoing 
            ? new CornerRadius(14, 14, 2, 14) 
            : new CornerRadius(14, 14, 14, 2);
    }

    public object? ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        throw new NotSupportedException();
    }
}

using System;
using System.Globalization;
using Avalonia.Data.Converters;
using Avalonia.Layout;

namespace CryptoCourseWork.Client.Converters;

public sealed class BoolToAlignmentConverter : IValueConverter
{
    public static readonly BoolToAlignmentConverter Instance = new();

    public object? Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        bool isOutgoing = value is true;
        return isOutgoing ? HorizontalAlignment.Right : HorizontalAlignment.Left;
    }

    public object? ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        throw new NotSupportedException();
    }
}

using System;
using System.Globalization;
using Avalonia.Data.Converters;
using Avalonia.Media;

namespace CryptoCourseWork.Client.Converters;

public sealed class BoolToBrushConverter : IValueConverter
{
    public static readonly BoolToBrushConverter Instance = new();

    public object? Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        bool isOutgoing = value is true;
        string paramStr = parameter as string ?? "#DCF8C6|#FFFFFF";
        string[] parts = paramStr.Split('|');

        string hex = isOutgoing ? parts[0] : (parts.Length > 1 ? parts[1] : "#FFFFFF");
        return Brush.Parse(hex);
    }

    public object? ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        throw new NotSupportedException();
    }
}

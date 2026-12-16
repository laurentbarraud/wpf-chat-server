/// <file>ContrastForegroundConverter.cs</file>
/// <author>Laurent Barraud</author>
/// <version>1.1.1</version>
/// <date>December 16th 2026</date>


using System;
using System.Globalization;
using System.Windows;
using System.Windows.Data;
using System.Windows.Media;

namespace ChatClient.Converters
{
    /// <summary>
    /// Converts a background color to a contrasting foreground color (black or white) for better readability.
    /// </summary>
    public class ContrastForegroundConverter : IValueConverter
    {
        public object Convert(object value, Type targetType, object parameter, 
            CultureInfo culture)
        {
            Color backgroundColor;

            if (value is SolidColorBrush solidBrush)
            {
                backgroundColor = solidBrush.Color;
            }
            
            else if (value is LinearGradientBrush gradientBrush)
            {
                backgroundColor = gradientBrush.GradientStops
                    .Count > 0 ? gradientBrush.GradientStops
                    [gradientBrush.GradientStops.Count / 2].Color : Colors.Gray;
            }
            
            else
            {
                return Brushes.White;
            }

            double brightness = (0.2126 * backgroundColor.R +
                 0.7152 * backgroundColor.G +
                 0.0722 * backgroundColor.B) / 255.0;

            return brightness < 0.5 ? (Brush)Brushes.White : Brushes.Black;
        }

        public object ConvertBack(object value, Type targetType,
            object parameter, CultureInfo culture)
        {
            throw new NotImplementedException();
        }
    }
}


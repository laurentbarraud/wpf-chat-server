/// <file>ThemeManager.cs</file>
/// <author>Laurent Barraud</author>
/// <version>1.1.1</version>
/// <date>December 16th 2026</date>

using System;
using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Animation;
using ChatClient.MVVM.View;

namespace ChatClient.Helpers
{
    public static class ThemeManager
    {
        /// <summary> URIs (Uniform Resource Identifiers) reference the relative paths for the files.  </summary>
        private static readonly Uri LightThemeUri = new Uri("Themes/LightTheme.xaml", UriKind.Relative);
        private static readonly Uri DarkThemeUri = new Uri("Themes/DarkTheme.xaml", UriKind.Relative);

        /// <summary>
        /// Applies the selected theme and updates window visuals with a smooth fade‑in.
        /// </summary>
        public static void ApplyTheme(bool useDarkTheme)
        {
            // Selects the appropriate theme dictionary
            Uri selectedThemeUri = useDarkTheme ? DarkThemeUri : LightThemeUri;

            // Removes previously loaded theme dictionaries
            var themeDictionariesToRemove = Application.Current.Resources.MergedDictionaries
                .Where(dict => dict.Source != null &&
                               (dict.Source.Equals(LightThemeUri) || dict.Source.Equals(DarkThemeUri)))
                .ToList();

            foreach (var dictionary in themeDictionariesToRemove)
            {
                Application.Current.Resources.MergedDictionaries.Remove(dictionary);
            }

            // Loads the new theme dictionary
            Application.Current.Resources.MergedDictionaries.Add(new ResourceDictionary
            {
                Source = selectedThemeUri
            });

            // Updates ViewModel brushes if required
            if (Application.Current.Resources["MessagesListBackgroundBrush"] is Brush backgroundBrush)
            {
                App.ViewModel.MessagesListBackgroundBrush = backgroundBrush;
            }

            // Applies fade‑in animation on the current window
            Window currentWindow = Application.Current.MainWindow;

            if (currentWindow != null)
            {
                currentWindow.Opacity = 0;

                // Smooth fade‑in animation
                var fadeInAnimation = new DoubleAnimation(0, 1, TimeSpan.FromMilliseconds(150))
                {
                    EasingFunction = new QuadraticEase { EasingMode = EasingMode.EaseOut }
                };

                // UIElement.OpacityProperty controls transparency of any WPF visual.
                // Animating this property applies the fade‑in to the entire window and its children.
                currentWindow.BeginAnimation(UIElement.OpacityProperty, fadeInAnimation);

                // Refreshes watermark visuals after theme switch
                if (currentWindow is MainWindow typedWindow)
                {
                    typedWindow.ApplyWatermarks();
                }
            }
        }
    }
}


/// <file>SettingsWindow.xaml.cs</file>
/// <author>Laurent Barraud</author>
/// <version>1.1.1</version>
/// <date>December 16th 2026</date>

using ChatClient.Helpers;               
using ChatClient.Properties;
using Hardcodet.Wpf.TaskbarNotification;
using System;
using System.ComponentModel;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Media.Imaging;

namespace ChatClient.MVVM.View
{
    /// <summary>
    /// Settings window bound to the global view model.
    /// Allows users to configure client preferences and persists them across sessions.
    /// </summary>
    public partial class SettingsWindow : Window
    {
        public SettingsWindow()
        {
            InitializeComponent();

            this.DataContext = App.ViewModel;

            // Listens for ViewModel changes
            App.ViewModel.PropertyChanged += MainViewModel_PropertyChanged;

            App.ViewModel.LoadLocalizedStrings();

            // Clean unsubscribes when window closes.
            // This avoids memory leaks and double refreshes
            // when reopening the settings window multiple times.
            Closed += (_, __) =>
            {
                App.ViewModel.PropertyChanged -= MainViewModel_PropertyChanged;
            };

            // Remembers which slider is currently using the popup
            Slider? activeColorSlider = null;

            // Shows the shared popup
            void ShowColorPopup(Slider slider)
            {
                activeColorSlider = slider;

                ColorPopup.PlacementTarget = slider;

                App.ViewModel.IsColorPopupVisible = true;

                if (ColorPopupContent != null)
                {
                    // Cancels previous animation
                    ColorPopupContent.BeginAnimation(UIElement.OpacityProperty, null);

                    ColorPopupContent.Opacity = 1.0;
                }

                UpdateColorPopupGradient(slider);
            }

            // Hides the shared popup
            void HideColorPopup()
            {
                StartColorPopupFadeOutWithDelay();
            }

            OutgoingBubbleHueSlider.PreviewMouseDown += (_, __) =>
            {
                ShowColorPopup(OutgoingBubbleHueSlider);
            };

            OutgoingBubbleHueSlider.PreviewMouseUp += (_, __) =>
            {
                HideColorPopup();
            };

            OutgoingBubbleBrightnessSlider.PreviewMouseDown += (_, __) =>
            {
                ShowColorPopup(OutgoingBubbleBrightnessSlider);
            };

            OutgoingBubbleBrightnessSlider.PreviewMouseUp += (_, __) =>
            {
                HideColorPopup();
            };

            // Updates brightness gradient whenever hue changes
            OutgoingBubbleHueSlider.ValueChanged += (_, __) =>
            {
                if (activeColorSlider == OutgoingBubbleBrightnessSlider)
                {
                    UpdateColorPopupGradient(OutgoingBubbleBrightnessSlider);
                }
            };

            IncomingBubbleHueSlider.PreviewMouseDown += (_, __) =>
            {
                ShowColorPopup(IncomingBubbleHueSlider);
            };

            IncomingBubbleHueSlider.PreviewMouseUp += (_, __) =>
            {
                HideColorPopup();
            };

            IncomingBubbleBrightnessSlider.PreviewMouseDown += (_, __) =>
            {
                ShowColorPopup(IncomingBubbleBrightnessSlider);
            };

            IncomingBubbleBrightnessSlider.PreviewMouseUp += (_, __) =>
            {
                HideColorPopup();
            };

            // Updates brightness gradient whenever hue changes
            IncomingBubbleHueSlider.ValueChanged += (_, __) =>
            {
                if (activeColorSlider == IncomingBubbleBrightnessSlider)
                {
                    UpdateColorPopupGradient(IncomingBubbleBrightnessSlider);
                }
            };
        }

        /// <summary>
        /// Handles mouse click on the About label.
        /// Opens the AboutWindow as a modal dialog, blocking interaction with the main window until closed.
        /// Ensures the AboutWindow is properly owned by the main application window for focus and stacking.
        /// </summary>
        private void AboutLabel_MouseDown(object sender, MouseButtonEventArgs e)
        {
            var aboutWindow = new AboutWindow();
            aboutWindow.Owner = Application.Current.MainWindow;
            aboutWindow.ShowDialog();
        }

        private void CmdValidate_Click(object sender, RoutedEventArgs e)
        {
            this.Close();
        }

        /// <summary>
        /// Reacts to global ViewModel changes.
        /// Refreshes localized bindings when the application language changes.
        /// </summary>
        private void MainViewModel_PropertyChanged(object? sender, PropertyChangedEventArgs e)
        {
            if (e.PropertyName == nameof(App.ViewModel.AppLanguage))
            {
                RefreshLocalizedBindings();
                (App.Current.MainWindow as MainWindow)?.UpdateConnectedUsersLabelText();
            }
        }

        private void ReduceToTrayToggle_Checked(object sender, RoutedEventArgs e)
        {
            Settings.Default.ReduceToTray = true;
            Settings.Default.Save();
        }

        private void ReduceToTrayToggle_Unchecked(object sender, RoutedEventArgs e)
        {
            Settings.Default.ReduceToTray = false;
            Settings.Default.Save();

            UnloadTrayIcon();
        }

        /// <summary>
        /// Updates all localized bindings in the settings window.
        /// Ensures labels and tooltips refresh immediately when the language changes.
        /// </summary>
        private void RefreshLocalizedBindings()
        {
            UpdateBinding(UseTcpPortLabel);
            UpdateBinding(ReduceToTrayLabel);
            UpdateBinding(EncryptMessagesLabel);
            UpdateBinding(DisplayFontSizeLabel);
            UpdateBinding(MessageInputFieldWidthLabel);
            UpdateBinding(MessageInputFieldLeftOffsetLabel);
            UpdateBinding(AppLanguageLabel);
            UpdateBinding(AboutLabel);

            // Updates the connected users list label
            App.ViewModel.ConnectedUsersListLabelText =
                LocalizationManager.GetString("ConnectedUsersListLabelText");

            // Update IP display if connected
            if (App.ViewModel.IsConnected)
            {
                App.ViewModel.CurrentIPDisplay = $"– {LocalizationManager.GetString("Connected")} –";
            }
        }

        /// <summary>
        /// Starts a delayed fade-out animation on the hue popup.
        /// The popup stays fully visible during interaction, then fades out
        /// after a short inactivity delay.
        /// </summary>
        private void StartColorPopupFadeOutWithDelay()
        {
            if (ColorPopupContent == null)
            {
                return;
            }

            var fadeAnimation = new DoubleAnimation
            {
                From = 1.0,
                To = 0.0,
                Duration = TimeSpan.FromMilliseconds(500),
                BeginTime = TimeSpan.FromSeconds(1.5) // delay before fade-out
            };

            fadeAnimation.Completed += (_, __) =>
            {
                // Resets opacity for the next interaction cycle
                ColorPopupContent.Opacity = 1.0;

                // Hides popup in the global ViewModel once the fade-out completes
                App.ViewModel.IsColorPopupVisible = false;
            };

            ColorPopupContent.BeginAnimation(UIElement.OpacityProperty, fadeAnimation);
        }

        /// <summary>
        /// Validates the custom port value as the user edits the text, if the custom port option is enabled.
        /// </summary>
        /// <param name="sender">The TextBox whose content has changed.</param>
        /// <param name="e">Event data for the text change.</param>
        private void TxtPort_TextChanged(object sender, TextChangedEventArgs e)
        {
            ValidatePortInput();
        }

        private static void UnloadTrayIcon()
        {
            try
            {
                if (Application.Current.MainWindow is not MainWindow main)
                {
                    return;
                }

                if (main.TryFindResource("TrayIcon") is not TaskbarIcon trayIcon)
                {
                    return;
                }

                trayIcon?.Dispose();
            }
            catch
            {   
            }
        }

        /// <summary>
        /// Forces WPF to re-evaluate the Content binding of a control.
        /// </summary>
        private static void UpdateBinding(ContentControl control)
        {
            control.GetBindingExpression(ContentControl.ContentProperty)?.UpdateTarget();
        }


        /// <summary>
        /// Updates the color popup gradient based on the active slider.
        /// </summary>
        /// <param name="slider">The slider currently being interacted with.</param>
        private void UpdateColorPopupGradient(Slider slider)
        {
            // Removes previous gradient stops
            ColorPopupGradient.GradientStops.Clear();

            // Hue selection: rainbow gradient
            if (slider == OutgoingBubbleHueSlider ||
                slider == IncomingBubbleHueSlider)
            {
                ColorPopupGradient.GradientStops.Add(new GradientStop(Colors.Red, 0.00));
                ColorPopupGradient.GradientStops.Add(new GradientStop(Colors.Yellow, 0.17));
                ColorPopupGradient.GradientStops.Add(new GradientStop(Colors.Lime, 0.33));
                ColorPopupGradient.GradientStops.Add(new GradientStop(Colors.Cyan, 0.50));
                ColorPopupGradient.GradientStops.Add(new GradientStop(Colors.Blue, 0.67));
                ColorPopupGradient.GradientStops.Add(new GradientStop(Colors.Magenta, 0.83));
                ColorPopupGradient.GradientStops.Add(new GradientStop(Colors.Red, 1.00));
            }

            // Brightness selection: dark to light gradient
            else if (slider == OutgoingBubbleBrightnessSlider ||
                     slider == IncomingBubbleBrightnessSlider)
            {
                double selectedHue = slider == OutgoingBubbleBrightnessSlider?
                    App.ViewModel.OutgoingBubbleHue : App.ViewModel.IncomingBubbleHue;

                Color selectedColor = App.ViewModel.HsvToRgb(selectedHue, 1.0, 1.0);

                Color darkerColor = App.ViewModel.HsvToRgb(selectedHue, 1.0, 0.25);

                Color lighterColor = Colors.White;

                ColorPopupGradient.GradientStops.Add(new GradientStop(darkerColor, 0.00));
                ColorPopupGradient.GradientStops.Add(new GradientStop(selectedColor, 0.50));
                ColorPopupGradient.GradientStops.Add(new GradientStop(lighterColor, 1.00));
            }
        }

        /// <summary>
        /// If the entered port is invalid, 
        /// silently falls back to 7123 and shows a red dot icon.
        /// </summary>
        private void ValidatePortInput()
        {
            // If the textbox content is not a valid integer, stop here to avoid
            // processing invalid data (empty, non‑numeric or whitespace)
            if (!int.TryParse(TxtPort.Text, out int inputPort))
            {
                // Invalid value : silently resets the default port
                Settings.Default.PortNumber = 7123;
                Settings.Default.Save();

                TxtPort.Text = "7123";

                ImgPortStatus.Source = new BitmapImage(new Uri("/Resources/invalid.png", UriKind.Relative));
                ImgPortStatus.ToolTip = LocalizationManager.GetString("PortNumberInvalid")
                                       + "\n"
                                       + LocalizationManager.GetString("ChooseAnAppropriatePortNumber");

                return;
            }

            bool isPortValid = App.ViewModel.TrySavePort(inputPort);

            if (!isPortValid)
            {
                // Invalid value : silently resets the default port
                Settings.Default.PortNumber = 7123;
                Settings.Default.Save();

                TxtPort.Text = "7123";

                ImgPortStatus.Source = new BitmapImage(new Uri("/Resources/invalid.png", UriKind.Relative));
                ImgPortStatus.ToolTip = LocalizationManager.GetString("PortNumberInvalid")
                                       + "\n"
                                       + LocalizationManager.GetString("ChooseAnAppropriatePortNumber");

                return;
            }

            // Valid port : green validate icon
            ImgPortStatus.Source = new BitmapImage(new Uri("/Resources/validate.png", UriKind.Relative));
            ImgPortStatus.ToolTip = LocalizationManager.GetString("PortNumberValid");
        }

    }
}

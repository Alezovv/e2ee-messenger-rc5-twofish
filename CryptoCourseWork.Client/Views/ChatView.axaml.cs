using System;
using System.Collections.Specialized;
using System.Diagnostics;
using System.IO;
using System.Threading.Tasks;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Input.Platform;
using Avalonia.Interactivity;
using Avalonia.Platform.Storage;
using Avalonia.Threading;
using CryptoCourseWork.Client.ViewModels;

namespace CryptoCourseWork.Client.Views;

public partial class ChatView : UserControl
{
    private ChatViewModel? _currentVm;

    public ChatView()
    {
        InitializeComponent();

        DataContextChanged += (s, e) =>
        {
            if (_currentVm is not null)
            {
                _currentVm.Messages.CollectionChanged -= OnMessagesCollectionChanged;
            }

            if (DataContext is ChatViewModel vm)
            {
                _currentVm = vm;
                vm.Messages.CollectionChanged += OnMessagesCollectionChanged;

                Dispatcher.UIThread.InvokeAsync(async () =>
                {
                    await Task.Delay(200);
                    ChatScrollViewer?.ScrollToEnd();
                }, DispatcherPriority.Background);
            }
            else
            {
                _currentVm = null;
            }
        };
    }

    private void OnMessagesCollectionChanged(object? sender, NotifyCollectionChangedEventArgs e)
    {
        Dispatcher.UIThread.InvokeAsync(() =>
        {
            ChatScrollViewer?.ScrollToEnd();
        }, DispatcherPriority.Background);
    }

    private async void OnChangeCipherClick(object? sender, RoutedEventArgs e)
    {
        if (DataContext is not ChatViewModel vm || !vm.IsRoomActive)
            return;

        var dialogVm = new NewChatViewModel
        {
            Algorithm = vm.Algorithm,
            Mode = vm.Mode,
            Padding = vm.Padding
        };

        var dialog = new NewChatDialog { DataContext = dialogVm };
        var topLevel = TopLevel.GetTopLevel(this) as Window;
        if (topLevel != null)
        {
            await dialog.ShowDialog(topLevel);
        }
        else
        {
            dialog.Show();
        }

        if (dialog.Confirmed)
        {
            await vm.ChangeCipherAsync(dialogVm.Algorithm, dialogVm.Mode, dialogVm.Padding);
        }
    }

    private async void OnCopySafetyNumberClick(object? sender, RoutedEventArgs e)
    {
        if (DataContext is not ChatViewModel vm || string.IsNullOrWhiteSpace(vm.KeyFingerprint) || vm.KeyFingerprint == "—" || vm.KeyFingerprint == "ЗАКРЫТ")
            return;

        var clipboard = TopLevel.GetTopLevel(this)?.Clipboard;
        if (clipboard is not null)
        {
            await clipboard.SetTextAsync(vm.KeyFingerprint);
            vm.SessionStatus = "📋 128-битный Safety Number скопирован в буфер обмена.";
        }
    }

    private void OnInputKeyDown(object? sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter && !e.KeyModifiers.HasFlag(KeyModifiers.Shift))
        {
            if (DataContext is ChatViewModel vm && (!string.IsNullOrWhiteSpace(vm.InputText) || vm.HasAttachedFile))
            {
                e.Handled = true;
                vm.SendTextCommand.Execute(null);
            }
        }
    }

    private async void OnSendFileClick(object? sender, RoutedEventArgs e)
    {
        if (DataContext is not ChatViewModel vm || !vm.IsRoomActive)
            return;

        var topLevel = TopLevel.GetTopLevel(this);
        if (topLevel == null)
            return;

        var files = await topLevel.StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
        {
            Title = "Выберите файл для прикрепления к сообщению",
            AllowMultiple = false
        });

        if (files.Count > 0)
        {
            var file = files[0];
            string? localPath = file.TryGetLocalPath();
            if (!string.IsNullOrEmpty(localPath) && File.Exists(localPath))
            {
                vm.AttachedFilePath = localPath;
            }
        }
    }

    private async void OnSaveFileAsClick(object? sender, RoutedEventArgs e)
    {
        if (sender is not Button btn || btn.Tag is not string sourcePath || !File.Exists(sourcePath))
            return;

        var topLevel = TopLevel.GetTopLevel(this);
        if (topLevel == null)
            return;

        var destFile = await topLevel.StorageProvider.SaveFilePickerAsync(new FilePickerSaveOptions
        {
            Title = "Сохранить расшифрованный файл как...",
            SuggestedFileName = Path.GetFileName(sourcePath)
        });

        if (destFile is not null)
        {
            string? destPath = destFile.TryGetLocalPath();
            if (!string.IsNullOrEmpty(destPath))
            {
                File.Copy(sourcePath, destPath, overwrite: true);
            }
            else
            {
                await using var outStream = await destFile.OpenWriteAsync();
                await using var inStream = File.OpenRead(sourcePath);
                await inStream.CopyToAsync(outStream);
            }
        }
    }

    private void OnOpenFileClick(object? sender, RoutedEventArgs e)
    {
        if (sender is Button btn && btn.Tag is string path && File.Exists(path))
        {
            try
            {
                Process.Start(new ProcessStartInfo(path) { UseShellExecute = true });
            }
            catch (Exception ex)
            {
                Debug.WriteLine($"Failed to open file: {ex.Message}");
            }
        }
    }

    private void OnShowInFolderClick(object? sender, RoutedEventArgs e)
    {
        if (sender is Button btn && btn.Tag is string path && File.Exists(path))
        {
            try
            {
                Process.Start("explorer.exe", $"/select,\"{path}\"");
            }
            catch (Exception ex)
            {
                Debug.WriteLine($"Failed to show in folder: {ex.Message}");
            }
        }
    }

    private void OnImagePointerPressed(object? sender, PointerPressedEventArgs e)
    {
        if (sender is Image img && img.DataContext is ChatMessageItem item && !string.IsNullOrEmpty(item.FilePath) && File.Exists(item.FilePath))
        {
            try
            {
                Process.Start(new ProcessStartInfo(item.FilePath) { UseShellExecute = true });
            }
            catch (Exception ex)
            {
                Debug.WriteLine($"Failed to open image: {ex.Message}");
            }
        }
    }
}

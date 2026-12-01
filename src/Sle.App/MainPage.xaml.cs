using System.Collections.ObjectModel;
using Sle.App.Services;
using Sle.Core.Models;
using Sle.Core.Storage;

namespace Sle.App;

public partial class MainPage : ContentPage
{
    private readonly ObservableCollection<CaptureRecord> _rows = new();
    private bool _syncingCredentials;
    private bool _hasHostOnlyRow;

    public MainPage()
    {
        InitializeComponent();
        UrlList.ItemsSource = _rows;

        CaptureStore.Shared.Recorded += OnRecorded;
        CaptureStore.Shared.Cleared += OnCleared;
        CaptureHub.Changed += OnHubChanged;
#if ANDROID
        Capture.SleVpnService.StateChanged += OnHubChanged;
        Capture.CaptureStatus.Changed += OnHubChanged;
#endif

        RefreshChrome();
    }

    protected override void OnAppearing()
    {
        base.OnAppearing();
        RefreshChrome();

        if (CaptureHub.TakeStartupNotice() is { Length: > 0 } notice)
            StatusLabel.Text = notice;
    }

    private void OnRecorded(CaptureRecord record) =>
        MainThread.BeginInvokeOnMainThread(() =>
        {
            _rows.Insert(0, record);
            while (_rows.Count > 1000) _rows.RemoveAt(_rows.Count - 1);
            if (record.Scheme is "https") _hasHostOnlyRow = true;
            UpdateFooter();
        });

    private void OnCleared() => MainThread.BeginInvokeOnMainThread(() =>
    {
        _rows.Clear();
        _hasHostOnlyRow = false;
        UpdateFooter();
    });

    private void OnHubChanged() => MainThread.BeginInvokeOnMainThread(RefreshChrome);

    private void RefreshChrome()
    {
        var running = CaptureHub.IsRunning;

        StartButton.IsEnabled = !running;
        StopButton.IsEnabled = running;
        ChooseFolderButton.IsEnabled = !running;

        StatusLabel.Text = running
            ? $"Capturing via {CaptureHub.EngineName} — press Stop to finish."
            : "Stopped";

#if ANDROID
        if (running && Capture.CaptureStatus.Last is { Length: > 0 } last)
            StatusLabel.Text = last;
#endif

        _syncingCredentials = true;
        CredentialsCheck.IsChecked = CaptureHub.Settings.CaptureCredentials;
        CredentialsCheck.IsEnabled = !running;
        DecryptCheck.IsChecked = CaptureHub.Settings.TlsInterception;
        DecryptCheck.IsEnabled = !running;
#if ANDROID
        // HTTPS decryption is a Windows feature: Android cannot trust a CA it installs itself.
        DecryptCheck.IsVisible = false;
#endif
        _syncingCredentials = false;

        var folder = CaptureHub.Settings.OutputFolder;
        var csv = CaptureHub.CurrentCsvPath;
        FolderLabel.Text = csv is { Length: > 0 }
            ? $"Output: {csv}"
            : $"Output folder: {folder ?? "not set"}";

        UpdateFooter();
    }

    private void UpdateFooter()
    {
        var path = CaptureHub.CurrentCsvPath;
        FooterLabel.Text = path is { Length: > 0 }
            ? $"{_rows.Count} URLs • {path}"
            : $"{_rows.Count} URLs";

        // Never let a host-only row look like a truncated URL: say why as soon as one appears.
        HostOnlyHintLabel.IsVisible = _hasHostOnlyRow;
    }

    private void OnCredentialsChanged(object? sender, CheckedChangedEventArgs e)
    {
        if (_syncingCredentials) return;
        CaptureHub.SetCaptureCredentials(e.Value);
    }

    private void OnDecryptChanged(object? sender, CheckedChangedEventArgs e)
    {
        if (_syncingCredentials) return;
        if (CaptureHub.SetTlsInterception(e.Value)) return;

        _syncingCredentials = true;
        DecryptCheck.IsChecked = false;
        _syncingCredentials = false;

        _ = DisplayAlertAsync("HTTPS decryption not enabled",
            "Windows did not accept the local certificate, so HTTPS stays encrypted. " +
            "Approve the security prompt and switch it on again.", "OK");
    }

    private async void OnChooseFolderClicked(object? sender, EventArgs e)
    {
#if ANDROID
        if (!AndroidFolderPicker.HasAllFilesAccess())
        {
            var answer = await DisplayAlertAsync(
                "Storage access needed",
                "To write the CSV into a folder you pick, Android needs \"all files access\". " +
                "Grant it on the next screen, then choose the folder again.",
                "Open settings", "Cancel");

            if (answer) AndroidFolderPicker.RequestAllFilesAccess();
            return;
        }
#endif
        try
        {
            var folder = await FolderPickerService.PickAsync();
            if (string.IsNullOrWhiteSpace(folder)) return;

            CaptureHub.SetOutputFolder(folder!);
            RefreshChrome();
        }
        catch (Exception ex)
        {
            await DisplayAlertAsync("Folder not selected", ex.Message, "OK");
        }
    }

    private async void OnStartClicked(object? sender, EventArgs e)
    {
        StartButton.IsEnabled = false;
        StatusLabel.Text = "Starting…";

        var (ok, message) = await CaptureHub.StartAsync();
        if (!ok)
            await DisplayAlertAsync("Capture not started", message, "OK");

        RefreshChrome();
    }

    private async void OnStopClicked(object? sender, EventArgs e)
    {
        StopButton.IsEnabled = false;
        await CaptureHub.StopAsync();
        RefreshChrome();

        var path = CaptureHub.Settings.LastCsvPath;
        if (string.IsNullOrEmpty(path)) path = CaptureHub.CurrentCsvPath;

        if (path is { Length: > 0 })
            await DisplayAlertAsync("Capture stopped", "CSV written to: " + path, "OK");
    }
}

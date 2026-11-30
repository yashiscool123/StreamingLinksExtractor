using Sle.Core.Configuration;
using Sle.Core.Models;
using Sle.Core.Storage;

namespace Sle.App.Services;

/// <summary>
/// The single entry point the UI talks to. It owns the CSV writer on Windows; on Android the
/// VPN service owns it (it outlives the UI) and reports its path through the engine.
/// </summary>
public static class CaptureHub
{
    private static ICaptureEngine? _engine;
#if !ANDROID
    private static CsvLogWriter? _writer;
#endif
    private static SettingsStore? _store;
    private static AppSettings _settings = new();

    public static event Action? Changed;

    public static CaptureStore Store => CaptureStore.Shared;

    public static bool IsRunning => _engine?.IsRunning ?? false;

    public static string? CurrentCsvPath =>
#if ANDROID
        Sle.App.Capture.SleVpnService.CurrentCsvPath;
#else
        _writer?.FilePath;
#endif

    public static string EngineName => _engine?.Name ?? PlatformEngine.Name;

    public static AppSettings Settings => _settings;

    public static void Initialize(SettingsStore store, string defaultFolder)
    {
        _store = store;
        _settings = store.Load();
        if (string.IsNullOrWhiteSpace(_settings.OutputFolder))
            _settings.OutputFolder = defaultFolder;
    }

    public static async Task<(bool Ok, string Message)> StartAsync()
    {
        if (IsRunning) return (false, "Capture is already running.");

        var folder = _settings.OutputFolder;
        if (string.IsNullOrWhiteSpace(folder))
            return (false, "Choose an output folder first.");

        try
        {
            Directory.CreateDirectory(folder);
        }
        catch (Exception ex)
        {
            return (false, $"Cannot write to '{folder}': {ex.Message}");
        }

        try
        {
            _engine ??= PlatformEngine.Create();

#if !ANDROID
            _writer?.Dispose();
            _writer = new CsvLogWriter(folder, DateTimeOffset.Now);
            _settings.LastCsvPath = _writer.FilePath;
            SaveSettings();
#endif

            await _engine.StartAsync(OnCaptured);
            Changed?.Invoke();
            return (true, $"Capturing through {_engine.Name} into {folder}");
        }
        catch (Exception ex)
        {
            return (false, $"Could not start capture: {ex.Message}");
        }
    }

    public static async Task StopAsync()
    {
        if (_engine is null) return;

        try
        {
            await _engine.StopAsync();
        }
        catch (Exception)
        {
            // Stopping must always leave the app in a stopped state.
        }

#if !ANDROID
        _writer?.Dispose();
        _writer = null;
#endif
        Changed?.Invoke();
    }

    public static void SetOutputFolder(string folder)
    {
        _settings.OutputFolder = folder;
        SaveSettings();
        Changed?.Invoke();
    }

    /// <summary>Opt-in capture of credentials; applies the next time capture starts.</summary>
    public static void SetCaptureCredentials(bool enabled)
    {
        if (_settings.CaptureCredentials == enabled) return;

        _settings.CaptureCredentials = enabled;
        SaveSettings();
        Changed?.Invoke();
    }

    internal static void OnCaptured(CaptureRecord record)
    {
        Store.Add(record);
#if !ANDROID
        _writer?.Append(record);
#endif
    }

    public static void SaveSettings() => _store?.Save(_settings);
}

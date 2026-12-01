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
    private static string? _startupNotice;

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

    /// <summary>Hands the UI a one-shot message about something that happened before it opened.</summary>
    public static string? TakeStartupNotice()
    {
        var notice = _startupNotice;
        _startupNotice = null;
        return notice;
    }

    public static void Initialize(SettingsStore store, string defaultFolder)
    {
        _store = store;
        _settings = store.Load();
        if (string.IsNullOrWhiteSpace(_settings.OutputFolder))
            _settings.OutputFolder = defaultFolder;

#if WINDOWS
        // A capture that was killed instead of stopped leaves the system proxy pointed at a dead
        // port, which makes every WinINET application look offline.
        if (Sle.App.Capture.SystemProxyConfig.TryRecover(_settings))
        {
            _startupNotice =
                "The system proxy was still pointed at a stopped capture, so it has been restored " +
                "to how you had it.";
            SaveSettings();
        }
#endif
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

            // The diagnostic log rides beside this capture's CSV, and only when it was asked for.
            if (_settings.DiagnosticLog) RequestLog.Start(_writer.FilePath);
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

        // The diagnostic log belongs to the capture that just ended; it never outlives it.
        RequestLog.Stop();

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

    /// <summary>
    /// Opt-in HTTPS decryption. On Windows the local CA is created and trusted first; when Windows
    /// does not accept it the setting is left alone and the caller is told why.
    /// </summary>
    public static bool SetTlsInterception(bool enabled)
    {
        if (_settings.TlsInterception == enabled) return true;

#if WINDOWS
        var path = Path.Combine(Microsoft.Maui.Storage.FileSystem.AppDataDirectory, "sle.ca.pfx");

        try
        {
            if (enabled)
            {
                using var authority = Sle.App.Capture.CertificateAuthority.LoadOrCreate(path);
                if (!authority.EnsureTrusted()) return false;
            }
            else
            {
                Sle.App.Capture.CertificateAuthority.Untrust(path);
            }
        }
        catch (Exception)
        {
            return false;
        }
#endif

#if ANDROID
        try
        {
            using var issuer = Sle.App.Capture.AndroidCertificateAuthority.LoadOrCreate();

            // Android will not install a CA for the app, so nothing is decrypted until the user has
            // installed the exported certificate themselves.
            if (enabled && !Sle.App.Capture.AndroidCertificateAuthority.IsTrusted(issuer))
            {
                Sle.App.Capture.AndroidCertificateAuthority.ExportPem(issuer);
                Sle.App.Capture.AndroidCertificateAuthority.OpenInstallSettings();
                return false;
            }
        }
        catch (Exception)
        {
            return false;
        }
#endif

        _settings.TlsInterception = enabled;
        SaveSettings();
        Changed?.Invoke();
        return true;
    }

    /// <summary>Android: the applications whose HTTPS traffic may be decrypted.</summary>
    public static void SetDecryptPackages(IEnumerable<string> packages)
    {
        var chosen = packages
            .Where(package => !string.IsNullOrWhiteSpace(package))
            .Distinct(StringComparer.Ordinal)
            .ToList();

        if (_settings.DecryptPackages.SequenceEqual(chosen)) return;

        _settings.DecryptPackages = chosen;
        SaveSettings();
        Changed?.Invoke();
    }

    /// <summary>
    /// Opt-in diagnostic log of every request head the engines read, beside the CSV; applies the next
    /// time capture starts. Off by default because a head can carry credentials.
    /// </summary>
    public static void SetDiagnosticLog(bool enabled)
    {
        if (_settings.DiagnosticLog == enabled) return;

        _settings.DiagnosticLog = enabled;
        SaveSettings();
        Changed?.Invoke();
    }

    /// <summary>
    /// Opt-in: drop UDP 443 for the applications selected for decryption, so a browser's QUIC
    /// connections fall back to TLS over TCP and their paths can be read. Applies the next time
    /// capture starts, because the tunnel is armed with it.
    /// </summary>
    public static void SetForceTcpForQuic(bool enabled)
    {
        if (_settings.ForceTcpForQuic == enabled) return;

        _settings.ForceTcpForQuic = enabled;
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

using System.Text.Json;

namespace Sle.Core.Configuration;

public sealed class AppSettings
{
    /// <summary>Folder the user picked for CSV output.</summary>
    public string? OutputFolder { get; set; }

    public string? LastCsvPath { get; set; }

    /// <summary>Windows: registry proxy values captured before SLE switched the system proxy on.</summary>
    public string? PreviousProxyEnable { get; set; }

    public string? PreviousProxyServer { get; set; }

    public string? PreviousProxyOverride { get; set; }

    /// <summary>
    /// Windows: the endpoint SLE wrote into ProxyServer. Comparing it with the registry at launch
    /// is how a capture that was killed instead of stopped is recognised and undone.
    /// </summary>
    public string? ActiveProxyEndpoint { get; set; }

    /// <summary>
    /// Write credential material (authorization headers, cookies, URL user info, credential query
    /// parameters) into the credentials column. Off by default: captured CSVs can contain tokens.
    /// </summary>
    public bool CaptureCredentials { get; set; }

    /// <summary>
    /// Opt-in, off by default: decrypt HTTPS through a local CA so the request path and query string
    /// can be recorded. Nothing is intercepted unless the CA is trusted by this profile (Windows) or
    /// installed by the user (Android).
    /// </summary>
    public bool TlsInterception { get; set; }

    /// <summary>
    /// Android only: the applications whose HTTPS traffic is decrypted while
    /// <see cref="TlsInterception"/> is on. Empty means nothing is decrypted, which keeps apps that
    /// reject user-added certificates working normally.
    /// </summary>
    public List<string> DecryptPackages { get; set; } = new();

    /// <summary>
    /// Opt-in, off by default: write every request head the engines read, verbatim, to a
    /// <c>.requests.log</c> beside the CSV. A head can contain credentials, so this is only ever on
    /// because the user asked for it.
    /// </summary>
    public bool DiagnosticLog { get; set; }

    /// <summary>
    /// Opt-in: drop UDP 443 for the applications selected for decryption, so their QUIC connections
    /// fall back to TLS over TCP, where the path and query string can be read. Off by default and
    /// only meaningful while decryption is armed for at least one application.
    /// </summary>
    public bool ForceTcpForQuic { get; set; }
}

public sealed class SettingsStore
{
    private static readonly JsonSerializerOptions Options = new() { WriteIndented = true };

    private readonly string _path;

    public SettingsStore(string path) => _path = path;

    public static SettingsStore CreateDefault(string appDataDirectory) =>
        new(Path.Combine(appDataDirectory, "sle.settings.json"));

    public AppSettings Load()
    {
        try
        {
            if (!File.Exists(_path)) return new AppSettings();
            var json = File.ReadAllText(_path);
            return JsonSerializer.Deserialize<AppSettings>(json) ?? new AppSettings();
        }
        catch (Exception)
        {
            // A corrupt settings file must never prevent the app from opening.
            return new AppSettings();
        }
    }

    public void Save(AppSettings settings)
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
            File.WriteAllText(_path, JsonSerializer.Serialize(settings, Options));
        }
        catch (Exception)
        {
            // Persisting settings is best effort; capture keeps working without it.
        }
    }
}

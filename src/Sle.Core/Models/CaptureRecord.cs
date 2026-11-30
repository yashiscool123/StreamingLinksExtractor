namespace Sle.Core.Models;

/// <summary>
/// One captured streaming URL together with the application it came from.
/// </summary>
public sealed class CaptureRecord
{
    public DateTimeOffset TimestampUtc { get; set; } = DateTimeOffset.UtcNow;

    public DateTimeOffset LastSeenUtc { get; set; } = DateTimeOffset.UtcNow;

    /// <summary>Human readable application name (package label / process name).</summary>
    public string Application { get; set; } = "Unknown";

    /// <summary>Package name on Android, process image name on Windows.</summary>
    public string ProcessId { get; set; } = string.Empty;

    public string Url { get; set; } = string.Empty;

    public string Host { get; set; } = string.Empty;

    public string Scheme { get; set; } = "https";

    public string Method { get; set; } = "GET";

    /// <summary>User-Agent request header, when the request was readable.</summary>
    public string UserAgent { get; set; } = string.Empty;

    public string Referer { get; set; } = string.Empty;

    public string Accept { get; set; } = string.Empty;

    public string ContentType { get; set; } = string.Empty;

    public string Range { get; set; } = string.Empty;

    /// <summary>Every request header as "Name: value | Name: value"; credential values masked unless opted in.</summary>
    public string Headers { get; set; } = string.Empty;

    /// <summary>Credential material (authorization, cookies, user info, credential query parameters); opt-in only.</summary>
    public string Credentials { get; set; } = string.Empty;

    /// <summary>Which capture engine produced the row: android-vpn / windows-proxy.</summary>
    public string Engine { get; set; } = string.Empty;

    /// <summary>How many times the same URL was seen from the same application.</summary>
    public int Hits { get; set; } = 1;

    public string LocalTime => TimestampUtc.ToLocalTime().ToString("HH:mm:ss");

    public CaptureRecord Clone() => (CaptureRecord)MemberwiseClone();
}

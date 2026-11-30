using Sle.Core.Models;

namespace Sle.Core.Inspectors;

/// <summary>
/// Copies parsed request headers into the dedicated capture columns. Credentials are only written
/// when the user enabled credential capture; otherwise those header values are masked.
/// </summary>
public static class RequestDetails
{
    public static void Apply(CaptureRecord record, RequestHeaders headers, bool includeCredentials)
    {
        record.UserAgent = headers.Get("User-Agent");
        record.Referer = headers.Get("Referer");
        record.Accept = headers.Get("Accept");
        record.ContentType = headers.Get("Content-Type");
        record.Range = headers.Get("Range");
        record.Headers = includeCredentials ? headers.ToText() : headers.ToTextRedacted();
        record.Credentials = includeCredentials
            ? CredentialDetails.Build(record.Url, headers)
            : string.Empty;
    }
}

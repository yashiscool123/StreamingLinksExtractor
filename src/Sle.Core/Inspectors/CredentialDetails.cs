namespace Sle.Core.Inspectors;

/// <summary>
/// Recognises and collects the credential material an application sends: authorization headers,
/// cookies, URL user info and credential-named query parameters. Only used when the user turns
/// credential capture on; otherwise it decides what gets masked in the headers column.
/// </summary>
public static class CredentialDetails
{
    private static readonly string[] Fragments =
    {
        "auth", "cookie", "token", "secret", "password", "passwd", "apikey", "api-key", "api_key",
        "session", "signature", "credential"
    };

    private static readonly string[] ExactNames = { "sig", "key", "hash", "hdnts", "policy", "expires" };

    private static readonly char[] QueryTerminators = { '/', '?', '#' };

    public static bool LooksSensitive(string name)
    {
        var normalized = name.Trim().ToLowerInvariant();
        if (normalized.Length == 0) return false;

        foreach (var exact in ExactNames)
        {
            if (normalized == exact) return true;
        }

        foreach (var fragment in Fragments)
        {
            if (normalized.Contains(fragment, StringComparison.Ordinal)) return true;
        }

        return false;
    }

    /// <summary>
    /// Builds the credentials column: sensitive headers, URL user info and credential-named query
    /// parameters, separated by " | ". Returns an empty string when the request carries none.
    /// </summary>
    public static string Build(string url, RequestHeaders headers)
    {
        var entries = new List<string>();

        foreach (var header in headers.Items)
        {
            if (LooksSensitive(header.Key)) entries.Add(header.Key + ": " + header.Value);
        }

        var userInfo = ExtractUserInfo(url);
        if (userInfo.Length > 0) entries.Add("url userinfo: " + userInfo);

        foreach (var pair in ExtractCredentialQuery(url)) entries.Add("query " + pair);

        return string.Join(" | ", entries);
    }

    /// <summary>Returns "user:password" from the URL authority, or an empty string.</summary>
    public static string ExtractUserInfo(string url)
    {
        var schemeEnd = url.IndexOf("://", StringComparison.Ordinal);
        if (schemeEnd < 0) return string.Empty;

        var start = schemeEnd + 3;
        var end = url.IndexOfAny(QueryTerminators, start);
        var authority = end < 0 ? url[start..] : url[start..end];

        var at = authority.LastIndexOf('@');
        return at <= 0 ? string.Empty : authority[..at];
    }

    /// <summary>Query parameters whose name looks like a credential, as "name=value".</summary>
    public static IReadOnlyList<string> ExtractCredentialQuery(string url)
    {
        var result = new List<string>();
        var question = url.IndexOf('?');
        if (question < 0) return result;

        var hash = url.IndexOf('#', question);
        var query = hash < 0 ? url[(question + 1)..] : url[(question + 1)..hash];

        foreach (var pair in query.Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var equals = pair.IndexOf('=');
            var name = equals < 0 ? pair : pair[..equals];
            if (!LooksSensitive(name)) continue;
            result.Add(equals < 0 ? name : name + "=" + pair[(equals + 1)..]);
        }

        return result;
    }
}

using System.Text;

namespace Sle.Core.Inspectors;

public readonly record struct HttpRequestInfo(string Method, string Target, string Host, string Scheme,
    RequestHeaders Headers);

/// <summary>
/// Parses the cleartext part of a connection payload. Everything here is read-only parsing of
/// untrusted bytes: malformed input returns false, it never throws.
///
/// Request targets are kept byte for byte (original case, percent-encoding and the complete query
/// string), so a recorded link is exactly the one the application asked for.
/// </summary>
public static class PayloadInspector
{
    private const int MaxHeaderScan = 16 * 1024;
    private static readonly char[] AuthorityTerminators = { '/', '?', '#' };

    /// <summary>
    /// Parses one request head (the request line plus headers, terminator optional) and produces
    /// the absolute URL, including path, query string and non-default port.
    /// </summary>
    public static bool TryParseRequestHead(ReadOnlySpan<byte> head, out HttpRequestInfo info)
    {
        info = default;
        if (head.Length == 0) return false;

        if (head.Length > MaxHeaderScan) head = head[..MaxHeaderScan];
        var text = Encoding.Latin1.GetString(head);
        var lineEnd = text.IndexOf("\r\n", StringComparison.Ordinal);
        var requestLine = lineEnd >= 0 ? text[..lineEnd] : text;

        var parts = requestLine.Split(' ');
        if (parts.Length != 3) return false;

        var method = parts[0];
        if (method.Length is 0 or > 16 || !IsMethodToken(method)) return false;

        var target = parts[1];
        if (!IsPlausibleTarget(target)) return false;

        var scheme = "http";
        var authority = string.Empty;
        var pathAndQuery = target;

        if (TrySplitAbsoluteTarget(target, out var absoluteScheme, out var absoluteAuthority, out var absolutePath))
        {
            scheme = absoluteScheme;
            authority = absoluteAuthority;
            pathAndQuery = absolutePath;
        }
        else if (target == "*")
        {
            pathAndQuery = "/";
        }
        else if (target[0] != '/')
        {
            // Authority-form (CONNECT) and anything unparseable is not a request URL.
            return false;
        }

        var headers = ParseHeaders(text);
        if (authority.Length == 0) authority = headers.Get("Host");

        if (!IsPlausibleAuthority(authority)) return false;
        if (!TrySplitAuthority(authority, scheme == "https" ? 443 : 80, out var hostName, out _)) return false;

        info = new HttpRequestInfo(method.ToUpperInvariant(), BuildUrl(scheme, authority, pathAndQuery),
            hostName.ToLowerInvariant(), scheme, headers);
        return true;
    }

    /// <summary>Builds <c>scheme://authority/path?query</c> without normalising any part of it.</summary>
    public static string BuildUrl(string scheme, string authority, string pathAndQuery)
    {
        if (string.IsNullOrEmpty(pathAndQuery)) return scheme + "://" + authority + "/";
        return pathAndQuery[0] == '/'
            ? scheme + "://" + authority + pathAndQuery
            : scheme + "://" + authority + "/" + pathAndQuery;
    }

    /// <summary>host:port when the port is not the scheme's default, otherwise the bare host.</summary>
    public static string BuildAuthority(string host, int port, int defaultPort) =>
        port == defaultPort ? host : host + ":" + port.ToString(System.Globalization.CultureInfo.InvariantCulture);

    /// <summary>Extracts scheme, authority and raw path/query from an absolute request target.</summary>
    public static bool TrySplitAbsoluteTarget(string target, out string scheme, out string authority,
        out string pathAndQuery)
    {
        scheme = string.Empty;
        authority = string.Empty;
        pathAndQuery = "/";

        var separator = target.IndexOf("://", StringComparison.Ordinal);
        if (separator <= 0) return false;

        var candidate = target[..separator].ToLowerInvariant();
        if (candidate is not ("http" or "https" or "ws" or "wss")) return false;

        var rest = target[(separator + 3)..];
        var split = rest.IndexOfAny(AuthorityTerminators);
        if (split < 0)
        {
            authority = rest;
        }
        else
        {
            authority = rest[..split];
            pathAndQuery = rest[split..];
        }

        if (authority.Length == 0) return false;

        scheme = candidate;
        return true;
    }

    /// <summary>Parses the header block that follows a request line, in wire order.</summary>
    public static RequestHeaders ParseHeaders(string headText)
    {
        var headers = new RequestHeaders();
        var lineEnd = headText.IndexOf("\r\n", StringComparison.Ordinal);
        if (lineEnd < 0) return headers;

        foreach (var line in headText[(lineEnd + 2)..].Split("\r\n"))
        {
            if (line.Length == 0) break;
            var colon = line.IndexOf(':');
            if (colon <= 0) continue;

            var value = line[(colon + 1)..].Trim();
            if (value.Length > RequestHeaders.MaxValueLength) value = value[..RequestHeaders.MaxValueLength];
            headers.Add(line[..colon], value);
        }

        return headers;
    }

    /// <summary>Parses the host name (SNI) out of a TLS ClientHello record.</summary>
    public static bool TryParseTlsServerName(ReadOnlySpan<byte> data, out string serverName)
    {
        serverName = string.Empty;

        // TLS record header: 0x16 (handshake), version (2), length (2)
        if (data.Length < 6) return false;
        if (data[0] != 0x16) return false;
        if (data[5] != 0x01) return false; // ClientHello

        var p = 9; // skip handshake header (type + 3 byte length)
        if (data.Length < p + 35) return false;

        p += 2 + 32; // client version + random

        if (p >= data.Length) return false;
        var sessionIdLength = data[p];
        p += 1 + sessionIdLength;
        if (p + 2 > data.Length) return false;

        var cipherLength = (data[p] << 8) | data[p + 1];
        p += 2 + cipherLength;
        if (p >= data.Length) return false;

        var compressionLength = data[p];
        p += 1 + compressionLength;
        if (p + 2 > data.Length) return false;

        var extensionsLength = (data[p] << 8) | data[p + 1];
        p += 2;
        var extensionsEnd = Math.Min(data.Length, p + extensionsLength);

        while (p + 4 <= extensionsEnd)
        {
            var type = (data[p] << 8) | data[p + 1];
            var length = (data[p + 2] << 8) | data[p + 3];
            p += 4;
            if (p + length > extensionsEnd) return false;

            if (type == 0x0000) // server_name
            {
                var q = p + 2; // list length
                while (q + 3 <= p + length)
                {
                    var nameType = data[q];
                    var nameLength = (data[q + 1] << 8) | data[q + 2];
                    q += 3;
                    if (q + nameLength > p + length) return false;
                    if (nameType == 0 && nameLength > 0)
                    {
                        serverName = Encoding.ASCII.GetString(data.Slice(q, nameLength)).ToLowerInvariant();
                        return IsPlausibleHost(serverName);
                    }
                    q += nameLength;
                }
            }

            p += length;
        }

        return false;
    }

    /// <summary>Splits "host:port" honouring IPv6 brackets. Returns port -1 when absent.</summary>
    public static bool TrySplitAuthority(string authority, int defaultPort, out string host, out int port)
    {
        host = string.Empty;
        port = defaultPort;
        if (string.IsNullOrWhiteSpace(authority)) return false;

        authority = authority.Trim();
        if (authority.StartsWith('['))
        {
            var close = authority.IndexOf(']');
            if (close < 0) return false;
            host = authority[1..close];
            if (authority.Length > close + 1 && authority[close + 1] == ':' &&
                int.TryParse(authority[(close + 2)..], out var v6port))
                port = v6port;
            return host.Length > 0;
        }

        var colon = authority.LastIndexOf(':');
        if (colon > 0 && authority.IndexOf(':') == colon && int.TryParse(authority[(colon + 1)..], out var parsed))
        {
            host = authority[..colon];
            port = parsed;
        }
        else
        {
            host = authority;
        }

        return host.Length > 0;
    }

    private static bool IsMethodToken(string method)
    {
        foreach (var c in method)
        {
            if (!char.IsAsciiLetter(c)) return false;
        }

        return true;
    }

    private static bool IsPlausibleTarget(string target)
    {
        if (target.Length is 0 or > 4096) return false;
        foreach (var c in target)
        {
            if (c <= ' ' || c == 0x7F) return false;
        }

        return true;
    }

    private static bool IsPlausibleAuthority(string authority)
    {
        if (authority.Length is 0 or > 255) return false;
        foreach (var c in authority)
        {
            if (c <= ' ' || c == 0x7F || c is '/' or '\\' or '?' or '#') return false;
        }

        return true;
    }

    private static bool IsPlausibleHost(string host)
    {
        if (host.Length is 0 or > 255) return false;
        foreach (var c in host)
        {
            if (!(char.IsLetterOrDigit(c) || c is '.' or '-' or '_' or ':')) return false;
        }
        return host.Contains('.') || host == "localhost";
    }
}

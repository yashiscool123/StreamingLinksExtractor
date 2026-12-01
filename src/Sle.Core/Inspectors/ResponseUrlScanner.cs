using System.Text;
using System.Text.Json;

namespace Sle.Core.Inspectors;

/// <summary>
/// Reads the server-to-client half of a cleartext HTTP flow and reports the URLs a server hands the
/// application without the application asking for them: the target of a redirect <c>Location</c>, and
/// a channel URL inside a small JSON reply (a Stalker portal's <c>create_link</c>). Without this, a
/// click whose player hands the URL to another program, or fails before it opens the stream, leaves
/// no row at all.
///
/// Only a URL that leaves the origin - another host or another port - is reported. A same-origin
/// redirect is followed on the same connection and becomes a request row anyway, so reporting it
/// here as well would only duplicate it.
///
/// Untrusted input only: a reply that cannot be framed stops the scan, nothing here throws.
/// </summary>
public sealed class ResponseUrlScanner
{
    public readonly record struct InferredUrl(string Url, string Host, string Scheme);

    private const int MaxHeadBytes = 16 * 1024;
    private const int MaxJsonBytes = 8 * 1024;
    private const int MaxUrlsPerReply = 4;
    private const int MaxJsonDepth = 8;
    private const int MaxJsonNodes = 500;

    private static readonly string[] UrlPrefixes = { "http://", "https://" };

    private static readonly HashSet<string> UrlKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        "cmd", "url", "link", "location", "stream", "stream_url", "src", "href"
    };

    // Head and collected body share one buffer, so the bytes that follow a head are consumed in
    // order instead of being dropped.
    private readonly byte[] _buffer = new byte[MaxHeadBytes + MaxJsonBytes];
    private readonly byte[] _json = new byte[MaxJsonBytes];
    private readonly HashSet<string> _seen = new(StringComparer.Ordinal);
    private int _length;
    private bool _headComplete;
    private long _bodyRemaining;
    private bool _collectJson;
    private int _jsonLength;

    /// <summary>The reply is TLS, chunked, compressed or unframed, so nothing further is readable.</summary>
    public bool IsOpaque { get; private set; }

    /// <summary>
    /// Remembers a URL the application requested on this flow, so the reply that offered it does not
    /// turn the same link into a second row.
    /// </summary>
    public void MarkRequested(string url)
    {
        if (url.Length > 0) _seen.Add(url);
    }

    /// <summary>
    /// Consumes server bytes as they arrive. <paramref name="requestHost"/> and
    /// <paramref name="requestPort"/> are the origin the flow's requests went to, which is what
    /// decides whether a handed-over URL stays on the same origin.
    /// </summary>
    public void Feed(ReadOnlySpan<byte> data, string requestHost, int requestPort,
        ICollection<InferredUrl> results)
    {
        if (IsOpaque || data.Length == 0) return;

        if (_length == 0 && !_headComplete && data[0] == 0x16)
        {
            // A TLS record: the reply is secret even though the request was readable.
            IsOpaque = true;
            return;
        }

        // A body that is not collected is skipped straight from the wire, so an HTML page or a
        // segment never has to fit in this scanner.
        if (_headComplete && _bodyRemaining > 0 && !_collectJson)
        {
            var skip = (int)Math.Min(data.Length, _bodyRemaining);
            _bodyRemaining -= skip;
            data = data[skip..];

            if (_bodyRemaining > 0) return;

            Reset();
            if (data.Length == 0) return;
        }

        if (_length + data.Length > _buffer.Length)
        {
            if (!_headComplete)
            {
                IsOpaque = true;   // a head this large is not an HTTP reply we can use
                return;
            }

            // Only a collected JSON body reaches here, and it is bounded by MaxJsonBytes.
            data = data[..(_buffer.Length - _length)];
            if (data.Length == 0) return;
        }

        data.CopyTo(_buffer.AsSpan(_length));
        _length += data.Length;

        Drain(requestHost, requestPort, results);
    }

    /// <summary>Consumes complete heads and bodies already in the buffer, in wire order.</summary>
    private void Drain(string requestHost, int requestPort, ICollection<InferredUrl> results)
    {
        while (!IsOpaque)
        {
            if (!_headComplete)
            {
                var end = _buffer.AsSpan(0, _length).IndexOf("\r\n\r\n"u8);
                if (end < 0) return;

                ParseHead(_buffer.AsSpan(0, end + 4), requestHost, requestPort, results);
                _headComplete = true;
                Consume(end + 4);

                if (IsOpaque) return;
            }

            if (_bodyRemaining <= 0)
            {
                Reset();
                if (_length == 0) return;
                continue;
            }

            var take = (int)Math.Min(_length, _bodyRemaining);

            if (_collectJson && _jsonLength < _json.Length)
            {
                var copy = Math.Min(take, _json.Length - _jsonLength);
                _buffer.AsSpan(0, copy).CopyTo(_json.AsSpan(_jsonLength));
                _jsonLength += copy;
            }

            Consume(take);
            _bodyRemaining -= take;

            if (_bodyRemaining > 0) return;

            if (_collectJson) ExtractJson(requestHost, requestPort, results);
            Reset();

            if (_length == 0) return;
        }
    }

    private void ParseHead(ReadOnlySpan<byte> head, string requestHost, int requestPort,
        ICollection<InferredUrl> results)
    {
        var lines = Encoding.Latin1.GetString(head).Split("\r\n");
        var statusParts = lines[0].Split(' ');

        if (statusParts.Length < 2 || !statusParts[0].StartsWith("HTTP/", StringComparison.Ordinal) ||
            !int.TryParse(statusParts[1], out var status))
        {
            // Not an HTTP reply: nothing here can be framed, so stop reading this flow.
            IsOpaque = true;
            return;
        }

        string? location = null;
        var contentLength = 0L;
        var framed = false;
        var collectJson = false;
        var unframeable = false;

        foreach (var line in lines)
        {
            var colon = line.IndexOf(':');
            if (colon <= 0) continue;

            var name = line[..colon].Trim();
            var value = line[(colon + 1)..].Trim();

            if (name.Equals("Content-Length", StringComparison.OrdinalIgnoreCase))
            {
                long.TryParse(value, out contentLength);
                framed = true;
            }
            else if (name.Equals("Transfer-Encoding", StringComparison.OrdinalIgnoreCase) &&
                     value.Contains("chunked", StringComparison.OrdinalIgnoreCase))
            {
                unframeable = true;
            }
            else if (name.Equals("Content-Encoding", StringComparison.OrdinalIgnoreCase) &&
                     value.Length > 0 && !value.Equals("identity", StringComparison.OrdinalIgnoreCase))
            {
                unframeable = true;
            }
            else if (name.Equals("Location", StringComparison.OrdinalIgnoreCase))
            {
                location = value;
            }
            else if (name.Equals("Content-Type", StringComparison.OrdinalIgnoreCase) &&
                     value.Contains("json", StringComparison.OrdinalIgnoreCase))
            {
                collectJson = true;
            }
        }

        // These statuses never carry a body, whether or not a length was written.
        if (status is 204 or 304) contentLength = 0;
        else if (!framed) unframeable = true;

        if (unframeable) IsOpaque = true;

        if (location is not null && status is >= 300 and < 400)
            Report(location, requestHost, requestPort, results);

        _bodyRemaining = Math.Max(0, contentLength);
        _collectJson = collectJson && !unframeable && _bodyRemaining > 0 &&
                       _bodyRemaining <= MaxJsonBytes;
    }

    private void ExtractJson(string requestHost, int requestPort, ICollection<InferredUrl> results)
    {
        if (_jsonLength == 0) return;

        try
        {
            using var document = JsonDocument.Parse(_json.AsMemory(0, _jsonLength));
            var nodes = 0;
            Walk(document.RootElement, 0, ref nodes, requestHost, requestPort, results);
        }
        catch (Exception)
        {
            // Not JSON we can read: report nothing rather than guess at a URL.
        }
    }

    private void Walk(JsonElement element, int depth, ref int nodes, string requestHost,
        int requestPort, ICollection<InferredUrl> results)
    {
        if (depth > MaxJsonDepth || nodes > MaxJsonNodes || results.Count >= MaxUrlsPerReply) return;

        if (element.ValueKind == JsonValueKind.Object)
        {
            foreach (var property in element.EnumerateObject())
            {
                nodes++;
                if (nodes > MaxJsonNodes) return;

                if (property.Value.ValueKind == JsonValueKind.String && UrlKeys.Contains(property.Name))
                {
                    Report(property.Value.GetString() ?? string.Empty, requestHost, requestPort, results);
                    continue;
                }

                Walk(property.Value, depth + 1, ref nodes, requestHost, requestPort, results);
            }

            return;
        }

        if (element.ValueKind != JsonValueKind.Array) return;

        foreach (var item in element.EnumerateArray())
        {
            nodes++;
            if (nodes > MaxJsonNodes) return;

            Walk(item, depth + 1, ref nodes, requestHost, requestPort, results);
        }
    }

    /// <summary>
    /// Adds one handed-over URL when it is an absolute http(s) link to another origin. A player's
    /// <c>cmd</c> wraps the link in a command line ("ffmpeg http://..."), so the link is cut out of
    /// whatever surrounds it and kept byte for byte from there on.
    /// </summary>
    private void Report(string value, string requestHost, int requestPort,
        ICollection<InferredUrl> results)
    {
        if (results.Count >= MaxUrlsPerReply) return;
        if (!TryTakeUrl(value, out var url)) return;

        if (!PayloadInspector.TrySplitAbsoluteTarget(url, out var scheme, out var authority, out _)) return;
        if (scheme is not ("http" or "https")) return;

        var defaultPort = scheme == "https" ? 443 : 80;
        if (!PayloadInspector.TrySplitAuthority(authority, defaultPort, out var host, out var port)) return;

        // Same origin: the application follows it on this connection, and that becomes a request row.
        if (port == requestPort && string.Equals(host, requestHost, StringComparison.OrdinalIgnoreCase))
            return;

        if (!_seen.Add(url)) return;

        results.Add(new InferredUrl(url, host.ToLowerInvariant(), scheme));
    }

    private static bool TryTakeUrl(string value, out string url)
    {
        url = string.Empty;
        value = value.Trim();

        foreach (var prefix in UrlPrefixes)
        {
            var at = value.IndexOf(prefix, StringComparison.OrdinalIgnoreCase);
            if (at < 0) continue;

            var end = at + prefix.Length;
            while (end < value.Length && !char.IsWhiteSpace(value[end]) &&
                   value[end] is not ('"' or '\'' or '\\' or '}' or ',' or '<' or '>'))
                end++;

            if (end <= at + prefix.Length) continue;

            url = value[at..end];
            return true;
        }

        return false;
    }

    private void Consume(int count)
    {
        if (count <= 0) return;

        if (count >= _length)
        {
            _length = 0;
            return;
        }

        Buffer.BlockCopy(_buffer, count, _buffer, 0, _length - count);
        _length -= count;
    }

    private void Reset()
    {
        _headComplete = false;
        _bodyRemaining = 0;
        _collectJson = false;
        _jsonLength = 0;
    }
}

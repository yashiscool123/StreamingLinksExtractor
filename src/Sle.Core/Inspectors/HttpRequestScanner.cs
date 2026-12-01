namespace Sle.Core.Inspectors;

/// <summary>
/// Reassembles the client-to-server byte stream of one TCP flow and reports every HTTP request
/// head it contains. Keep-alive connections and pipelined requests therefore yield every URL the
/// application asks for, not just the first one, which is what streaming players rely on when they
/// reuse a single connection for a manifest and its segments.
///
/// Untrusted input only: malformed bytes are skipped, nothing here throws.
/// </summary>
public sealed class HttpRequestScanner
{
    private const int MaxBuffered = 64 * 1024;
    private const int MaxHeadBytes = 16 * 1024;
    private const int MaxBodySkip = 4 * 1024 * 1024;

    private static readonly byte[] Http2Preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"u8.ToArray();

    private readonly Action<byte[]>? _headObserver;

    private byte[] _buffer = new byte[16 * 1024];
    private int _length;
    private int _bodyRemaining;
    private bool _tls;
    private bool _http2;

    /// <param name="headObserver">
    /// Receives every complete head this scanner finds, parsed or not, for the diagnostic log. Null
    /// unless that log is on, so no head is copied on the normal path.
    /// </param>
    public HttpRequestScanner(Action<byte[]>? headObserver = null) => _headObserver = headObserver;

    /// <summary>The stream opened with a TLS record, so no request URL is readable in it.</summary>
    public bool IsTls => _tls;

    /// <summary>The stream is a cleartext HTTP/2 connection, whose headers are HPACK-encoded.</summary>
    public bool IsHttp2 => _http2;

    /// <summary>Nothing further can be learned from this stream.</summary>
    public bool IsOpaque => _tls || _http2;

    public void Feed(ReadOnlySpan<byte> data, ICollection<HttpRequestInfo> results)
    {
        if (data.Length == 0 || IsOpaque) return;

        if (_length == 0)
        {
            if (data.Length > 2 && data[0] == 0x16 && data[1] == 0x03)
            {
                _tls = true;
                return;
            }

            if (data.Length >= 4 && data[0] == (byte)'P' && data[1] == (byte)'R' && data[2] == (byte)'I')
            {
                // Only the h2 preface starts with PRI; a request would read "PRI /path HTTP/1.1".
                if (data.Length >= Http2Preface.Length
                    ? data[..Http2Preface.Length].SequenceEqual(Http2Preface)
                    : Http2Preface.AsSpan().StartsWith(data))
                {
                    _http2 = true;
                    return;
                }
            }
        }

        Append(data);
        Drain(results);
    }

    private void Append(ReadOnlySpan<byte> data)
    {
        if (data.Length >= MaxBuffered)
        {
            _length = 0;
            data = data[^MaxBuffered..];
        }
        else if (_length + data.Length > MaxBuffered)
        {
            Trim(MaxBuffered - data.Length);
        }

        if (_length + data.Length > _buffer.Length)
        {
            var size = Math.Max(_length + data.Length, _buffer.Length * 2);
            Array.Resize(ref _buffer, Math.Min(size, MaxBuffered));
        }

        data.CopyTo(_buffer.AsSpan(_length));
        _length += data.Length;
    }

    private void Drain(ICollection<HttpRequestInfo> results)
    {
        while (true)
        {
            if (_bodyRemaining > 0)
            {
                var drop = Math.Min(_bodyRemaining, _length);
                Consume(drop);
                _bodyRemaining -= drop;
                if (_bodyRemaining > 0 || _length == 0) return;
            }

            var span = _buffer.AsSpan(0, _length);
            var end = span.IndexOf("\r\n\r\n"u8);
            if (end < 0)
            {
                // An oversized unterminated head is not a request we can use; keep only its tail.
                if (_length > MaxHeadBytes) Trim(MaxHeadBytes);
                return;
            }

            var headLength = end + 4;

            // The diagnostic log sees the head whether or not the sniffer can parse it: a head it
            // discards is exactly what that log exists to show.
            _headObserver?.Invoke(span[..headLength].ToArray());

            if (PayloadInspector.TryParseRequestHead(span[..headLength], out var info))
            {
                results.Add(info);
                _bodyRemaining = ReadContentLength(span[..headLength]);
                Consume(headLength);
                continue;
            }

            // Body bytes or garbage: skip forward to the next line that starts a request.
            var next = FindNextRequestLine(span, 1);
            if (next < 0)
            {
                if (_length > 4) Trim(4);
                return;
            }

            Consume(next);
        }
    }

    private static int ReadContentLength(ReadOnlySpan<byte> head)
    {
        var text = System.Text.Encoding.Latin1.GetString(head);
        foreach (var header in text.Split("\r\n"))
        {
            var colon = header.IndexOf(':');
            if (colon <= 0) continue;
            if (!header.AsSpan(0, colon).Trim().Equals("Content-Length", StringComparison.OrdinalIgnoreCase))
                continue;
            return int.TryParse(header[(colon + 1)..].Trim(), out var length) && length > 0
                ? Math.Min(length, MaxBodySkip)
                : 0;
        }

        return 0;
    }

    private static int FindNextRequestLine(ReadOnlySpan<byte> data, int start)
    {
        for (var i = start; i + 2 < data.Length; i++)
        {
            if (data[i] != (byte)'\n') continue;

            var p = i + 1;
            var token = 0;
            while (p + token < data.Length && token < 16 && IsTokenLetter(data[p + token])) token++;
            if (token is < 3 or > 8) continue;

            var after = p + token;
            if (after + 1 >= data.Length || data[after] != (byte)' ') continue;

            var targetStart = data[after + 1];
            if (targetStart is not ((byte)'/' or (byte)'*' or (byte)'h')) continue;

            return p;
        }

        return -1;
    }

    private static bool IsTokenLetter(byte value) =>
        value is >= (byte)'A' and <= (byte)'Z' or >= (byte)'a' and <= (byte)'z';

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

    private void Trim(int keep)
    {
        if (keep < 0) keep = 0;
        if (keep >= _length)
        {
            return;
        }

        if (keep > 0)
        {
            Buffer.BlockCopy(_buffer, _length - keep, _buffer, 0, keep);
        }

        _length = keep;
    }
}

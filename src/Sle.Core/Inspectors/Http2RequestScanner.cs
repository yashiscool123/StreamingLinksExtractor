namespace Sle.Core.Inspectors;

/// <summary>
/// Reassembles the client-to-server half of one HTTP/2 connection and reports every request in it.
///
/// HTTP/2 hides the URL in an HPACK-encoded HEADERS frame rather than a request line, so a browser
/// that negotiates h2 through the interceptor would otherwise leave only a host row. Frames are
/// walked without altering a byte: the data still flows straight to the origin.
///
/// Untrusted input only: a malformed connection makes this scanner go quiet, it never throws.
/// </summary>
public sealed class Http2RequestScanner
{
    private const byte FrameHeaders = 0x1;
    private const byte FrameContinuation = 0x9;

    private const byte FlagEndHeaders = 0x4;
    private const byte FlagPadded = 0x8;
    private const byte FlagPriority = 0x20;

    private const int MaxFramePayload = 256 * 1024;
    private const int MaxHeaderBlock = 128 * 1024;
    private const int MaxTrackedStreams = 4096;

    private static readonly byte[] Preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"u8.ToArray();

    private readonly HpackDecoder _decoder = new();
    private readonly HashSet<int> _requestStreams = new();
    private readonly List<byte> _block = new();

    private byte[] _buffer = new byte[16 * 1024];
    private int _length;
    private int _prefaceRead;
    private int _blockStream = -1;

    /// <summary>How many request blocks this scanner has read, for the status line.</summary>
    public int Requests { get; private set; }

    public void Feed(ReadOnlySpan<byte> data, ICollection<HttpRequestInfo> results)
    {
        if (data.Length == 0) return;

        Append(data);
        Drain(results);
    }

    private void Append(ReadOnlySpan<byte> data)
    {
        if (data.Length >= _buffer.Length)
        {
            _length = 0;
            data = data[^_buffer.Length..];
        }
        else if (_length + data.Length > _buffer.Length)
        {
            var keep = _buffer.Length - data.Length;
            if (keep > 0) Buffer.BlockCopy(_buffer, _length - keep, _buffer, 0, keep);
            _length = Math.Max(0, keep);
        }

        data.CopyTo(_buffer.AsSpan(_length));
        _length += data.Length;
    }

    private void Drain(ICollection<HttpRequestInfo> results)
    {
        while (true)
        {
            if (_length == 0) return;

            if (!ConsumePreface()) return;

            if (_length < 9) return;

            var frameLength = (_buffer[0] << 16) | (_buffer[1] << 8) | _buffer[2];
            var type = _buffer[3];
            var flags = _buffer[4];
            var streamId = ((_buffer[5] & 0x7F) << 24) | (_buffer[6] << 16) | (_buffer[7] << 8) | _buffer[8];

            if (frameLength > MaxFramePayload)
            {
                // Not a stream that can be followed any more.
                _length = 0;
                return;
            }

            if (_length < 9 + frameLength) return;

            var payload = _buffer.AsSpan(9, frameLength);
            HandleFrame(type, flags, streamId, payload.ToArray(), results);

            Consume(9 + frameLength);
        }
    }

    /// <summary>
    /// Eats the connection preface byte by byte, so a preface split across reads is still recognised.
    /// Returns false when more bytes are needed; a mismatch means this is not HTTP/2 after all.
    /// </summary>
    private bool ConsumePreface()
    {
        while (_prefaceRead < Preface.Length && _length > 0)
        {
            if (_buffer[0] != Preface[_prefaceRead])
            {
                _length = 0;
                return false;
            }

            Consume(1);
            _prefaceRead++;
        }

        return _prefaceRead == Preface.Length;
    }

    private void HandleFrame(byte type, byte flags, int streamId, byte[] payload,
        ICollection<HttpRequestInfo> results)
    {
        if (type == FrameHeaders)
        {
            var start = 0;

            if ((flags & FlagPadded) != 0)
            {
                if (payload.Length == 0) return;
                start = 1 + payload[0];
            }

            if ((flags & FlagPriority) != 0) start += 5;
            if (start > payload.Length) return;

            if (_block.Count > 0) _block.Clear();

            _block.AddRange(payload.AsSpan(start).ToArray());
            _blockStream = streamId;

            if ((flags & FlagEndHeaders) != 0) Emit(results);
            return;
        }

        if (type == FrameContinuation && _blockStream == streamId)
        {
            if (_block.Count + payload.Length > MaxHeaderBlock)
            {
                _block.Clear();
                _blockStream = -1;
                return;
            }

            _block.AddRange(payload);

            if ((flags & FlagEndHeaders) != 0) Emit(results);
            return;
        }

        // DATA, SETTINGS, WINDOW_UPDATE, PING, RST_STREAM, PUSH_PROMISE and GOAWAY carry no request
        // URL of their own, and the preface already told us this is h2.
    }

    private void Emit(ICollection<HttpRequestInfo> results)
    {
        var streamId = _blockStream;
        var block = _block.ToArray();

        _block.Clear();
        _blockStream = -1;

        if (streamId <= 0) return;

        // A stream's first header block is its request; anything later is trailers.
        if (_requestStreams.Count > MaxTrackedStreams) _requestStreams.Clear();
        if (!_requestStreams.Add(streamId)) return;

        var fields = _decoder.Decode(block);
        if (fields is null) return;

        var method = "GET";
        var path = "/";
        var authority = string.Empty;
        var scheme = "https";
        var headers = new RequestHeaders();

        foreach (var (name, value) in fields)
        {
            switch (name)
            {
                case ":method":
                    method = value;
                    break;
                case ":path":
                    path = value;
                    break;
                case ":authority":
                    authority = value;
                    break;
                case ":scheme":
                    scheme = value;
                    break;
                case ":status":
                    // A response header block on a request stream: nothing to record.
                    return;
                case "host":
                    // HTTP/2 replaces Host with :authority; keep the name out of the header list so
                    // the row does not claim a header the application never sent.
                    if (authority.Length == 0) authority = value;
                    break;
                default:
                    if (name.Length == 0 || name[0] == ':') break;
                    headers.Add(name, value);
                    break;
            }
        }

        // Without an authority there is no URL to build, and a made-up one would be worse than a
        // missing row.
        if (authority.Length == 0) return;

        // The interceptors read the authority from this header, exactly as they do for HTTP/1.1.
        headers.Add("Host", authority);

        results.Add(new HttpRequestInfo(method.ToUpperInvariant(),
            PayloadInspector.BuildUrl(scheme, authority, path), HostOf(authority), scheme, headers));

        Requests++;
    }

    private static string HostOf(string authority)
    {
        if (authority.Length == 0) return string.Empty;

        if (authority[0] == '[')
        {
            var end = authority.IndexOf(']');
            return end > 0 ? authority[..(end + 1)] : authority;
        }

        var colon = authority.LastIndexOf(':');
        return colon > 0 ? authority[..colon] : authority;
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
}

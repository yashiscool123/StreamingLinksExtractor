using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using Sle.App.Services;
using Sle.Core.Inspectors;
using Sle.Core.Models;
using Sle.Core.Storage;

namespace Sle.App.Capture;

/// <summary>
/// Windows capture engine: a loopback HTTP/HTTPS proxy that SLE registers as the per-user system
/// proxy. Every request is attributed to its source process through the TCP owner table.
///
/// Plain HTTP is read head by head: a client that reuses one proxy connection for a manifest and
/// then its segments yields one row per request. CONNECT stays a byte tunnel by design.
///
/// Limit inherent to the approach: applications that ignore the WinINET proxy (some games and
/// Electron shells with their own network stack) are not captured.
/// </summary>
public sealed class WindowsProxyEngine : ICaptureEngine
{
    private const int MaxHeaderBytes = 32 * 1024;
    private const int MaxChunkLineBytes = 1024;
    private const int BufferSize = 16_384;

    private static readonly TimeSpan FirstHeadTimeout = TimeSpan.FromSeconds(20);

    private TcpListener? _listener;
    private CancellationTokenSource _cts = new();
    private Action<CaptureRecord>? _sink;
    private int _port;
    private bool _includeCredentials;
    private TlsInterceptor? _interceptor;

    public string Name => "windows-proxy";

    public bool IsRunning => _listener is not null;

    public Task StartAsync(Action<CaptureRecord> sink)
    {
        _sink = sink;
        _includeCredentials = CaptureHub.Settings.CaptureCredentials;
        _interceptor = CreateInterceptor();
        _port = FindFreePort(8899);
        _listener = new TcpListener(IPAddress.Loopback, _port);
        _listener.Start();
        _cts = new CancellationTokenSource();

        var endpoint = $"127.0.0.1:{_port}";
        SystemProxyConfig.Enable(endpoint, CaptureHub.Settings);
        CaptureHub.SaveSettings();

        _ = Task.Run(() => AcceptLoopAsync(_cts.Token));
        return Task.CompletedTask;
    }

    public Task StopAsync()
    {
        try
        {
            _cts.Cancel();
            _listener?.Stop();
            _listener = null;
            _interceptor?.Dispose();
            _interceptor = null;
            SystemProxyConfig.Restore(CaptureHub.Settings);
            CaptureHub.SaveSettings();
        }
        catch (Exception)
        {
            // ignored
        }

        return Task.CompletedTask;
    }

    /// <summary>
    /// HTTPS decryption is only armed when the user switched it on <em>and</em> the local CA is trusted
    /// by this profile; otherwise capture behaves exactly as before.
    /// </summary>
    private static TlsInterceptor? CreateInterceptor()
    {
        if (!CaptureHub.Settings.TlsInterception) return null;

        try
        {
            var authority = CertificateAuthority.LoadOrCreate(
                Path.Combine(Microsoft.Maui.Storage.FileSystem.AppDataDirectory, "sle.ca.pfx"));

            if (authority.IsTrusted) return new TlsInterceptor(authority);

            authority.Dispose();
            return null;
        }
        catch (Exception)
        {
            return null;
        }
    }

    private static int FindFreePort(int preferred)
    {
        for (var port = preferred; port < preferred + 100; port++)
        {
            try
            {
                var probe = new TcpListener(IPAddress.Loopback, port);
                probe.Start();
                probe.Stop();
                return port;
            }
            catch (SocketException)
            {
                // busy, try the next one
            }
        }

        return preferred;
    }

    private async Task AcceptLoopAsync(CancellationToken token)
    {
        while (!token.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await _listener!.AcceptTcpClientAsync(token);
            }
            catch (Exception)
            {
                return;
            }

            _ = Task.Run(() => HandleClientAsync(client, token), token);
        }
    }

    private async Task HandleClientAsync(TcpClient client, CancellationToken token)
    {
        using var _ = client;
        UpstreamLink? link = null;
        ResponseUrlScanner? linkReplies = null;
        try
        {
            client.NoDelay = true;
            var clientPort = ((IPEndPoint)client.Client.RemoteEndPoint!).Port;
            var owner = TcpOwnerLookup.Resolve(clientPort);

            var stream = client.GetStream();

            // Every head read goes to the diagnostic log when the user turned it on, including one
            // the parser below rejects.
            var headLog = RequestLog.Observer("windows-proxy");

            var head = await ReadHeaderAsync(stream, token, FirstHeadTimeout);
            if (head is null) return;

            headLog?.Invoke(head);

            var text = Encoding.Latin1.GetString(head);
            var parts = text.Split("\r\n")[0].Split(' ');
            if (parts.Length < 3) return;

            var method = parts[0].ToUpperInvariant();

            if (method == "CONNECT")
            {
                await HandleConnectAsync(stream, parts[1], owner, token);
                return;
            }

            // One client connection can carry many requests: parse each head, forward it with the
            // body that belongs to it, then wait for the next one.
            while (head is not null)
            {
                if (!TryBuildPlainRequest(head, out var request)) return;

                if (link is null || !link.IsAlive || !link.Matches(request.HostName, request.Port))
                {
                    if (link is not null) await link.DisposeAsync();

                    var connection = new TcpClient();
                    await connection.ConnectAsync(request.HostName, request.Port, token);
                    connection.NoDelay = true;

                    var relayToken = CancellationTokenSource.CreateLinkedTokenSource(token);

                    // One reply scanner per upstream connection: it reads the replies the client's
                    // requests get back, so a redirect target or a portal's create_link URL is
                    // recorded even when the application never asks for it.
                    var replies = new ResponseUrlScanner();
                    var downstream = RelayAsync(connection.GetStream(), stream, relayToken.Token,
                        sniffSni: false, request.HostName, request.Port, owner, replies);
                    link = new UpstreamLink(connection, relayToken, downstream, request.HostName, request.Port);
                    linkReplies = replies;
                }

                var upstreamStream = link.Stream;
                await upstreamStream.WriteAsync(Encoding.Latin1.GetBytes(request.Head), token);
                Emit(request.Scheme, request.HostName, request.Method, request.Url, owner, request.Headers);
                linkReplies?.MarkRequested(request.Url);
                await ForwardBodyAsync(stream, upstreamStream, request, token);

                // No idle timeout here: a kept-alive connection may legitimately wait for its next
                // request, and Stop cancels the read.
                head = await ReadHeaderAsync(stream, token, timeout: null);
                if (head is not null) headLog?.Invoke(head);
            }
        }
        catch (Exception)
        {
            // A dead connection is not an error worth surfacing.
        }
        finally
        {
            if (link is not null) await link.DisposeAsync();
        }
    }

    private async Task HandleConnectAsync(NetworkStream stream, string target,
        (string App, string ProcessName) owner, CancellationToken token)
    {
        if (!PayloadInspector.TrySplitAuthority(target, 443, out var connectHost, out var connectPort))
            return;

        var connectAuthority = PayloadInspector.BuildAuthority(connectHost, connectPort, 443);

        // Opt-in HTTPS decryption: the destination is authenticated first, and a false answer means
        // the client stream was not touched, so the plain tunnel below still runs as it always has.
        var interceptor = _interceptor;
        if (interceptor is not null &&
            await interceptor.HandleAsync(stream, connectHost, connectPort, connectAuthority,
                (method, url, rowHost, headers) => Emit("https", rowHost, method, url, owner, headers),
                token, RequestLog.Observer("windows-proxy-tls")))
            return;

        using var upstream = new TcpClient();
        await upstream.ConnectAsync(connectHost, connectPort, token);
        upstream.NoDelay = true;

        var upstreamStream = upstream.GetStream();
        await stream.WriteAsync(Encoding.ASCII.GetBytes("HTTP/1.1 200 Connection established\r\n\r\n"), token);

        Emit("https", connectHost, "CONNECT", PayloadInspector.BuildUrl("https", connectAuthority, "/"), owner);

        await Task.WhenAll(
            RelayAsync(stream, upstreamStream, token, sniffSni: true, connectHost, connectPort, owner),
            RelayAsync(upstreamStream, stream, token, sniffSni: false, connectHost, connectPort, owner));
    }

    /// <summary>
    /// One upstream connection shared by the requests of one client connection. Keep-alive is
    /// preserved while the client keeps asking the same authority; a request for another authority
    /// retires it and opens a new one.
    /// </summary>
    private sealed class UpstreamLink : IAsyncDisposable
    {
        private readonly CancellationTokenSource _relayToken;
        private readonly Task _downstream;

        public UpstreamLink(TcpClient client, CancellationTokenSource relayToken, Task downstream,
            string host, int port)
        {
            Client = client;
            _relayToken = relayToken;
            _downstream = downstream;
            Host = host;
            Port = port;
        }

        public TcpClient Client { get; }

        public NetworkStream Stream => Client.GetStream();

        public string Host { get; }

        public int Port { get; }

        /// <summary>False once the server closed the connection, so it cannot serve another request.</summary>
        public bool IsAlive => !_downstream.IsCompleted;

        public bool Matches(string host, int port) =>
            port == Port && string.Equals(host, Host, StringComparison.OrdinalIgnoreCase);

        public async ValueTask DisposeAsync()
        {
            _relayToken.Cancel();

            // Bounded: retiring a connection must never stall the client loop.
            await Task.WhenAny(_downstream, Task.Delay(TimeSpan.FromSeconds(1)));
            _relayToken.Dispose();
            Client.Dispose();
        }
    }

    private readonly record struct PlainRequest(string Scheme, string HostName, int Port, string Method,
        string Url, string Head, long BodyLength, bool Chunked, RequestHeaders Headers);

    /// <summary>
    /// Reads one request head into the absolute URL, the origin to connect to and the head bytes
    /// to forward, with the framing of the body that follows it. Malformed input returns false.
    /// </summary>
    private static bool TryBuildPlainRequest(byte[] head, out PlainRequest request)
    {
        request = default;

        var text = Encoding.Latin1.GetString(head);
        var lines = text.Split("\r\n");
        var parts = lines[0].Split(' ');
        if (parts.Length < 3) return false;

        var method = parts[0].ToUpperInvariant();
        var target = parts[1];

        var headers = PayloadInspector.ParseHeaders(text);

        string scheme = "http", host, path;
        if (PayloadInspector.TrySplitAbsoluteTarget(target, out var absoluteScheme, out var absoluteAuthority,
                out var absolutePath))
        {
            // Raw target, not Uri: the query string keeps its exact bytes and ordering.
            scheme = absoluteScheme;
            host = absoluteAuthority;
            path = absolutePath;
        }
        else
        {
            // An unsupported absolute scheme cannot be rebuilt into a correct link: drop it
            // rather than record a mangled URL.
            if (target.Contains("://", StringComparison.Ordinal)) return false;

            host = headers.Get("Host");
            path = target;
        }

        if (host.Length == 0) return false;
        if (!PayloadInspector.TrySplitAuthority(host, scheme == "https" ? 443 : 80, out var hostName, out var port))
            return false;

        var rewritten = new StringBuilder();
        rewritten.Append(method).Append(' ').Append(path).Append(" HTTP/1.1\r\n");
        foreach (var line in lines.Skip(1))
        {
            if (line.Length == 0) break;
            if (line.StartsWith("Proxy-Connection:", StringComparison.OrdinalIgnoreCase)) continue;
            rewritten.Append(line).Append("\r\n");
        }
        rewritten.Append("\r\n");

        var (bodyLength, chunked) = ReadBodyFraming(headers);

        request = new PlainRequest(scheme, hostName, port, method,
            PayloadInspector.BuildUrl(scheme, host, path), rewritten.ToString(), bodyLength, chunked, headers);
        return true;
    }

    /// <summary>How many bytes of body follow this head, so the next head starts at the right byte.</summary>
    private static (long Length, bool Chunked) ReadBodyFraming(RequestHeaders headers)
    {
        if (headers.Get("Transfer-Encoding").Contains("chunked", StringComparison.OrdinalIgnoreCase))
            return (0, true);

        return long.TryParse(headers.Get("Content-Length"), NumberStyles.None, CultureInfo.InvariantCulture,
            out var length) && length > 0
            ? (length, false)
            : (0, false);
    }

    /// <summary>Forwards the request body verbatim, so the connection stays in sync for the next head.</summary>
    private static async Task ForwardBodyAsync(NetworkStream from, NetworkStream to, PlainRequest request,
        CancellationToken token)
    {
        if (request.Chunked)
        {
            await ForwardChunkedBodyAsync(from, to, token);
            return;
        }

        if (request.BodyLength > 0) await CopyExactAsync(from, to, request.BodyLength, token);
    }

    private static async Task ForwardChunkedBodyAsync(NetworkStream from, NetworkStream to, CancellationToken token)
    {
        var line = new List<byte>(64);

        while (true)
        {
            if (await ReadLineAsync(from, line, token) < 0) return;

            var text = Encoding.Latin1.GetString(line.ToArray(), 0, line.Count - 2);
            var semicolon = text.IndexOf(';');
            if (semicolon >= 0) text = text[..semicolon];
            if (!long.TryParse(text.Trim(), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var size) ||
                size < 0)
                return;

            await to.WriteAsync(line.ToArray(), token);

            if (size == 0)
            {
                // Trailer section, forwarded verbatim until its blank line.
                while (true)
                {
                    if (await ReadLineAsync(from, line, token) < 0) return;
                    await to.WriteAsync(line.ToArray(), token);
                    if (line.Count == 2) return;
                }
            }

            await CopyExactAsync(from, to, size, token);
            await CopyExactAsync(from, to, 2, token); // CRLF that closes the chunk
        }
    }

    /// <summary>Reads one CRLF-terminated line, returning its byte count or -1 on end of stream.</summary>
    private static async Task<int> ReadLineAsync(NetworkStream stream, List<byte> line, CancellationToken token)
    {
        line.Clear();
        var one = new byte[1];

        while (line.Count <= MaxChunkLineBytes)
        {
            var read = await stream.ReadAsync(one, token);
            if (read <= 0) return -1;

            line.Add(one[0]);
            if (line.Count >= 2 && line[^2] == (byte)'\r' && line[^1] == (byte)'\n') return line.Count;
        }

        return -1;
    }

    private static async Task CopyExactAsync(NetworkStream from, NetworkStream to, long count,
        CancellationToken token)
    {
        var buffer = new byte[BufferSize];

        while (count > 0)
        {
            var read = await from.ReadAsync(buffer.AsMemory(0, (int)Math.Min(buffer.Length, count)), token);
            if (read <= 0) throw new IOException("The client closed before the request body was complete.");

            await to.WriteAsync(buffer.AsMemory(0, read), token);
            count -= read;
        }
    }

    private async Task RelayAsync(NetworkStream from, NetworkStream to, CancellationToken token,
        bool sniffSni, string connectHost, int connectPort, (string App, string ProcessName) owner,
        ResponseUrlScanner? responses = null)
    {
        var buffer = new byte[BufferSize];
        var sniffed = false;
        var inferred = responses is null ? null : new List<ResponseUrlScanner.InferredUrl>();

        try
        {
            while (!token.IsCancellationRequested)
            {
                var read = await from.ReadAsync(buffer, token);
                if (read <= 0) break;

                if (sniffSni && !sniffed)
                {
                    sniffed = true;
                    if (PayloadInspector.TryParseTlsServerName(buffer.AsSpan(0, read), out var sni) &&
                        !string.Equals(sni, connectHost, StringComparison.OrdinalIgnoreCase))
                    {
                        Emit("https", sni, "CONNECT", PayloadInspector.BuildUrl("https",
                            PayloadInspector.BuildAuthority(sni, connectPort, 443), "/"), owner);
                    }
                }

                if (responses is not null && inferred is not null)
                {
                    inferred.Clear();
                    responses.Feed(buffer.AsSpan(0, read), connectHost, connectPort, inferred);

                    foreach (var url in inferred)
                        Emit(url.Scheme, url.Host, "GET", url.Url, owner);
                }

                await to.WriteAsync(buffer.AsMemory(0, read), token);
            }
        }
        catch (Exception)
        {
            // Connection closed by either side.
        }
    }

    private void Emit(string scheme, string host, string method, string url,
        (string App, string ProcessName) owner, RequestHeaders? headers = null)
    {
        var record = new CaptureRecord
        {
            TimestampUtc = DateTimeOffset.UtcNow,
            LastSeenUtc = DateTimeOffset.UtcNow,
            Application = owner.App,
            ProcessId = owner.ProcessName,
            Host = host,
            Scheme = scheme,
            Method = method,
            Url = url,
            Engine = "windows-proxy"
        };

        // A CONNECT tunnel exposes no request headers; a plain request does.
        if (headers is not null) RequestDetails.Apply(record, headers, _includeCredentials);

        _sink?.Invoke(record);
    }

    /// <summary>
    /// Reads one request head. The optional timeout only guards the first head, so a half-open
    /// connection does not pin a task; later heads wait for the client indefinitely.
    /// </summary>
    private static async Task<byte[]?> ReadHeaderAsync(NetworkStream stream, CancellationToken token,
        TimeSpan? timeout)
    {
        var buffer = new List<byte>(1024);
        var one = new byte[1];

        CancellationTokenSource? idle = null;
        if (timeout is not null)
        {
            idle = CancellationTokenSource.CreateLinkedTokenSource(token);
            idle.CancelAfter(timeout.Value);
        }

        var readToken = idle?.Token ?? token;

        try
        {
            while (buffer.Count < MaxHeaderBytes)
            {
                int read;
                try
                {
                    read = await stream.ReadAsync(one, readToken);
                }
                catch (OperationCanceledException) when (!token.IsCancellationRequested)
                {
                    return null;
                }

                if (read <= 0) return null;
                buffer.Add(one[0]);

                if (buffer.Count >= 4)
                {
                    var n = buffer.Count;
                    if (buffer[n - 4] == (byte)'\r' && buffer[n - 3] == (byte)'\n' &&
                        buffer[n - 2] == (byte)'\r' && buffer[n - 1] == (byte)'\n')
                    {
                        return buffer.ToArray();
                    }
                }
            }

            return null;
        }
        finally
        {
            idle?.Dispose();
        }
    }
}

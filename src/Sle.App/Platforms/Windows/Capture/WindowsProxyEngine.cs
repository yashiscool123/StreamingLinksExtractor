using System.Net;
using System.Net.Sockets;
using System.Text;
using Sle.App.Services;
using Sle.Core.Inspectors;
using Sle.Core.Models;

namespace Sle.App.Capture;

/// <summary>
/// Windows capture engine: a loopback HTTP/HTTPS proxy that SLE registers as the per-user system
/// proxy. Every request is attributed to its source process through the TCP owner table.
///
/// Limit inherent to the approach: applications that ignore the WinINET proxy (some games and
/// Electron shells with their own network stack) are not captured.
/// </summary>
public sealed class WindowsProxyEngine : ICaptureEngine
{
    private const int MaxHeaderBytes = 32 * 1024;

    private TcpListener? _listener;
    private CancellationTokenSource _cts = new();
    private Action<CaptureRecord>? _sink;
    private int _port;
    private bool _includeCredentials;

    public string Name => "windows-proxy";

    public bool IsRunning => _listener is not null;

    public Task StartAsync(Action<CaptureRecord> sink)
    {
        _sink = sink;
        _includeCredentials = CaptureHub.Settings.CaptureCredentials;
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
            SystemProxyConfig.Restore(CaptureHub.Settings);
            CaptureHub.SaveSettings();
        }
        catch (Exception)
        {
            // ignored
        }

        return Task.CompletedTask;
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
        TcpClient? upstream = null;
        try
        {
            client.NoDelay = true;
            var clientPort = ((IPEndPoint)client.Client.RemoteEndPoint!).Port;
            var owner = TcpOwnerLookup.Resolve(clientPort);

            var stream = client.GetStream();
            var head = await ReadHeaderAsync(stream, token);
            if (head is null) return;

            var text = Encoding.Latin1.GetString(head);
            var firstLine = text.Split("\r\n")[0];
            var parts = firstLine.Split(' ');
            if (parts.Length < 3) return;

            var method = parts[0].ToUpperInvariant();
            var target = parts[1];

            if (method == "CONNECT")
            {
                if (!PayloadInspector.TrySplitAuthority(target, 443, out var connectHost, out var connectPort))
                    return;

                upstream = new TcpClient();
                await upstream.ConnectAsync(connectHost, connectPort, token);
                upstream.NoDelay = true;

                var upstreamStream = upstream.GetStream();
                await stream.WriteAsync(Encoding.ASCII.GetBytes("HTTP/1.1 200 Connection established\r\n\r\n"), token);

                var connectAuthority = connectPort == 443 ? connectHost : $"{connectHost}:{connectPort}";
                Emit("https", connectHost, "CONNECT",
                    PayloadInspector.BuildUrl("https", connectAuthority, "/"), owner);

                await Task.WhenAll(
                    RelayAsync(stream, upstreamStream, token, sniffSni: true, connectHost, owner),
                    RelayAsync(upstreamStream, stream, token, sniffSni: false, connectHost, owner));

                return;
            }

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
                if (target.Contains("://", StringComparison.Ordinal)) return;

                host = headers.Get("Host");
                path = target;
            }

            if (host.Length == 0) return;
            if (!PayloadInspector.TrySplitAuthority(host, scheme == "https" ? 443 : 80, out var hostName, out var port))
                return;

            upstream = new TcpClient();
            await upstream.ConnectAsync(hostName, port, token);
            upstream.NoDelay = true;

            var rewritten = new StringBuilder();
            rewritten.Append(method).Append(' ').Append(path).Append(" HTTP/1.1\r\n");
            foreach (var line in text.Split("\r\n").Skip(1))
            {
                if (line.Length == 0) break;
                if (line.StartsWith("Proxy-Connection:", StringComparison.OrdinalIgnoreCase)) continue;
                rewritten.Append(line).Append("\r\n");
            }
            rewritten.Append("\r\n");

            var upstreamStream2 = upstream.GetStream();
            await upstreamStream2.WriteAsync(Encoding.Latin1.GetBytes(rewritten.ToString()), token);

            Emit(scheme, hostName, method, PayloadInspector.BuildUrl(scheme, host, path), owner, headers);

            await Task.WhenAll(
                RelayAsync(stream, upstreamStream2, token, false, hostName, owner),
                RelayAsync(upstreamStream2, stream, token, false, hostName, owner));
        }
        catch (Exception)
        {
            // A dead connection is not an error worth surfacing.
        }
        finally
        {
            upstream?.Dispose();
        }
    }

    private async Task RelayAsync(NetworkStream from, NetworkStream to, CancellationToken token,
        bool sniffSni, string connectHost, (string App, string ProcessName) owner)
    {
        var buffer = new byte[16_384];
        var sniffed = false;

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
                        Emit("https", sni, "CONNECT", PayloadInspector.BuildUrl("https", sni, "/"), owner);
                    }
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

    private static async Task<byte[]?> ReadHeaderAsync(NetworkStream stream, CancellationToken token)
    {
        var buffer = new List<byte>(1024);
        var one = new byte[1];
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
        timeout.CancelAfter(TimeSpan.FromSeconds(20));

        while (buffer.Count < MaxHeaderBytes)
        {
            var read = await stream.ReadAsync(one, timeout.Token);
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

}

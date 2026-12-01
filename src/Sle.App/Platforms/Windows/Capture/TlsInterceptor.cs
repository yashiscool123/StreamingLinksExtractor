using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Sle.Core.Inspectors;
using Sle.Core.Storage;

namespace Sle.App.Capture;

/// <summary>
/// Opt-in HTTPS decryption for one CONNECT tunnel.
///
/// The destination is authenticated <em>first</em>, against the machine's normal trust rules, and the
/// client is only answered once that succeeded. A destination SLE cannot vouch for therefore falls
/// back to the plain byte tunnel instead of being weakened. After the client handshake the decrypted
/// client stream is scanned exactly like a cleartext connection, so every request head in it becomes
/// a row with its full path and query string.
/// </summary>
internal sealed class TlsInterceptor : IDisposable
{
    // h2 first, HTTP/1.1 behind it: a browser speaks h2 when it can, and an origin that does not
    // offer it picks the second.
    private static readonly List<SslApplicationProtocol> H2ThenHttp11 = new()
    {
        SslApplicationProtocol.Http2, SslApplicationProtocol.Http11
    };

    private static readonly List<SslApplicationProtocol> Http11Only =
        new() { SslApplicationProtocol.Http11 };

    private readonly CertificateAuthority _authority;
    private readonly Func<X509Certificate?, X509Chain?, SslPolicyErrors, bool>? _upstreamPolicy;

    public TlsInterceptor(CertificateAuthority authority,
        Func<X509Certificate?, X509Chain?, SslPolicyErrors, bool>? upstreamPolicy = null)
    {
        _authority = authority;
        _upstreamPolicy = upstreamPolicy;
    }

    /// <summary>
    /// Intercepts the tunnel, or returns false <em>before reading a single client byte</em> when the
    /// destination cannot be authenticated, so the caller can still relay it untouched.
    /// </summary>
    public async Task<bool> HandleAsync(NetworkStream client, string host, int port,
        string fallbackAuthority, Action<string, string, string, RequestHeaders?> emit,
        CancellationToken token, Action<byte[]>? headLog = null)
    {
        var upstream = await ConnectOriginAsync(host, port, H2ThenHttp11, token);
        if (upstream is null) return false;

        var (origin, originTls) = upstream.Value;

        try
        {
            await client.WriteAsync(
                Encoding.ASCII.GetBytes("HTTP/1.1 200 Connection established\r\n\r\n"), token);
        }
        catch (Exception)
        {
            await originTls.DisposeAsync();
            origin.Dispose();
            return true;
        }

        // The client may only be offered what the destination agreed to: relaying HTTP/2 bytes to an
        // origin that chose HTTP/1.1 (or the reverse) would break the connection outright.
        var originIsHttp2 = originTls.NegotiatedApplicationProtocol == SslApplicationProtocol.Http2;

        var sniHost = host;

        var clientTls = new SslStream(client, leaveInnerStreamOpen: true);

        try
        {
            try
            {
                await clientTls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                {
                    ServerCertificateSelectionCallback = (_, name) =>
                    {
                        if (!string.IsNullOrWhiteSpace(name)) sniHost = name;
                        return _authority.GetLeaf(sniHost);
                    },
                    EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                    ClientCertificateRequired = false,
                    CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                    ApplicationProtocols = originIsHttp2 ? H2ThenHttp11 : Http11Only
                }, token);
            }
            catch (Exception)
            {
                // The application refused our certificate (pinning, or the CA is not trusted). The
                // only true statement left about this connection is the host it was opened to.
                emit("CONNECT", PayloadInspector.BuildUrl("https", fallbackAuthority, "/"), host, null);
                return true;
            }

            var clientIsHttp2 = clientTls.NegotiatedApplicationProtocol == SslApplicationProtocol.Http2;

            // A client that only speaks HTTP/1.1 cannot be carried by the h2 session the destination
            // opened. Nothing has been sent to that destination yet, so it is re-opened with HTTP/1.1
            // alone; relaying the mismatch instead would corrupt the stream on both sides.
            if (originIsHttp2 && !clientIsHttp2)
            {
                var http11 = await ConnectOriginAsync(host, port, Http11Only, token);

                if (http11 is null ||
                    http11.Value.Tls.NegotiatedApplicationProtocol != SslApplicationProtocol.Http11)
                {
                    // The destination insists on h2 and this client cannot speak it: record the one
                    // fact that is still true and close, rather than pass bytes it cannot parse.
                    if (http11 is not null)
                    {
                        await http11.Value.Tls.DisposeAsync();
                        http11.Value.Socket.Dispose();
                    }

                    emit("CONNECT", PayloadInspector.BuildUrl("https", fallbackAuthority, "/"), sniHost,
                        null);
                    return true;
                }

                await originTls.DisposeAsync();
                origin.Dispose();
                (origin, originTls) = http11.Value;
            }

            await PumpAsync(clientTls, originTls, sniHost, fallbackAuthority, emit, token, headLog,
                clientIsHttp2);
        }
        finally
        {
            await clientTls.DisposeAsync();
            await originTls.DisposeAsync();
            origin.Dispose();
        }

        return true;
    }

    /// <summary>
    /// Opens and authenticates one connection to the destination with exactly the protocols it is
    /// allowed to agree to, or returns null when it could not be authenticated at all.
    /// </summary>
    private async Task<(TcpClient Socket, SslStream Tls)?> ConnectOriginAsync(string host, int port,
        List<SslApplicationProtocol> protocols, CancellationToken token)
    {
        var socket = new TcpClient();
        SslStream? tls = null;

        try
        {
            await socket.ConnectAsync(host, port, token);
            socket.NoDelay = true;

            tls = new SslStream(socket.GetStream(), leaveInnerStreamOpen: false,
                (_, certificate, chain, errors) =>
                    _upstreamPolicy?.Invoke(certificate, chain, errors) ?? errors == SslPolicyErrors.None);

            await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = host,
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                ApplicationProtocols = protocols
            }, token);

            return (socket, tls);
        }
        catch (Exception)
        {
            // The destination could not be reached or its certificate did not validate: never
            // impersonate it, relay it as before.
            await (tls?.DisposeAsync() ?? ValueTask.CompletedTask);
            socket.Dispose();
            return null;
        }
    }

    private static async Task PumpAsync(SslStream clientTls, SslStream originTls, string sniHost,
        string fallbackAuthority, Action<string, string, string, RequestHeaders?> emit,
        CancellationToken token, Action<byte[]>? headLog, bool http2)
    {
        var scanner = new HttpRequestScanner(headLog);

        // A browser that negotiated h2 sends its URLs in HPACK header blocks, not in a request line.
        var h2 = http2 ? new Http2RequestScanner() : null;
        var requests = new List<HttpRequestInfo>();
        var reported = false;

        // Either direction ending stops both, so a client that goes away does not leave a task
        // parked on a destination that is still open.
        using var pump = CancellationTokenSource.CreateLinkedTokenSource(token);

        var downstream = Task.Run(async () =>
        {
            var buffer = new byte[16_384];
            try
            {
                while (!pump.IsCancellationRequested)
                {
                    var read = await originTls.ReadAsync(buffer, pump.Token);
                    if (read <= 0) break;

                    await clientTls.WriteAsync(buffer.AsMemory(0, read), pump.Token);
                }
            }
            catch (Exception)
            {
                // Either side closed.
            }
            finally
            {
                pump.Cancel();
            }
        }, pump.Token);

        var buffer = new byte[16_384];

        try
        {
            while (!pump.IsCancellationRequested)
            {
                int read;
                try
                {
                    read = await clientTls.ReadAsync(buffer, pump.Token);
                }
                catch (Exception)
                {
                    break;
                }

                if (read <= 0) break;

                if (h2 is not null) h2.Feed(buffer.AsSpan(0, read), requests);
                else scanner.Feed(buffer.AsSpan(0, read), requests);

                foreach (var request in requests)
                {
                    EmitRequest(request, sniHost, fallbackAuthority, emit);
                    reported = true;
                }

                requests.Clear();

                try
                {
                    await originTls.WriteAsync(buffer.AsMemory(0, read), pump.Token);
                }
                catch (Exception)
                {
                    break;
                }
            }
        }
        catch (Exception)
        {
            // Connection torn down mid-stream.
        }
        finally
        {
            pump.Cancel();
        }

        // Nothing readable went through (HTTP/2, a non-HTTP protocol): at least keep the host row.
        if (!reported)
            emit("CONNECT", PayloadInspector.BuildUrl("https", fallbackAuthority, "/"), sniHost, null);

        try
        {
            await downstream;
        }
        catch (Exception)
        {
            // ignored
        }
    }

    /// <summary>
    /// Records one decrypted request with the authority the application itself used, so the path and
    /// query string are exactly what was asked for.
    /// </summary>
    private static void EmitRequest(HttpRequestInfo request, string sniHost, string fallbackAuthority,
        Action<string, string, string, RequestHeaders?> emit)
    {
        var hostHeader = request.Headers.Get("Host");
        var authority = string.IsNullOrEmpty(hostHeader) ? fallbackAuthority : hostHeader;

        if (!PayloadInspector.TrySplitAbsoluteTarget(request.Target, out _, out _, out var pathAndQuery))
            pathAndQuery = "/";

        var host = string.IsNullOrEmpty(request.Host) ? sniHost : request.Host;

        emit(request.Method, PayloadInspector.BuildUrl("https", authority, pathAndQuery), host,
            request.Headers);
    }

    public void Dispose() => _authority.Dispose();
}

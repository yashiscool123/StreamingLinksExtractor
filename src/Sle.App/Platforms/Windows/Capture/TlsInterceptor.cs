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
        var origin = new TcpClient();

        try
        {
            await origin.ConnectAsync(host, port, token);
            origin.NoDelay = true;
        }
        catch (Exception)
        {
            origin.Dispose();
            return false;
        }

        var originTls = new SslStream(origin.GetStream(), leaveInnerStreamOpen: false,
            (_, certificate, chain, errors) =>
                _upstreamPolicy?.Invoke(certificate, chain, errors) ?? errors == SslPolicyErrors.None);

        try
        {
            await originTls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = host,
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck
            }, token);
        }
        catch (Exception)
        {
            // The real certificate did not validate: never impersonate it, relay it as before.
            await originTls.DisposeAsync();
            origin.Dispose();
            return false;
        }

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

        var sniHost = host;

        var clientTls = new SslStream(client, leaveInnerStreamOpen: true);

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
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck
            }, token);
        }
        catch (Exception)
        {
            // The application refused our certificate (pinning, or the CA is not trusted). The only
            // true statement left about this connection is the host it was opened to.
            emit("CONNECT", PayloadInspector.BuildUrl("https", fallbackAuthority, "/"), host, null);

            await clientTls.DisposeAsync();
            await originTls.DisposeAsync();
            origin.Dispose();
            return true;
        }

        try
        {
            await PumpAsync(clientTls, originTls, sniHost, fallbackAuthority, emit, token, headLog);
        }
        finally
        {
            await clientTls.DisposeAsync();
            await originTls.DisposeAsync();
            origin.Dispose();
        }

        return true;
    }

    private static async Task PumpAsync(SslStream clientTls, SslStream originTls, string sniHost,
        string fallbackAuthority, Action<string, string, string, RequestHeaders?> emit,
        CancellationToken token, Action<byte[]>? headLog)
    {
        var scanner = new HttpRequestScanner(headLog);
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

                scanner.Feed(buffer.AsSpan(0, read), requests);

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

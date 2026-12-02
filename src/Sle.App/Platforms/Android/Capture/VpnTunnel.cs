using System.Collections.Concurrent;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using Sle.Core.Inspectors;
using Sle.Core.Models;
using Sle.Core.Storage;
using Sle.Core.Tls;

namespace Sle.App.Capture;

/// <summary>
/// A minimal user-space TCP/UDP stack over the VPN TUN device.
///
/// For every TCP flow the client opens, the tunnel terminates the handshake locally and opens a
/// real (protected) socket to the original destination. Payloads are forwarded both ways and every
/// cleartext HTTP request head in the flow is inspected, so a keep-alive connection that streams a
/// manifest and then its segments yields each URL once, complete with path, query and port.
///
/// UDP is relayed as well, through one protected socket per endpoint, so DNS, QUIC and voice
/// traffic keeps flowing: switching capture on must not take the device offline.
///
/// Known limits, by design of TLS: HTTPS paths stay encrypted. For TLS flows the row records the
/// server name (SNI) and the scheme, which is the streaming host the app contacted.
/// </summary>
internal sealed class VpnTunnel
{
    private readonly Func<int, bool> _protect;
    private readonly Stream _upstream;
    private readonly Stream _downstream;
    private readonly Action<CaptureRecord> _emit;
    private readonly Action<string> _log;
    private readonly bool _includeCredentials;
    private readonly CancellationTokenSource _cts = new();

    private readonly ConcurrentDictionary<long, TcpFlow> _flows = new();
    private readonly ConcurrentDictionary<long, UdpFlow> _udpFlows = new();

    /// <summary>Per-endpoint QUIC drop decisions, so one owner lookup covers a whole connection.</summary>
    private readonly ConcurrentDictionary<long, bool> _quicDecisions = new();

    /// <summary>Applications already reported in the status line, so the log is not flooded.</summary>
    private readonly ConcurrentDictionary<string, byte> _quicLogged = new();
    private readonly object _writeGate = new();

    /// <summary>Upper bound on concurrent intercepted TCP flows (memory guard on low-RAM TV boxes).</summary>
    private const int MaxFlows = 4096;

    /// <summary>Upper bound on relayed UDP endpoints, and how long an idle one stays open.</summary>
    private const int MaxUdpFlows = 512;

    /// <summary>
    /// The resolver address the VPN builder advertises; queries to it are the tunnel's own. It is
    /// written in network order (10.8.0.2 is <c>0x0A080002</c>), the encoding <see cref="PacketUtil.ReadU32"/>
    /// returns for a header, so it can be compared with a destination read from a packet.
    /// </summary>
    private const uint TunnelDnsAddress = 0x0A080002;

    /// <summary>Bound on cached QUIC decisions; past it the lookup runs per datagram.</summary>
    private const int MaxQuicDecisions = 4096;

    private static readonly TimeSpan UdpIdleTimeout = TimeSpan.FromSeconds(60);

    /// <summary>
    /// ALPN offered to a destination, and the one used when the application cannot speak what the
    /// destination chooses.
    /// </summary>
    private static readonly List<SslApplicationProtocol> H2ThenHttp11 = new()
    {
        SslApplicationProtocol.Http2, SslApplicationProtocol.Http11
    };

    private static readonly List<SslApplicationProtocol> Http11Only =
        new() { SslApplicationProtocol.Http11 };

    private readonly List<IPAddress> _resolvers = new();
    private readonly byte[] _buffer = new byte[65_536];
    private readonly VpnTlsOptions? _tlsOptions;

    public VpnTunnel(Stream upstream, Stream downstream, Func<int, bool> protect,
        Action<CaptureRecord> emit, Action<string> log, IEnumerable<IPAddress>? resolvers,
        bool includeCredentials, VpnTlsOptions? tls = null)
    {
        _upstream = upstream;
        _downstream = downstream;
        _protect = protect;
        _emit = emit;
        _log = log;
        _includeCredentials = includeCredentials;
        _tlsOptions = tls;
        if (resolvers is not null) _resolvers.AddRange(resolvers);
        if (_resolvers.Count == 0) _resolvers.Add(IPAddress.Parse("1.1.1.1"));
    }

    public void Start()
    {
        var thread = new Thread(ReadLoop)
        {
            IsBackground = true,
            Name = "sle-tun-read"
        };
        thread.Start();
    }

    public void Stop()
    {
        _cts.Cancel();
        foreach (var flow in _flows.Values) flow.Close();
        _flows.Clear();
        foreach (var flow in _udpFlows.Values) flow.Close();
        _udpFlows.Clear();
    }

    private void ReadLoop()
    {
        while (!_cts.IsCancellationRequested)
        {
            int read;
            try
            {
                read = _upstream.Read(_buffer, 0, _buffer.Length);
            }
            catch (Exception)
            {
                return;
            }

            if (read <= 0)
            {
                Thread.Sleep(1);
                continue;
            }

            try
            {
                HandlePacket(_buffer.AsSpan(0, read));
            }
            catch (Exception ex)
            {
                _log("packet: " + ex.Message);
            }
        }
    }

    private void HandlePacket(ReadOnlySpan<byte> packet)
    {
        if (packet.Length < 20) return;
        if ((packet[0] >> 4) != 4) return;

        var headerLength = (packet[0] & 0x0F) * 4;
        if (headerLength < 20 || packet.Length < headerLength) return;

        var totalLength = (int)PacketUtil.ReadU16(packet, 2);
        if (totalLength < headerLength || totalLength > packet.Length) totalLength = packet.Length;

        var protocol = packet[9];
        var srcIp = PacketUtil.ReadU32(packet, 12);
        var dstIp = PacketUtil.ReadU32(packet, 16);
        var body = packet[..totalLength];

        switch (protocol)
        {
            case 6:
                HandleTcp(body, headerLength, srcIp, dstIp);
                break;
            case 17:
                HandleUdp(body, headerLength, srcIp, dstIp);
                break;
        }
    }

    private void HandleTcp(ReadOnlySpan<byte> packet, int headerLength, uint srcIp, uint dstIp)
    {
        if (packet.Length < headerLength + 20) return;

        var srcPort = PacketUtil.ReadU16(packet, headerLength);
        var dstPort = PacketUtil.ReadU16(packet, headerLength + 2);
        var seq = PacketUtil.ReadU32(packet, headerLength + 4);
        var dataOffset = (packet[headerLength + 12] >> 4) * 4;
        var flags = packet[headerLength + 13];

        var payloadStart = headerLength + dataOffset;
        if (payloadStart > packet.Length) return;
        var payload = packet[payloadStart..];

        var key = FlowKey(srcIp, srcPort, dstIp, dstPort);

        if ((flags & PacketUtil.FlagSyn) != 0 && (flags & PacketUtil.FlagAck) == 0)
        {
            if (_flows.ContainsKey(key)) return;
            if (_flows.Count >= MaxFlows) return;

            var flow = new TcpFlow(this, srcIp, dstIp, srcPort, dstPort, seq);
            _flows[key] = flow;

            var app = AndroidAppResolver.Resolve(
                PacketUtil.ToAddress(srcIp), srcPort,
                PacketUtil.ToAddress(dstIp), dstPort);
            flow.Application = app.App;
            flow.Package = app.Package;
            flow.EnableInterception(_tlsOptions);

            flow.Open();
            return;
        }

        if (!_flows.TryGetValue(key, out var existing)) return;

        if ((flags & PacketUtil.FlagRst) != 0)
        {
            _flows.TryRemove(key, out _);
            existing.Close();
            return;
        }

        if (payload.Length > 0)
            existing.OnClientData(seq, payload.ToArray());

        if ((flags & PacketUtil.FlagFin) != 0)
        {
            _flows.TryRemove(key, out _);
            existing.OnClientFin();
        }
    }

    private void HandleUdp(ReadOnlySpan<byte> packet, int headerLength, uint srcIp, uint dstIp)
    {
        if (packet.Length < headerLength + 8) return;

        var srcPort = PacketUtil.ReadU16(packet, headerLength);
        var dstPort = PacketUtil.ReadU16(packet, headerLength + 2);
        var length = PacketUtil.ReadU16(packet, headerLength + 4);
        if (length < 8 || headerLength + length > packet.Length) return;

        var payload = packet.Slice(headerLength + 8, length - 8).ToArray();
        var key = FlowKey(srcIp, srcPort, dstIp, dstPort);

        // Reuse the endpoint's relay so every reply the server sends is delivered, not just the
        // first one: a fresh socket per datagram breaks QUIC and anything that answers more than
        // once.
        if (_udpFlows.TryGetValue(key, out var existing))
        {
            existing.Send(payload);
            return;
        }

        // QUIC would carry the URL past the interceptor unread. Dropping it for the applications the
        // user chose to decrypt makes the client fall back to TLS over TCP, which it can read.
        if (DropsQuic(srcIp, srcPort, dstIp, dstPort)) return;

        if (_udpFlows.Count >= MaxUdpFlows && !EvictIdleUdp()) return;

        UdpFlow flow;
        try
        {
            flow = new UdpFlow(this, key, srcIp, dstIp, srcPort, dstPort, RelayTarget(dstIp, dstPort));
        }
        catch (Exception ex)
        {
            _log("udp relay: " + ex.Message);
            return;
        }

        if (!_udpFlows.TryAdd(key, flow))
        {
            flow.Close();
            return;
        }

        flow.Send(payload);
    }

    /// <summary>
    /// True when this datagram is QUIC belonging to an application selected for decryption and the
    /// user asked for QUIC to be dropped. Decided once per endpoint and cached: a QUIC connection
    /// sends many datagrams and the owner lookup is not free. The decision is never cached for an
    /// application outside the selection, so ticking another app later does not need a restart of
    /// its flow.
    /// </summary>
    private bool DropsQuic(uint srcIp, int srcPort, uint dstIp, int dstPort)
    {
        var options = _tlsOptions;
        if (options is null || !options.ForceTcpForQuic || dstPort != 443) return false;

        var key = FlowKey(srcIp, srcPort, dstIp, dstPort);
        if (_quicDecisions.TryGetValue(key, out var cached)) return cached;

        var app = AndroidAppResolver.Resolve(
            PacketUtil.ToAddress(srcIp), srcPort,
            PacketUtil.ToAddress(dstIp), dstPort, protocol: 17);

        var drop = options.Packages.Contains(app.Package);

        if (_quicDecisions.Count < MaxQuicDecisions) _quicDecisions[key] = drop;

        if (drop && _quicLogged.TryAdd(app.Package, 0))
            _log("quic dropped for " + app.Package + " -> TLS over TCP, so its URLs stay readable");

        return drop;
    }

    /// <summary>Frees relays that have been idle past <see cref="UdpIdleTimeout"/>.</summary>
    private bool EvictIdleUdp()
    {
        var cutoff = Environment.TickCount64 - (long)UdpIdleTimeout.TotalMilliseconds;
        var freed = false;

        foreach (var pair in _udpFlows)
        {
            if (pair.Value.LastActivity > cutoff) continue;
            if (!_udpFlows.TryRemove(pair.Key, out var flow)) continue;
            flow.Close();
            freed = true;
        }

        return freed;
    }

    /// <summary>
    /// The address one datagram is relayed to. Only DNS is re-targeted: a query aimed at a private
    /// resolver (the tunnel's own 10.8.0.2, a router, 0.0.0.0) goes to the physical resolver, because
    /// a private resolver is not reachable from inside the tunnel. Everything else keeps the
    /// destination and the port the application named — sending QUIC, a game's UDP or a voice call to
    /// the resolver's address on that same port would never reach the server it is talking to.
    /// </summary>
    private IPAddress RelayTarget(uint dstIp, int dstPort)
    {
        var destination = PacketUtil.ToAddress(dstIp);

        // A query sent straight to a public resolver keeps its own destination.
        if (dstPort != 53 || (dstIp != 0 && dstIp != TunnelDnsAddress && !IsPrivate(destination)))
            return destination;

        return _resolvers[0];
    }

    private static bool IsPrivate(IPAddress address)
    {
        var bytes = address.GetAddressBytes();
        return bytes[0] == 10
               || (bytes[0] == 172 && bytes[1] >= 16 && bytes[1] <= 31)
               || (bytes[0] == 192 && bytes[1] == 168)
               || bytes[0] == 127;
    }

    internal static long FlowKey(uint srcIp, int srcPort, uint dstIp, int dstPort)
    {
        return ((long)srcIp << 48) ^ ((long)dstIp << 16) ^ ((long)srcPort << 16) ^ (uint)dstPort;
    }

    internal void WriteTun(byte[] packet)
    {
        lock (_writeGate)
        {
            try
            {
                _downstream.Write(packet, 0, packet.Length);
                _downstream.Flush();
            }
            catch (Exception)
            {
                // The tunnel is closing.
            }
        }
    }

    internal void Emit(CaptureRecord record) => _emit(record);

    internal void Log(string message) => _log(message);

    /// <summary>One intercepted TCP connection.</summary>
    internal sealed class TcpFlow
    {
        private readonly VpnTunnel _owner;
        private readonly uint _clientIp;
        private readonly uint _serverIp;
        private readonly int _clientPort;
        private readonly int _serverPort;

        private Socket? _socket;
        private NetworkStream? _stream;
        private readonly object _sendGate = new();
        private readonly List<byte[]> _pending = new();
        // Null unless the diagnostic log is on, so an off log costs nothing per head.
        private readonly HttpRequestScanner _scanner = new(RequestLog.Observer("android-vpn"));
        private readonly List<HttpRequestInfo> _requests = new();
        private readonly ResponseUrlScanner _responseScanner = new();
        private readonly List<ResponseUrlScanner.InferredUrl> _inferred = new();
        private string _requestHost = string.Empty;
        private bool _httpConfirmed;

        private readonly byte[] _clientHello = new byte[8192];
        private int _clientHelloLength;

        private uint _serverSeq;
        private uint _clientSeq;
        private bool _tlsReported;
        private bool _closed;

        /// <summary>Set once decryption owns the flow and the plain destination socket is gone.</summary>
        private int _rawReleased;

        /// <summary>
        /// True while the plain destination socket still carries this flow. Once it is released it
        /// may neither send nor receive another byte: the application is on the decrypted stream.
        /// </summary>
        private bool RawOwnsFlow => Volatile.Read(ref _rawReleased) == 0 && !_closed;

        public string Application { get; set; } = "Unknown app";
        public string Package { get; set; } = "uid:unknown";

        public TcpFlow(VpnTunnel owner, uint clientIp, uint serverIp, int clientPort, int serverPort, uint clientSeq)
        {
            _owner = owner;
            _clientIp = clientIp;
            _serverIp = serverIp;
            _clientPort = clientPort;
            _serverPort = serverPort;
            _clientSeq = clientSeq + 1;
            _serverSeq = (uint)Random.Shared.Next(1, int.MaxValue);
        }

        public void Open()
        {
            SendPacket(PacketUtil.FlagSyn | PacketUtil.FlagAck, ReadOnlySpan<byte>.Empty);

            _ = Task.Run(async () =>
            {
                Socket? socket = null;

                try
                {
                    socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                    _socket = socket;
                    socket.NoDelay = true;
                    socket.ReceiveTimeout = 0;

                    if (!_owner._protect(socket.Handle.ToInt32()))
                        throw new InvalidOperationException("protect() failed for the destination socket");

                    var address = PacketUtil.ToAddress(_serverIp);
                    await socket.ConnectAsync(new IPEndPoint(address, _serverPort));

                    NetworkStream stream;
                    byte[][] pending;

                    lock (_sendGate)
                    {
                        // Decryption can take the flow while the connection is being made; the
                        // bytes it is holding belong to the TLS bridge, not to this socket.
                        if (!RawOwnsFlow)
                        {
                            socket.Dispose();
                            return;
                        }

                        stream = new NetworkStream(socket, ownsSocket: false);
                        _stream = stream;

                        pending = _pending.ToArray();
                        _pending.Clear();
                    }

                    foreach (var block in pending)
                        stream.Write(block, 0, block.Length);

                    _ = Task.Run(ReadFromServerLoop);
                }
                catch (Exception)
                {
                    socket?.Dispose();

                    // A socket the interceptor released is not a failure of this flow: the app is
                    // already on the decrypted stream and must not see an RST for it.
                    if (!RawOwnsFlow) return;

                    SendPacket(PacketUtil.FlagRst | PacketUtil.FlagAck, ReadOnlySpan<byte>.Empty);
                    Close();
                }
            });
        }

        private async Task ReadFromServerLoop()
        {
            var buffer = new byte[16_384];
            var stream = _stream;
            if (stream is null) return;

            while (true)
            {
                var read = -1;

                try
                {
                    read = await stream.ReadAsync(buffer, 0, buffer.Length, _owner._cts.Token);
                }
                catch (Exception)
                {
                    // The destination reset, the tunnel is closing, or the socket was disposed
                    // underneath this read because decryption took the flow. The gate below decides
                    // which of those the application hears about.
                }

                // Everything the socket yields is forwarded under the same gate that releases it, so
                // a byte that arrives as decryption commits is either delivered in full or dropped,
                // never forwarded onto a stream the application has already moved off.
                lock (_sendGate)
                {
                    if (!RawOwnsFlow) return;

                    if (read < 0)
                    {
                        // Pass the failure on instead of leaving the app on a half-open connection
                        // until its own timeout.
                        SendPacket(PacketUtil.FlagRst | PacketUtil.FlagAck, ReadOnlySpan<byte>.Empty);
                        Close();
                        return;
                    }

                    if (read == 0)
                    {
                        // A close-delimited response ends here, so the client has to see the FIN.
                        SendPacket(PacketUtil.FlagFin | PacketUtil.FlagAck, ReadOnlySpan<byte>.Empty);
                        Close();
                        return;
                    }

                    SendPacket(PacketUtil.FlagPsh | PacketUtil.FlagAck, buffer.AsSpan(0, read));
                }

                if (read > 0) SniffResponse(buffer.AsSpan(0, read));
            }
        }

        public void OnClientData(uint seq, byte[] payload)
        {
            var length = (uint)payload.Length;

            if (seq == _clientSeq)
            {
                // In order: accept and acknowledge.
                _clientSeq += length;
                SendPacket(PacketUtil.FlagAck, ReadOnlySpan<byte>.Empty);

                // Opt-in decryption holds the ClientHello back until it knows whether this flow is
                // one it should terminate; everything else is forwarded exactly as before.
                if (OfferToInterceptor(payload)) return;

                ForwardRaw(payload);
            }
            else
            {
                // Retransmission or gap: re-acknowledge the last contiguous byte.
                SendPacket(PacketUtil.FlagAck, ReadOnlySpan<byte>.Empty);
            }
        }

        public void OnClientFin()
        {
            SendPacket(PacketUtil.FlagFin | PacketUtil.FlagAck, ReadOnlySpan<byte>.Empty);

            lock (_sendGate)
            {
                try
                {
                    _stream?.Flush();
                }
                catch (Exception)
                {
                    // ignored
                }
            }

            Close();
        }

        private void Sniff(byte[] payload)
        {
            if (_tlsReported) return;

            _scanner.Feed(payload, _requests);
            foreach (var request in _requests)
            {
                EmitRequest(request);
                RememberRequest(request);
            }

            _requests.Clear();

            if (_scanner.IsTls && !_tlsReported) SniffTlsHandshake(payload);
        }

        /// <summary>
        /// Keeps what the reply half needs: the origin this flow speaks to, and the URLs that already
        /// became request rows so a redirect or a portal reply does not report them a second time.
        /// </summary>
        private void RememberRequest(HttpRequestInfo request)
        {
            _httpConfirmed = true;
            _requestHost = request.Host;
            _responseScanner.MarkRequested(request.Target);
        }

        /// <summary>
        /// The reply half of the flow: a redirect target, or the channel URL inside a portal's
        /// <c>create_link</c> reply, is recorded even when the application never asks for it. A player
        /// that hands the URL to another program, or fails before it opens the stream, would otherwise
        /// leave the click invisible.
        /// </summary>
        private void SniffResponse(ReadOnlySpan<byte> payload)
        {
            if (!_httpConfirmed) return;

            _inferred.Clear();
            _responseScanner.Feed(payload, _requestHost, _serverPort, _inferred);

            foreach (var url in _inferred)
            {
                _owner.Emit(new CaptureRecord
                {
                    TimestampUtc = DateTimeOffset.UtcNow,
                    LastSeenUtc = DateTimeOffset.UtcNow,
                    Application = Application,
                    ProcessId = Package,
                    Host = url.Host,
                    Scheme = url.Scheme,
                    Method = "GET",
                    Url = url.Url,
                    Engine = "android-vpn"
                });
            }
        }

        /// <summary>
        /// TLS hides the request path, so the SNI host is the only URL detail available. The
        /// ClientHello can span several segments, hence the small reassembly buffer.
        /// </summary>
        private void SniffTlsHandshake(byte[] payload)
        {
            if (_clientHelloLength < _clientHello.Length)
            {
                var take = Math.Min(payload.Length, _clientHello.Length - _clientHelloLength);
                Array.Copy(payload, 0, _clientHello, _clientHelloLength, take);
                _clientHelloLength += take;
            }

            var data = _clientHello.AsSpan(0, _clientHelloLength);
            if (PayloadInspector.TryParseTlsServerName(data, out var sni))
            {
                _tlsReported = true;
                EmitTls(sni);
            }
            else if (_clientHelloLength == _clientHello.Length)
            {
                // No readable server name in a full ClientHello: stop buffering this flow.
                _tlsReported = true;
            }
        }

        /// <summary>Records a cleartext request with its headers, user agent and (opt-in) credentials.</summary>
        private void EmitRequest(HttpRequestInfo request)
        {
            var record = new CaptureRecord
            {
                TimestampUtc = DateTimeOffset.UtcNow,
                LastSeenUtc = DateTimeOffset.UtcNow,
                Application = Application,
                ProcessId = Package,
                Host = request.Host,
                Scheme = request.Scheme,
                Method = request.Method,
                Url = request.Target,
                Engine = "android-vpn"
            };

            RequestDetails.Apply(record, request.Headers, _owner._includeCredentials);
            _owner.Emit(record);
        }

        /// <summary>
        /// TLS exposes the server name and the port, never the path or the query string, so this row
        /// carries no request headers at all.
        /// </summary>
        private void EmitTls(string serverName)
        {
            _owner.Emit(new CaptureRecord
            {
                TimestampUtc = DateTimeOffset.UtcNow,
                LastSeenUtc = DateTimeOffset.UtcNow,
                Application = Application,
                ProcessId = Package,
                Host = serverName,
                Scheme = "https",
                Method = "GET",
                Url = PayloadInspector.BuildUrl("https",
                    PayloadInspector.BuildAuthority(serverName, _serverPort, 443), "/"),
                Engine = "android-vpn"
            });
        }

        // ---- opt-in HTTPS decryption -------------------------------------------------------------

        private VpnTlsOptions? _tlsOptions;
        private readonly object _tlsGate = new();
        private readonly BlockingCollection<byte[]> _clientBytes = new(new ConcurrentQueue<byte[]>());

        private byte[] _hello = new byte[8192];
        private int _helloLength;
        private int _helloNeeded;
        private bool _tlsDecided;
        private bool _tlsActive;
        private string _sni = string.Empty;
        private SslStream? _clientTls;
        private SslStream? _originTls;
        private TcpClient? _tlsOrigin;
        private TcpClient? _bridge;

        /// <summary>Arms decryption for this flow only when its application was chosen by the user.</summary>
        public void EnableInterception(VpnTlsOptions? options)
        {
            _tlsOptions = options is not null && options.Packages.Contains(Package) ? options : null;
        }

        /// <summary>
        /// Buffers the TLS ClientHello and then either terminates TLS or releases the flow untouched.
        /// Returns true when the payload was consumed here.
        /// </summary>
        private bool OfferToInterceptor(byte[] payload)
        {
            if (_tlsOptions is null) return false;

            lock (_tlsGate)
            {
                if (_tlsDecided) return _tlsActive && Enqueue(payload);

                AppendHello(payload);
                return true;
            }
        }

        private void AppendHello(byte[] payload)
        {
            if (_helloLength + payload.Length > 64 * 1024)
            {
                FallBackToRaw();
                return;
            }

            if (_helloLength + payload.Length > _hello.Length)
            {
                Array.Resize(ref _hello, Math.Max(_helloLength + payload.Length, _hello.Length * 2));
            }

            Array.Copy(payload, 0, _hello, _helloLength, payload.Length);
            _helloLength += payload.Length;

            if (_helloNeeded == 0 && _helloLength >= 5)
            {
                // Not a TLS handshake record: the plaintext scanner keeps the flow.
                if (_hello[0] != 0x16 || _hello[1] != 0x03)
                {
                    FallBackToRaw();
                    return;
                }

                _helloNeeded = 5 + ((_hello[3] << 8) | _hello[4]);

                if (_helloNeeded > 64 * 1024)
                {
                    FallBackToRaw();
                    return;
                }
            }

            if (_helloNeeded == 0 || _helloLength < _helloNeeded) return;

            var hello = _hello.AsSpan(0, _helloLength).ToArray();

            if (!PayloadInspector.TryParseTlsServerName(hello, out var sni))
            {
                FallBackToRaw();
                return;
            }

            var options = _tlsOptions!;
            _tlsDecided = true;
            _tlsActive = true;
            _sni = sni;

            _ = Task.Run(() => RunInterceptionAsync(options, sni, hello));
        }

        /// <summary>Releases every held-back byte into the ordinary relay, in order.</summary>
        private void FallBackToRaw()
        {
            _tlsDecided = true;
            _tlsActive = false;

            ForwardRaw(_hello.AsSpan(0, _helloLength).ToArray());
            _helloLength = 0;

            while (_clientBytes.TryTake(out var queued)) ForwardRaw(queued);
        }

        /// <summary>
        /// Drops the plain destination socket once decryption owns the flow. It is connected but has
        /// never carried a byte, and its read loop is still parked on it: a server that idle-times an
        /// unused connection out (a paused player is exactly that case) would have that close turned
        /// into a FIN for the application, tearing down the decrypted stream it is actually using.
        /// </summary>
        private void ReleaseRawSocket()
        {
            if (Interlocked.Exchange(ref _rawReleased, 1) != 0) return;

            lock (_sendGate)
            {
                try
                {
                    _socket?.Shutdown(SocketShutdown.Both);
                }
                catch (Exception)
                {
                    // Already gone.
                }

                _socket?.Dispose();
                _socket = null;
                _stream = null;
            }
        }

        private bool Enqueue(byte[] payload)
        {
            try
            {
                _clientBytes.Add(payload);
            }
            catch (Exception)
            {
                // The flow closed while the handshake was running.
            }

            return true;
        }

        private void ForwardRaw(byte[] payload)
        {
            lock (_sendGate)
            {
                // The socket was released while these bytes were in flight. Buffering them for a
                // socket that no longer exists would only grow this flow, so they are dropped: the
                // decrypted stream is the one the application is reading.
                if (!RawOwnsFlow) return;

                if (_stream is not null)
                {
                    try
                    {
                        _stream.Write(payload, 0, payload.Length);
                    }
                    catch (Exception)
                    {
                        Close();
                        return;
                    }
                }
                else
                {
                    // Still connecting: hold the bytes until the socket is there.
                    _pending.Add(payload);
                }
            }

            Sniff(payload);
        }

        /// <summary>
        /// Opens and authenticates one connection to the destination with exactly the protocols it is
        /// allowed to agree to, or returns null when it could not be authenticated at all.
        /// </summary>
        private async Task<(TcpClient Socket, SslStream Tls)?> ConnectOriginAsync(VpnTlsOptions options,
            string sni, List<SslApplicationProtocol> protocols)
        {
            var socket = new TcpClient();
            SslStream? tls = null;

            try
            {
                var address = PacketUtil.ToAddress(_serverIp);
                await socket.ConnectAsync(address, _serverPort);
                socket.NoDelay = true;

                tls = new SslStream(socket.GetStream(), leaveInnerStreamOpen: false);
                await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
                {
                    TargetHost = sni,
                    EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                    CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                    ApplicationProtocols = protocols,
                    RemoteCertificateValidationCallback = options.ValidateOrigin
                }).WaitAsync(TimeSpan.FromSeconds(15));

                return (socket, tls);
            }
            catch (Exception ex)
            {
                _owner._log("decrypt: destination handshake failed (" + ex.Message + ")");
                tls?.Dispose();
                socket.Dispose();
                return null;
            }
        }

        /// <summary>
        /// Authenticates the destination first, then answers the application with a locally signed
        /// certificate. Any failure on the way in hands the flow back to the plain relay.
        /// </summary>
        private async Task RunInterceptionAsync(VpnTlsOptions options, string sni, byte[] hello)
        {
            var upstream = await ConnectOriginAsync(options, sni, H2ThenHttp11);

            if (upstream is null)
            {
                lock (_tlsGate)
                {
                    _tlsActive = false;
                    FallBackToRaw();
                }

                return;
            }

            var (origin, originTls) = upstream.Value;

            _tlsOrigin = origin;
            _originTls = originTls;

            // The application side is bridged through a loopback socket: TLS needs an ordinary
            // asynchronous stream, and the tunnel's byte queue is not one. A read parked on the queue
            // would otherwise hold the reply back.
            var listener = new TcpListener(IPAddress.Loopback, 0);
            TcpClient pipe;
            TcpClient peer;

            try
            {
                listener.Start();

                var accept = listener.AcceptTcpClientAsync();
                pipe = new TcpClient();
                await pipe.ConnectAsync(IPAddress.Loopback,
                    ((IPEndPoint)listener.LocalEndpoint!).Port);

                peer = await accept.WaitAsync(TimeSpan.FromSeconds(5));
                listener.Stop();
            }
            catch (Exception ex)
            {
                _owner._log("decrypt: no local bridge (" + ex.Message + ")");
                listener.Stop();
                originTls.Dispose();
                origin.Dispose();

                lock (_tlsGate)
                {
                    _tlsActive = false;
                    FallBackToRaw();
                }

                return;
            }

            _bridge = pipe;
            var bridge = BridgeAsync(pipe, peer, hello);

            var clientTls = new SslStream(peer.GetStream(), leaveInnerStreamOpen: false);

            try
            {
                await clientTls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                {
                    ServerCertificateSelectionCallback = (_, _) => options.Issuer.GetLeaf(sni),
                    EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                    ClientCertificateRequired = false,
                    CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                    // Only what the destination agreed to: mixing h2 and HTTP/1.1 across the two legs
                    // would relay bytes the far side cannot read.
                    ApplicationProtocols = originTls.NegotiatedApplicationProtocol == SslApplicationProtocol.Http2
                        ? H2ThenHttp11
                        : Http11Only
                }).WaitAsync(TimeSpan.FromSeconds(15));
            }
            catch (Exception)
            {
                // The application does not trust the local CA (or pins its own certificate).
                // Capture keeps the one thing that is still true: the host it connected to.
                _owner._log("decrypt: " + Package + " refused the local CA for " + sni);
                EmitTls(sni);
                clientTls.Dispose();
                Close();
                return;
            }

            _clientTls = clientTls;

            var clientIsHttp2 = clientTls.NegotiatedApplicationProtocol == SslApplicationProtocol.Http2;

            // An application that only speaks HTTP/1.1 cannot be carried by the h2 session the
            // destination opened. Nothing has been sent to that destination yet, so it is re-opened
            // with HTTP/1.1 alone; relaying the mismatch would corrupt both sides instead.
            if (originTls.NegotiatedApplicationProtocol == SslApplicationProtocol.Http2 && !clientIsHttp2)
            {
                var http11 = await ConnectOriginAsync(options, sni, Http11Only);

                if (http11 is null ||
                    http11.Value.Tls.NegotiatedApplicationProtocol != SslApplicationProtocol.Http11)
                {
                    // The destination insists on h2 and this application cannot speak it: record the
                    // one fact that is still true and close, rather than pass unparsable bytes.
                    if (http11 is not null)
                    {
                        http11.Value.Tls.Dispose();
                        http11.Value.Socket.Dispose();
                    }

                    _owner._log("decrypt: " + Package + " cannot speak HTTP/2 and " + sni +
                                " requires it");
                    EmitTls(sni);

                    // Close the application's flow rather than leave it parked: the Windows path
                    // closes the socket here, and an app waiting on a reply must see the same end.
                    SendPacket(PacketUtil.FlagFin | PacketUtil.FlagAck, ReadOnlySpan<byte>.Empty);

                    clientTls.Dispose();
                    Close();
                    return;
                }

                originTls.Dispose();
                origin.Dispose();
                origin = http11.Value.Socket;
                originTls = http11.Value.Tls;
                _tlsOrigin = origin;
                _originTls = originTls;
            }

            // Both legs are up, so the plain socket this flow started with is dead weight now. Close
            // it before the destination can time it out on its own and take the decrypted stream
            // down with a forwarded FIN.
            ReleaseRawSocket();

            await PumpDecryptedAsync(clientTls, originTls, sni, clientIsHttp2);

            try
            {
                await bridge;
            }
            catch (Exception)
            {
                // ignored
            }
        }

        /// <summary>
        /// Carries plaintext between the application and the destination; either direction ending
        /// stops both, so a client that goes away does not leave a task parked on the destination.
        /// </summary>
        private async Task PumpDecryptedAsync(SslStream clientTls, SslStream originTls, string sni,
            bool http2)
        {
            var scanner = new HttpRequestScanner();

            // h2 puts the URL in an HPACK header block; the request line never exists to read.
            var h2 = http2 ? new Http2RequestScanner() : null;
            var requests = new List<HttpRequestInfo>();
            var reported = false;
            var originEnded = false;

            using var pump = CancellationTokenSource.CreateLinkedTokenSource(_owner._cts.Token);

            var downstream = Task.Run(async () =>
            {
                var buffer = new byte[16_384];
                try
                {
                    while (!pump.IsCancellationRequested)
                    {
                        var read = await originTls.ReadAsync(buffer, pump.Token);

                        if (read <= 0)
                        {
                            originEnded = true;
                            break;
                        }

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

            var up = new byte[16_384];

            try
            {
                while (!pump.IsCancellationRequested)
                {
                    int read;
                    try
                    {
                        read = await clientTls.ReadAsync(up, pump.Token);
                    }
                    catch (Exception)
                    {
                        break;
                    }

                    if (read <= 0) break;

                    if (h2 is not null) h2.Feed(up.AsSpan(0, read), requests);
                    else scanner.Feed(up.AsSpan(0, read), requests);

                    foreach (var request in requests)
                    {
                        EmitDecryptedRequest(request, sni);
                        reported = true;
                    }

                    requests.Clear();

                    try
                    {
                        await originTls.WriteAsync(up.AsMemory(0, read), pump.Token);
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

            if (!reported) EmitTls(sni);

            try
            {
                await downstream;
            }
            catch (Exception)
            {
                // ignored
            }

            if (originEnded)
            {
                SendPacket(PacketUtil.FlagFin | PacketUtil.FlagAck, ReadOnlySpan<byte>.Empty);
                Close();
            }
        }

        /// <summary>One decrypted request, with the path and query string the application sent.</summary>
        private void EmitDecryptedRequest(HttpRequestInfo request, string sni)
        {
            var hostHeader = request.Headers.Get("Host");
            var authority = string.IsNullOrEmpty(hostHeader)
                ? PayloadInspector.BuildAuthority(sni, _serverPort, 443)
                : hostHeader;

            if (!PayloadInspector.TrySplitAbsoluteTarget(request.Target, out _, out _, out var pathAndQuery))
                pathAndQuery = "/";

            var record = new CaptureRecord
            {
                TimestampUtc = DateTimeOffset.UtcNow,
                LastSeenUtc = DateTimeOffset.UtcNow,
                Application = Application,
                ProcessId = Package,
                Host = string.IsNullOrEmpty(request.Host) ? sni : request.Host,
                Scheme = "https",
                Method = request.Method,
                Url = PayloadInspector.BuildUrl("https", authority, pathAndQuery),
                Engine = "android-vpn"
            };

            RequestDetails.Apply(record, request.Headers, _owner._includeCredentials);
            _owner.Emit(record);
        }

        /// <summary>
        /// Copies the application's tunnel bytes into the loopback socket TLS reads from, and the TLS
        /// replies back out as packets.
        /// </summary>
        private async Task BridgeAsync(TcpClient pipe, TcpClient peer, byte[] hello)
        {
            using var pump = CancellationTokenSource.CreateLinkedTokenSource(_owner._cts.Token);

            var pipeStream = pipe.GetStream();

            var toTls = Task.Run(async () =>
            {
                try
                {
                    await pipeStream.WriteAsync(hello, pump.Token);

                    while (!pump.IsCancellationRequested)
                    {
                        if (_clientBytes.TryTake(out var next, 200))
                            await pipeStream.WriteAsync(next, pump.Token);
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

            var toTunnel = Task.Run(async () =>
            {
                var buffer = new byte[32_768];

                try
                {
                    while (!pump.IsCancellationRequested)
                    {
                        var read = await pipeStream.ReadAsync(buffer, pump.Token);
                        if (read <= 0) break;

                        SendPacket(PacketUtil.FlagPsh | PacketUtil.FlagAck, buffer.AsSpan(0, read));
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

            await Task.WhenAll(toTls, toTunnel);
        }

        internal void SendPacket(byte flags, ReadOnlySpan<byte> payload)
        {
            if (_closed) return;
            var packet = PacketUtil.BuildTcp(_serverIp, _clientIp, _serverPort, _clientPort,
                _serverSeq, _clientSeq, flags, payload);
            _owner.WriteTun(packet);
            _serverSeq += (uint)payload.Length;
            if ((flags & PacketUtil.FlagSyn) != 0) _serverSeq++;
            if ((flags & PacketUtil.FlagFin) != 0) _serverSeq++;
        }

        public void Close()
        {
            if (_closed) return;
            _closed = true;

            try
            {
                _clientBytes.CompleteAdding();
            }
            catch (Exception)
            {
                // ignored
            }

            _clientTls?.Dispose();
            _clientTls = null;
            _originTls?.Dispose();
            _originTls = null;
            _tlsOrigin?.Dispose();
            _tlsOrigin = null;
            _bridge?.Dispose();
            _bridge = null;

            try
            {
                _socket?.Shutdown(SocketShutdown.Both);
            }
            catch (Exception)
            {
                // ignored
            }
            _socket?.Dispose();
            _socket = null;
            _stream = null;
        }
    }

    /// <summary>
    /// One relayed datagram path: a client endpoint toward one destination. The payloads leave
    /// through a real (protected) socket, so they do not loop back into this tunnel, and anything
    /// the far side sends is written back into the tunnel for as long as the endpoint is in use.
    /// </summary>
    internal sealed class UdpFlow
    {
        private readonly VpnTunnel _owner;
        private readonly long _key;
        private readonly uint _clientIp;
        private readonly uint _serverIp;
        private readonly int _clientPort;
        private readonly int _serverPort;
        private readonly IPEndPoint _target;
        private readonly Socket _socket;
        private readonly CancellationTokenSource _idle;

        private long _lastActivity = Environment.TickCount64;
        private int _closed;

        public UdpFlow(VpnTunnel owner, long key, uint clientIp, uint serverIp, int clientPort,
            int serverPort, IPAddress target)
        {
            _owner = owner;
            _key = key;
            _clientIp = clientIp;
            _serverIp = serverIp;
            _clientPort = clientPort;
            _serverPort = serverPort;
            _target = new IPEndPoint(target, serverPort);

            _socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            _idle = CancellationTokenSource.CreateLinkedTokenSource(owner._cts.Token);
            _idle.CancelAfter(UdpIdleTimeout);

            // ReceiveFromAsync needs a bound socket, and binding up front keeps the source port
            // stable for the whole endpoint instead of racing the first send.
            _socket.Bind(new IPEndPoint(IPAddress.Any, 0));

            if (!_owner._protect(_socket.Handle.ToInt32()))
            {
                _socket.Dispose();
                throw new InvalidOperationException("protect() failed for the UDP socket");
            }

            _ = Task.Run(ReceiveLoopAsync);
        }

        public long LastActivity => Interlocked.Read(ref _lastActivity);

        public void Send(byte[] payload)
        {
            try
            {
                Interlocked.Exchange(ref _lastActivity, Environment.TickCount64);
                _idle.CancelAfter(UdpIdleTimeout);
                _socket.SendTo(payload, SocketFlags.None, _target);
            }
            catch (Exception)
            {
                Close();
            }
        }

        private async Task ReceiveLoopAsync()
        {
            var buffer = new byte[4096];
            var from = new IPEndPoint(IPAddress.Any, 0);

            try
            {
                while (!_idle.IsCancellationRequested)
                {
                    SocketReceiveFromResult received;
                    try
                    {
                        received = await _socket.ReceiveFromAsync(buffer, SocketFlags.None, from,
                            _idle.Token).ConfigureAwait(false);
                    }
                    catch (Exception ex)
                    {
                        if (!_idle.IsCancellationRequested) _owner._log("udp receive: " + ex.Message);
                        break;
                    }

                    if (received.ReceivedBytes <= 0) continue;

                    Interlocked.Exchange(ref _lastActivity, Environment.TickCount64);
                    _owner.WriteTun(PacketUtil.BuildUdp(_serverIp, _clientIp, _serverPort, _clientPort,
                        buffer.AsSpan(0, received.ReceivedBytes)));
                }
            }
            finally
            {
                Close();
            }
        }

        public void Close()
        {
            if (Interlocked.Exchange(ref _closed, 1) != 0) return;

            _owner._udpFlows.TryRemove(_key, out _);

            try
            {
                _idle.Cancel();
            }
            catch (Exception)
            {
                // ignored
            }

            try
            {
                _socket.Dispose();
            }
            catch (Exception)
            {
                // ignored
            }
        }
    }
}

/// <summary>Opt-in HTTPS decryption, limited to the applications the user selected.</summary>
internal sealed record VpnTlsOptions(CertificateIssuer Issuer, HashSet<string> Packages,
    RemoteCertificateValidationCallback? ValidateOrigin = null, bool ForceTcpForQuic = false);

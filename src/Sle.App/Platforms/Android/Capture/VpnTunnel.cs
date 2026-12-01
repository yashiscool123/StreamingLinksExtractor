using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using Sle.Core.Inspectors;
using Sle.Core.Models;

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
    private readonly object _writeGate = new();

    /// <summary>Upper bound on concurrent intercepted TCP flows (memory guard on low-RAM TV boxes).</summary>
    private const int MaxFlows = 4096;

    /// <summary>Upper bound on relayed UDP endpoints, and how long an idle one stays open.</summary>
    private const int MaxUdpFlows = 512;

    private static readonly TimeSpan UdpIdleTimeout = TimeSpan.FromSeconds(60);

    private readonly List<IPAddress> _resolvers = new();
    private readonly byte[] _buffer = new byte[65_536];

    public VpnTunnel(Stream upstream, Stream downstream, Func<int, bool> protect,
        Action<CaptureRecord> emit, Action<string> log, IEnumerable<IPAddress>? resolvers,
        bool includeCredentials)
    {
        _upstream = upstream;
        _downstream = downstream;
        _protect = protect;
        _emit = emit;
        _log = log;
        _includeCredentials = includeCredentials;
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

            var flow = new TcpFlow(this, key, srcIp, dstIp, srcPort, dstPort, seq);
            _flows[key] = flow;

            var app = AndroidAppResolver.Resolve(
                new IPAddress(BitConverter.GetBytes(srcIp)), srcPort,
                new IPAddress(BitConverter.GetBytes(dstIp)), dstPort);
            flow.Application = app.App;
            flow.Package = app.Package;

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

        if (_udpFlows.Count >= MaxUdpFlows && !EvictIdleUdp()) return;

        UdpFlow flow;
        try
        {
            flow = new UdpFlow(this, key, srcIp, dstIp, srcPort, dstPort, SelectResolver(dstIp, dstPort));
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

    private IPAddress SelectResolver(uint dstIp, int dstPort)
    {
        // Queries sent straight to a public resolver keep their own destination.
        if (dstPort == 53 && dstIp != 0 && dstIp != 0x0A080002)
        {
            var direct = new IPAddress(BitConverter.GetBytes(dstIp));
            if (!IsPrivate(direct)) return direct;
        }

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
        private readonly long _key;
        private readonly uint _clientIp;
        private readonly uint _serverIp;
        private readonly int _clientPort;
        private readonly int _serverPort;

        private Socket? _socket;
        private NetworkStream? _stream;
        private readonly object _sendGate = new();
        private readonly List<byte[]> _pending = new();
        private readonly HttpRequestScanner _scanner = new();
        private readonly List<HttpRequestInfo> _requests = new();
        private readonly byte[] _clientHello = new byte[8192];
        private int _clientHelloLength;

        private uint _serverSeq;
        private uint _clientSeq;
        private bool _connected;
        private bool _tlsReported;
        private bool _closed;

        public string Application { get; set; } = "Unknown app";
        public string Package { get; set; } = "uid:unknown";

        public TcpFlow(VpnTunnel owner, long key, uint clientIp, uint serverIp, int clientPort, int serverPort, uint clientSeq)
        {
            _owner = owner;
            _key = key;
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
                try
                {
                    var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                    _socket = socket;
                    socket.NoDelay = true;
                    socket.ReceiveTimeout = 0;

                    if (!_owner._protect(socket.Handle.ToInt32()))
                        throw new InvalidOperationException("protect() failed for the destination socket");

                    var address = new IPAddress(BitConverter.GetBytes(_serverIp));
                    await socket.ConnectAsync(new IPEndPoint(address, _serverPort));

                    _stream = new NetworkStream(socket, ownsSocket: false);
                    _connected = true;

                    byte[][] pending;
                    lock (_sendGate)
                    {
                        pending = _pending.ToArray();
                        _pending.Clear();
                    }
                    foreach (var block in pending)
                        _stream.Write(block, 0, block.Length);

                    _ = Task.Run(ReadFromServerLoop);
                }
                catch (Exception)
                {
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

            while (!_closed)
            {
                int read;
                try
                {
                    read = await stream.ReadAsync(buffer, 0, buffer.Length, _owner._cts.Token);
                }
                catch (Exception)
                {
                    // The destination reset, or the tunnel is closing: pass the failure on instead
                    // of leaving the app on a half-open connection until its own timeout.
                    SendPacket(PacketUtil.FlagRst | PacketUtil.FlagAck, ReadOnlySpan<byte>.Empty);
                    Close();
                    return;
                }

                if (read <= 0)
                {
                    // A close-delimited response ends here, so the client has to see the FIN.
                    SendPacket(PacketUtil.FlagFin | PacketUtil.FlagAck, ReadOnlySpan<byte>.Empty);
                    Close();
                    return;
                }

                SendPacket(PacketUtil.FlagPsh | PacketUtil.FlagAck, buffer.AsSpan(0, read));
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

                lock (_sendGate)
                {
                    if (_connected && _stream is not null)
                    {
                        try
                        {
                            _stream.Write(payload, 0, payload.Length);
                        }
                        catch (Exception)
                        {
                            Close();
                        }
                    }
                    else
                    {
                        _pending.Add(payload);
                    }
                }

                Sniff(payload);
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
                EmitRequest(request);
            _requests.Clear();

            if (_scanner.IsTls && !_tlsReported) SniffTlsHandshake(payload);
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

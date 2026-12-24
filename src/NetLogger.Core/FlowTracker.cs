using System.Net;

namespace NetLogger.Core;

/// <summary>
/// Сводит события в потоки, чтобы в базу попадала одна запись на соединение, а не на пакет.
/// Потокобезопасен: источники публикуют события из своих потоков.
/// </summary>
public sealed class FlowTracker(long sessionId, IProcessResolver processes) : INetworkEventSink
{
    private static readonly TimeSpan UdpIdle = TimeSpan.FromMinutes(1);
    private static readonly TimeSpan TcpIdle = TimeSpan.FromHours(2);
    // ETW доставляет события с задержкой, поэтому хвост закрытого соединения не должен создавать новое.
    private static readonly TimeSpan ClosedGrace = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan TlsWait = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan DnsLifetime = TimeSpan.FromHours(12);
    private const int MaxDnsEntries = 50_000;

    private readonly Lock _lock = new();
    private readonly Dictionary<FlowKey, Flow> _flows = [];
    private readonly HashSet<Flow> _dirty = [];
    private readonly Dictionary<FlowKey, PendingTls> _pendingTls = [];
    private readonly Dictionary<(int Pid, IPAddress Address), DnsEntry> _dns = [];
    private long _sequence;

    public void Publish(NetworkEvent e)
    {
        lock (_lock)
        {
            switch (e)
            {
                case FlowEvent flow: OnFlow(flow); break;
                case DnsResolvedEvent dns: OnDns(dns); break;
                case TlsClientHelloEvent hello: OnClientHello(hello); break;
                case TlsServerHelloEvent hello: OnServerHello(hello); break;
            }
        }
    }

    /// <summary>Возвращает записи, изменившиеся с прошлого вызова, и закрывает простаивающие потоки.</summary>
    public IReadOnlyList<ConnectionRecord> CollectChanges(DateTimeOffset now)
    {
        lock (_lock)
        {
            foreach (var (key, flow) in _flows)
            {
                var idle = now - flow.LastSeen;
                if (flow.Closed)
                {
                    if (idle > ClosedGrace) _flows.Remove(key);
                }
                else if (idle > (key.Protocol == TransportProtocol.Udp ? UdpIdle : TcpIdle))
                {
                    flow.Closed = true;
                    _dirty.Add(flow);
                    _flows.Remove(key);
                }
            }
            foreach (var (key, tls) in _pendingTls)
                if (now - tls.Time > TlsWait) _pendingTls.Remove(key);
            if (_dns.Count > MaxDnsEntries) TrimDns(now);
            return TakeDirty();
        }
    }

    /// <summary>Закрывает все потоки в конце периода записи.</summary>
    public IReadOnlyList<ConnectionRecord> CloseAll()
    {
        lock (_lock)
        {
            foreach (var flow in _flows.Values.Where(f => !f.Closed))
            {
                flow.Closed = true;
                _dirty.Add(flow);
            }
            _flows.Clear();
            return TakeDirty();
        }
    }

    private List<ConnectionRecord> TakeDirty()
    {
        var records = _dirty.Select(f => f.ToRecord(sessionId)).ToList();
        _dirty.Clear();
        return records;
    }

    private void OnFlow(FlowEvent e)
    {
        var exists = _flows.TryGetValue(e.Key, out var flow);
        if (e.Kind == FlowEventKind.Disconnect)
        {
            if (!exists || flow!.Closed) return;
            flow.Closed = true;
            flow.Touch(e.Time);
            _dirty.Add(flow);
            return;
        }

        if (exists && e.Kind != FlowEventKind.Data)
        {
            // Та же четвёрка адресов использована заново: прежнее соединение уже завершено.
            if (!flow!.Closed)
            {
                flow.Closed = true;
                _dirty.Add(flow);
            }
            exists = false;
        }

        if (!exists)
        {
            flow = CreateFlow(e);
            _flows[e.Key] = flow;
        }

        flow!.Sent += e.Sent;
        flow.Received += e.Received;
        flow.Touch(e.Time);
        _dirty.Add(flow);
    }

    private Flow CreateFlow(FlowEvent e)
    {
        var process = processes.Resolve(e.ProcessId);
        var flow = new Flow(++_sequence, e.Key, e.ProcessId, process, e.Time)
        {
            Direction = e.Kind switch
            {
                FlowEventKind.Connect => ConnectionDirection.Outbound,
                FlowEventKind.Accept => ConnectionDirection.Inbound,
                _ => ConnectionDirection.Unknown
            }
        };
        if (FindDns(e.ProcessId, e.Key.Remote, e.Time) is { } name)
        {
            flow.Domain = flow.DnsName = name;
            flow.DomainSource = DomainSource.Dns;
        }
        if (e.Key is { Protocol: TransportProtocol.Udp, RemotePort: 443 }) flow.Security = "QUIC";
        if (_pendingTls.Remove(e.Key, out var tls))
        {
            foreach (var name2 in tls.Names) flow.ApplyServerName(name2);
            flow.Security = tls.Version ?? "TLS";
        }
        return flow;
    }

    private void OnDns(DnsResolvedEvent e)
    {
        var entry = new DnsEntry(e.Name.TrimEnd('.').ToLowerInvariant(), e.Time);
        foreach (var raw in e.Addresses)
        {
            var address = FlowKey.Normalize(raw);
            _dns[(e.ProcessId, address)] = entry;
            // Запрос мог выполнить системный резолвер, поэтому есть и общая запись.
            _dns[(-1, address)] = entry;
        }
    }

    private string? FindDns(int pid, IPAddress address, DateTimeOffset now)
    {
        if (!_dns.TryGetValue((pid, address), out var entry) && !_dns.TryGetValue((-1, address), out entry)) return null;
        return now - entry.Time < DnsLifetime ? entry.Name : null;
    }

    private void TrimDns(DateTimeOffset now)
    {
        foreach (var (key, _) in _dns.OrderBy(p => p.Value.Time).Take(_dns.Count - MaxDnsEntries / 2).ToList())
            _dns.Remove(key);
    }

    private void OnClientHello(TlsClientHelloEvent e)
    {
        if (OpenFlow(e.Key) is { } flow)
        {
            flow.ApplyServerName(e.ServerName);
            flow.Security ??= "TLS";
            _dirty.Add(flow);
            return;
        }
        Pending(e.Key, e.Time).Names.Add(e.ServerName);
    }

    private void OnServerHello(TlsServerHelloEvent e)
    {
        if (OpenFlow(e.Key) is { } flow)
        {
            flow.Security = e.Version;
            _dirty.Add(flow);
            return;
        }
        Pending(e.Key, e.Time).Version = e.Version;
    }

    private Flow? OpenFlow(FlowKey key) => _flows.TryGetValue(key, out var f) && !f.Closed ? f : null;

    // Npcap обычно опережает ETW: сведения о TLS ждут появления самого соединения.
    private PendingTls Pending(FlowKey key, DateTimeOffset time)
    {
        if (!_pendingTls.TryGetValue(key, out var pending)) _pendingTls[key] = pending = new PendingTls(time);
        return pending;
    }

    private sealed record DnsEntry(string Name, DateTimeOffset Time);

    private sealed class PendingTls(DateTimeOffset time)
    {
        public DateTimeOffset Time { get; } = time;
        public List<string?> Names { get; } = [];
        public string? Version { get; set; }
    }

    private sealed class Flow(long sequence, FlowKey key, int pid, ProcessDetails process, DateTimeOffset startedAt)
    {
        private readonly DateTimeOffset _started = startedAt;
        public DateTimeOffset LastSeen { get; private set; } = startedAt;
        public ConnectionDirection Direction { get; init; }
        public bool Closed { get; set; }
        public string? Domain { get; set; }
        public string? DnsName { get; set; }
        public DomainSource DomainSource { get; set; }
        public string? Security { get; set; }
        public long Sent { get; set; }
        public long Received { get; set; }

        public void Touch(DateTimeOffset time)
        {
            if (time > LastSeen) LastSeen = time;
        }

        /// <summary>
        /// Средства обхода DPI шлют поддельный ClientHello с чужим именем рядом с настоящим.
        /// Имя, совпавшее с DNS, считаем настоящим, иначе берём последнее.
        /// </summary>
        public void ApplyServerName(string? name)
        {
            if (name is null) return;
            if (DomainSource == DomainSource.Sni && Domain == DnsName) return;
            Domain = name;
            DomainSource = DomainSource.Sni;
        }

        public ConnectionRecord ToRecord(long session) => new()
        {
            SessionId = session, Sequence = sequence, StartedAt = _started, LastSeenAt = LastSeen, IsClosed = Closed,
            ProcessId = pid, ProcessName = process.Name, ProcessPath = process.Path,
            Protocol = key.Protocol, Direction = Direction,
            LocalAddress = key.Local.ToString(), LocalPort = key.LocalPort,
            RemoteAddress = key.Remote.ToString(), RemotePort = key.RemotePort,
            Domain = Domain, DomainSource = DomainSource, Security = Security,
            BytesSent = Sent, BytesReceived = Received
        };
    }
}

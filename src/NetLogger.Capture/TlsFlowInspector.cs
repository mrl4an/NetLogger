using NetLogger.Core;

namespace NetLogger.Capture;

/// <summary>
/// Собирает ClientHello из сегментов TCP. Сегменты могут идти вразнобой и повторяться с другим содержимым
/// (так работают средства обхода DPI), поэтому публикуется каждое успешно прочитанное имя.
/// </summary>
public sealed class TlsFlowInspector(INetworkEventSink sink)
{
    private const int MaxHello = 8192;
    private const int MaxFlows = 10_000;
    private static readonly TimeSpan Lifetime = TimeSpan.FromSeconds(30);
    private readonly Dictionary<FlowKey, HelloBuffer> _flows = [];

    public void OnOutbound(TcpSegment s, DateTimeOffset time)
    {
        var key = new FlowKey(TransportProtocol.Tcp, s.Source, s.SourcePort, s.Destination, s.DestinationPort);
        if (s.IsSyn)
        {
            Add(key, new HelloBuffer(s.Sequence + 1, time));
            return;
        }
        if (s.Payload.IsEmpty) return;
        if (!_flows.TryGetValue(key, out var buffer))
        {
            if (!TlsHelloParser.LooksLikeClientHello(s.Payload)) return;
            buffer = new HelloBuffer(s.Sequence, time);
            Add(key, buffer);
        }
        if (buffer.Write(s.Sequence, s.Payload) && TlsHelloParser.TryParseClientHello(buffer.Contiguous, out var name) &&
            (!buffer.Published || name != buffer.LastName))
        {
            buffer.Published = true;
            buffer.LastName = name;
            sink.Publish(new TlsClientHelloEvent(time, key, name));
        }
    }

    public void OnInbound(TcpSegment s, DateTimeOffset time)
    {
        if (TlsHelloParser.ParseServerHelloVersion(s.Payload) is not { } version) return;
        var key = new FlowKey(TransportProtocol.Tcp, s.Destination, s.DestinationPort, s.Source, s.SourcePort);
        _flows.Remove(key);
        sink.Publish(new TlsServerHelloEvent(time, key, version));
    }

    private void Add(FlowKey key, HelloBuffer buffer)
    {
        if (_flows.Count >= MaxFlows)
        {
            foreach (var (k, b) in _flows)
                if (buffer.Created - b.Created > Lifetime) _flows.Remove(k);
            if (_flows.Count >= MaxFlows) _flows.Clear();
        }
        _flows[key] = buffer;
    }

    private sealed class HelloBuffer(uint start, DateTimeOffset created)
    {
        private byte[]? _data;
        private bool[]? _filled;
        private int _length;

        public DateTimeOffset Created { get; } = created;
        public bool Published { get; set; }
        public string? LastName { get; set; }
        public ReadOnlySpan<byte> Contiguous => _data.AsSpan(0, _length);

        /// <summary>Возвращает false, если сегмент лежит за пределами начала потока.</summary>
        public bool Write(uint sequence, ReadOnlySpan<byte> payload)
        {
            var offset = unchecked(sequence - start);
            if (offset >= MaxHello) return false;
            _data ??= new byte[MaxHello];
            _filled ??= new bool[MaxHello];
            var count = Math.Min(payload.Length, MaxHello - (int)offset);
            payload[..count].CopyTo(_data.AsSpan((int)offset));
            _filled.AsSpan((int)offset, count).Fill(true);
            while (_length < MaxHello && _filled[_length]) _length++;
            return true;
        }
    }
}

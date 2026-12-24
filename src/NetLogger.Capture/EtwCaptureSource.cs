using System.Net;
using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Session;
using NetLogger.Core;

namespace NetLogger.Capture;

/// <summary>Соединения с привязкой к процессам и ответы DNS из Event Tracing for Windows. Требует прав администратора.</summary>
public sealed class EtwCaptureSource(ProcessResolver processes, bool includeLoopback) : ICaptureSource
{
    private const string SessionName = "NetLogger-Capture";
    private const string DnsProvider = "Microsoft-Windows-DNS-Client";
    private const int DnsQueryCompleted = 3008;

    private readonly LocalAddresses _local = new();
    private TraceEventSession? _session;
    private Thread? _thread;
    private INetworkEventSink _sink = null!;

    public string Name => "ETW";
    public bool IsRequired => true;

    public long LostEvents
    {
        get
        {
            try { return _session?.EventsLost ?? 0; }
            catch (Exception) { return 0; } // сессия уже остановлена
        }
    }

    public void Start(INetworkEventSink sink)
    {
        if (TraceEventSession.IsElevated() != true)
            throw new UnauthorizedAccessException("Для записи сетевых событий нужны права администратора.");

        _sink = sink;
        // Одноимённая сессия, оставшаяся после сбоя, при этом останавливается.
        _session = new TraceEventSession(SessionName) { StopOnDispose = true, BufferSizeMB = 64 };
        _session.EnableKernelProvider(KernelTraceEventParser.Keywords.NetworkTCPIP | KernelTraceEventParser.Keywords.Process);
        _session.EnableProvider(DnsProvider, TraceEventLevel.Informational);
        Subscribe(_session.Source);
        _thread = new Thread(() => _session.Source.Process()) { IsBackground = true, Name = "ETW" };
        _thread.Start();
    }

    public void Dispose()
    {
        // Flush отдаёт буферы ядра, чтобы последняя секунда перед паузой не потерялась.
        try { _session?.Flush(); } catch (Exception) { /* сессию могли остановить извне */ }
        _session?.Stop(noThrow: true);
        _thread?.Join(TimeSpan.FromSeconds(5));
        _session?.Dispose();
        _local.Dispose();
    }

    private void Subscribe(ETWTraceEventSource source)
    {
        var kernel = source.Kernel;
        kernel.ProcessStart += e => processes.OnProcessStarted(e.ProcessID, e.ImageFileName);

        kernel.TcpIpConnect += e => Flow(e, FlowEventKind.Connect, TransportProtocol.Tcp, e.saddr, e.sport, e.daddr, e.dport);
        kernel.TcpIpConnectIPV6 += e => Flow(e, FlowEventKind.Connect, TransportProtocol.Tcp, e.saddr, e.sport, e.daddr, e.dport);
        kernel.TcpIpAccept += e => Flow(e, FlowEventKind.Accept, TransportProtocol.Tcp, e.saddr, e.sport, e.daddr, e.dport);
        kernel.TcpIpAcceptIPV6 += e => Flow(e, FlowEventKind.Accept, TransportProtocol.Tcp, e.saddr, e.sport, e.daddr, e.dport);
        kernel.TcpIpDisconnect += e => Flow(e, FlowEventKind.Disconnect, TransportProtocol.Tcp, e.saddr, e.sport, e.daddr, e.dport);
        kernel.TcpIpDisconnectIPV6 += e => Flow(e, FlowEventKind.Disconnect, TransportProtocol.Tcp, e.saddr, e.sport, e.daddr, e.dport);

        kernel.TcpIpSend += e => Flow(e, FlowEventKind.Data, TransportProtocol.Tcp, e.saddr, e.sport, e.daddr, e.dport, sent: e.size);
        kernel.TcpIpSendIPV6 += e => Flow(e, FlowEventKind.Data, TransportProtocol.Tcp, e.saddr, e.sport, e.daddr, e.dport, sent: e.size);
        kernel.TcpIpRecv += e => Flow(e, FlowEventKind.Data, TransportProtocol.Tcp, e.saddr, e.sport, e.daddr, e.dport, received: e.size);
        kernel.TcpIpRecvIPV6 += e => Flow(e, FlowEventKind.Data, TransportProtocol.Tcp, e.saddr, e.sport, e.daddr, e.dport, received: e.size);
        kernel.UdpIpSend += e => Flow(e, FlowEventKind.Data, TransportProtocol.Udp, e.saddr, e.sport, e.daddr, e.dport, sent: e.size);
        kernel.UdpIpSendIPV6 += e => Flow(e, FlowEventKind.Data, TransportProtocol.Udp, e.saddr, e.sport, e.daddr, e.dport, sent: e.size);
        kernel.UdpIpRecv += e => Flow(e, FlowEventKind.Data, TransportProtocol.Udp, e.saddr, e.sport, e.daddr, e.dport, received: e.size);
        kernel.UdpIpRecvIPV6 += e => Flow(e, FlowEventKind.Data, TransportProtocol.Udp, e.saddr, e.sport, e.daddr, e.dport, received: e.size);

        source.Dynamic.AddCallbackForProviderEvents(
            (provider, _) => provider == DnsProvider ? EventFilterResponse.AcceptEvent : EventFilterResponse.RejectProvider,
            OnDns);
    }

    private void Flow(TraceEvent e, FlowEventKind kind, TransportProtocol protocol,
        IPAddress source, int sourcePort, IPAddress destination, int destinationPort, long sent = 0, long received = 0)
    {
        // Собственные подключения (проверка сертификатов, база) в журнале только мешали бы.
        if (e.ProcessID == Environment.ProcessId) return;
        source = FlowKey.Normalize(source);
        destination = FlowKey.Normalize(destination);
        if (!includeLoopback && (IPAddress.IsLoopback(source) || IPAddress.IsLoopback(destination))) return;

        // Для входящих данных порядок адресов в событиях непостоянен, поэтому сторону определяем сами.
        var swap = !_local.Contains(source) && _local.Contains(destination);
        var key = swap
            ? new FlowKey(protocol, destination, destinationPort, source, sourcePort)
            : new FlowKey(protocol, source, sourcePort, destination, destinationPort);
        _sink.Publish(new FlowEvent(new DateTimeOffset(e.TimeStamp), kind, key, e.ProcessID, sent, received));
    }

    private void OnDns(TraceEvent e)
    {
        if ((int)e.ID != DnsQueryCompleted) return;
        if (e.PayloadByName("QueryName") is not string name || name.Length == 0) return;
        var addresses = DnsResults.Parse(e.PayloadByName("QueryResults") as string);
        if (addresses.Count > 0)
            _sink.Publish(new DnsResolvedEvent(new DateTimeOffset(e.TimeStamp), e.ProcessID, name, addresses));
    }
}

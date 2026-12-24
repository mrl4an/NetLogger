using System.Net;
using System.Net.Sockets;
using NetLogger.Core;
using SharpPcap;
using SharpPcap.LibPcap;

namespace NetLogger.Capture;

/// <summary>Читает начало TLS-соединений через Npcap: имя сервера и версию протокола.</summary>
public sealed class NpcapTlsSource : ICaptureSource
{
    // Нужно только начало сегмента, остальное не копируется из драйвера.
    private const int SnapshotLength = 4096;
    // Первый байт данных TCP равен 0x16: запись рукопожатия TLS.
    private const string HandshakeFilter =
        "(ip and tcp[((tcp[12:1] & 0xf0) >> 2):1] = 0x16) or " +
        "(ip6 and ip6[6:1] = 6 and ip6[(40 + ((ip6[52:1] & 0xf0) >> 2)):1] = 0x16)";

    private readonly Lock _lock = new();
    private readonly List<LibPcapLiveDevice> _devices = [];
    private INetworkEventSink _sink = null!;
    private Timer? _restart;
    private bool _disposed;

    public string Name => "Npcap";
    public bool IsRequired => false;
    public long LostEvents => 0;

    public void Start(INetworkEventSink sink)
    {
        _sink = sink;
        lock (_lock) OpenDevices();
        if (_devices.Count == 0) throw new InvalidOperationException("Нет доступных сетевых адаптеров.");
        _restart = new Timer(_ => Restart());
        System.Net.NetworkInformation.NetworkChange.NetworkAddressChanged += OnNetworkChanged;
    }

    public void Dispose()
    {
        System.Net.NetworkInformation.NetworkChange.NetworkAddressChanged -= OnNetworkChanged;
        lock (_lock)
        {
            _disposed = true;
            _restart?.Dispose();
            CloseDevices();
        }
    }

    // Подключение VPN или Wi-Fi даёт серию уведомлений, поэтому ждём, пока сеть успокоится.
    private void OnNetworkChanged(object? sender, EventArgs e)
    {
        lock (_lock)
            if (!_disposed) _restart?.Change(TimeSpan.FromSeconds(2), Timeout.InfiniteTimeSpan);
    }

    private void Restart()
    {
        lock (_lock)
        {
            if (_disposed) return;
            CloseDevices();
            try { OpenDevices(); }
            catch (Exception) { _restart!.Change(TimeSpan.FromSeconds(10), Timeout.InfiniteTimeSpan); }
        }
    }

    private void OpenDevices()
    {
        LibPcapLiveDeviceList devices;
        try { devices = LibPcapLiveDeviceList.New(); }
        catch (Exception ex) when (ex is DllNotFoundException or TypeInitializationException)
        {
            throw new InvalidOperationException("Npcap не установлен, домены и версии TLS из HTTPS недоступны.", ex);
        }

        foreach (var device in devices)
        {
            var addresses = device.Addresses
                .Select(a => a.Addr?.ipAddress)
                .Where(a => a is { AddressFamily: AddressFamily.InterNetwork or AddressFamily.InterNetworkV6 })
                .Select(a => FlowKey.Normalize(a!))
                .Where(a => !IPAddress.IsLoopback(a))
                .ToHashSet();
            if (device.Loopback || addresses.Count == 0) continue;

            try
            {
                device.Open(new DeviceConfiguration { Mode = DeviceModes.None, ReadTimeout = 200, Snaplen = SnapshotLength });
                var outbound = string.Join(" or ", addresses.Select(a => $"src host {a}"));
                device.Filter = $"(tcp and ({outbound})) or {HandshakeFilter}";
                var linkType = (int)device.LinkType;
                var inspector = new TlsFlowInspector(_sink);
                device.OnPacketArrival += (_, capture) =>
                {
                    if (!TcpSegment.TryParse(capture.Data, linkType, out var segment)) return;
                    var time = new DateTimeOffset(capture.Header.Timeval.Date.ToUniversalTime());
                    if (addresses.Contains(segment.Source)) inspector.OnOutbound(segment, time);
                    else inspector.OnInbound(segment, time);
                };
                device.StartCapture();
                _devices.Add(device);
            }
            catch (PcapException)
            {
                device.Dispose(); // отдельный адаптер может не поддерживать захват
            }
        }
    }

    private void CloseDevices()
    {
        foreach (var device in _devices) device.Dispose();
        _devices.Clear();
    }
}

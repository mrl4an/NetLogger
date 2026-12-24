using System.Net;
using System.Net.NetworkInformation;

namespace NetLogger.Capture;

/// <summary>Актуальный набор адресов этого компьютера; обновляется при смене сети.</summary>
internal sealed class LocalAddresses : IDisposable
{
    private volatile HashSet<IPAddress> _addresses = Read();

    public LocalAddresses() => NetworkChange.NetworkAddressChanged += OnChanged;

    public bool Contains(IPAddress address) => IPAddress.IsLoopback(address) || _addresses.Contains(address);

    public void Dispose() => NetworkChange.NetworkAddressChanged -= OnChanged;

    private void OnChanged(object? sender, EventArgs e) => _addresses = Read();

    private static HashSet<IPAddress> Read() => NetworkInterface.GetAllNetworkInterfaces()
        .SelectMany(i => i.GetIPProperties().UnicastAddresses)
        .Select(a => Core.FlowKey.Normalize(a.Address))
        .ToHashSet();
}

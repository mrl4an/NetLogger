using System.Net;
using NetLogger.Core;
using static NetLogger.Tests.TestData;

namespace NetLogger.Tests;

public class FlowTrackerTests
{
    private readonly FlowTracker _tracker = new(1, new FakeProcesses());

    [Fact]
    public void Aggregates_data_into_one_record_and_closes_it()
    {
        _tracker.Publish(new FlowEvent(T0, FlowEventKind.Connect, Key(), 7));
        _tracker.Publish(new FlowEvent(T0.AddSeconds(1), FlowEventKind.Data, Key(), 7, Sent: 100));
        _tracker.Publish(new FlowEvent(T0.AddSeconds(2), FlowEventKind.Data, Key(), 7, Received: 500));
        _tracker.Publish(new FlowEvent(T0.AddSeconds(3), FlowEventKind.Disconnect, Key(), 7));

        var r = Assert.Single(_tracker.CollectChanges(T0.AddSeconds(3)));
        Assert.Equal((100, 500, true, ConnectionDirection.Outbound, "p7.exe"),
            (r.BytesSent, r.BytesReceived, r.IsClosed, r.Direction, r.ProcessName));
        Assert.Empty(_tracker.CollectChanges(T0.AddSeconds(4)));
    }

    [Fact]
    public void Late_data_joins_closed_flow_but_new_connect_starts_another()
    {
        _tracker.Publish(new FlowEvent(T0, FlowEventKind.Connect, Key(), 7));
        _tracker.Publish(new FlowEvent(T0, FlowEventKind.Disconnect, Key(), 7));
        _tracker.Publish(new FlowEvent(T0, FlowEventKind.Data, Key(), 7, Received: 5));
        Assert.Equal(5, Assert.Single(_tracker.CollectChanges(T0)).BytesReceived);

        _tracker.Publish(new FlowEvent(T0.AddSeconds(1), FlowEventKind.Connect, Key(), 7));
        Assert.Equal(2, Assert.Single(_tracker.CollectChanges(T0.AddSeconds(1))).Sequence);
    }

    [Fact]
    public void Tls_seen_before_connection_is_applied_and_overrides_dns()
    {
        _tracker.Publish(new DnsResolvedEvent(T0, 7, "Alias.example.", [IPAddress.Parse("::ffff:93.184.216.34")]));
        _tracker.Publish(new TlsClientHelloEvent(T0, Key(), "real.example"));
        _tracker.Publish(new TlsServerHelloEvent(T0, Key(), "TLS 1.3"));
        _tracker.Publish(new FlowEvent(T0, FlowEventKind.Connect, Key(), 7));

        var r = Assert.Single(_tracker.CollectChanges(T0));
        Assert.Equal(("real.example", DomainSource.Sni, "TLS 1.3"), (r.Domain, r.DomainSource, r.Security));
    }

    [Theory]
    [InlineData("real.example", "fake.example")]
    [InlineData("fake.example", "real.example")]
    public void Name_confirmed_by_dns_wins_over_decoy(string first, string second)
    {
        _tracker.Publish(new DnsResolvedEvent(T0, 7, "real.example", [Key().Remote]));
        _tracker.Publish(new FlowEvent(T0, FlowEventKind.Connect, Key(), 7));
        _tracker.Publish(new TlsClientHelloEvent(T0, Key(), first));
        _tracker.Publish(new TlsClientHelloEvent(T0, Key(), second));
        Assert.Equal("real.example", Assert.Single(_tracker.CollectChanges(T0)).Domain);
    }

    [Fact]
    public void Dns_of_another_process_is_a_fallback()
    {
        _tracker.Publish(new DnsResolvedEvent(T0, 99, "site.example", [Key().Remote]));
        _tracker.Publish(new FlowEvent(T0, FlowEventKind.Connect, Key(), 7));
        Assert.Equal("site.example", Assert.Single(_tracker.CollectChanges(T0)).Domain);
    }

    [Fact]
    public void Idle_udp_flow_is_closed()
    {
        _tracker.Publish(new FlowEvent(T0, FlowEventKind.Data, Key(protocol: TransportProtocol.Udp), 7, Sent: 1));
        var open = Assert.Single(_tracker.CollectChanges(T0));
        Assert.Equal((false, "QUIC"), (open.IsClosed, open.Security));
        Assert.True(Assert.Single(_tracker.CollectChanges(T0.AddMinutes(2))).IsClosed);
    }
}

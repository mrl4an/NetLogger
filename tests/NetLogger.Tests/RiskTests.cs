using System.Net;
using NetLogger.Capture;
using NetLogger.Core;
using static NetLogger.Tests.TestData;

namespace NetLogger.Tests;

public class RiskTests
{
    private static RiskFlags Assess(Func<ConnectionRecord, ConnectionRecord> change, bool? signed = true) =>
        new RiskAssessor(new FakeSignatures(signed)).Assess(Record(1, 1, r => change(r with
        {
            Direction = ConnectionDirection.Outbound, Domain = "a.example", ProcessPath = @"C:\Program Files\app.exe"
        }))).RiskFlags;

    [Fact]
    public void Ordinary_connection_has_no_flags() => Assert.Equal(RiskFlags.None, Assess(r => r));

    [Fact]
    public void Flags_are_combined()
    {
        var flags = Assess(r => r with { Domain = null, RemotePort = 4444, Security = "TLS 1.0",
            ProcessPath = Path.Combine(Path.GetTempPath(), "x.exe") }, signed: false);
        Assert.Equal(RiskFlags.NoDomain | RiskFlags.UnusualPort | RiskFlags.ObsoleteTls | RiskFlags.TemporaryFolder |
                     RiskFlags.UnsignedProgram, flags);
        Assert.Equal(RiskLevel.High, Risk.Level(Risk.Score(flags)));
    }

    [Theory]
    [InlineData("192.168.1.1")]
    [InlineData("fe80::1")]
    [InlineData("239.1.1.1")]
    public void Local_network_is_not_assessed(string address) =>
        Assert.Equal(RiskFlags.None, Assess(r => r with { Domain = null, RemoteAddress = address, RemotePort = 4444 }, signed: false));

    [Fact]
    public void Unknown_signature_is_not_a_flag() => Assert.Equal(RiskFlags.None, Assess(r => r, signed: null));

    [Fact]
    public void Lets_encrypt_alone_is_not_suspicious()
    {
        var c = CertificateInfo.Received("a.example", 443, T0, "Let's Encrypt", T0.AddDays(-1), T0.AddDays(89), null);
        Assert.Equal(RiskFlags.LetsEncrypt | RiskFlags.FreshCertificate, c.RiskFlags);
        Assert.Equal(RiskLevel.Low, Risk.Level(Record(1, 1, r => r with { Certificate = c }).RiskScore));
    }

    [Theory]
    [InlineData("com")]
    [InlineData("*")]
    [InlineData("https://a.example/")]
    [InlineData("")]
    public void Overly_broad_or_malformed_domain_rule_is_rejected(string input) =>
        Assert.Null(WhitelistRule.TryCreate(WhitelistKind.Domain, input));

    [Theory]
    [InlineData("8.8.8.8", true)]
    [InlineData("172.32.0.1", true)]
    [InlineData("172.16.0.1", false)]
    [InlineData("100.64.0.1", false)]
    [InlineData("18.19.0.1", true)]
    [InlineData("198.18.0.1", false)]
    [InlineData("2606:4700::1", true)]
    [InlineData("fd00::1", false)]
    public void Public_addresses(string address, bool expected) =>
        Assert.Equal(expected, Addresses.IsPublic(IPAddress.Parse(address)));

    [Fact]
    public void Authenticode_distinguishes_signed_unsigned_and_missing()
    {
        var verifier = new AuthenticodeVerifier();
        var dotnet = Environment.ProcessPath!; // testhost.exe подписан Microsoft
        Assert.True(verifier.IsSigned(dotnet));
        Assert.False(verifier.IsSigned(typeof(RiskTests).Assembly.Location));
        Assert.Null(verifier.IsSigned(@"C:\нет такого файла.exe"));
    }
}

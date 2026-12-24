using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using NetLogger.Core;

namespace NetLogger.Capture;

/// <summary>Выполняет рукопожатие TLS с тем же адресом, к которому обращалась программа, и сразу закрывает соединение.</summary>
public sealed class TlsCertificateProbe : ICertificateProbe
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(20);

    public async Task<CertificateInfo> CheckAsync(string host, string address, int port, CancellationToken ct)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(Timeout);
        CertificateInfo? result = null;
        try
        {
            using var client = new TcpClient(IPAddress.Parse(address).AddressFamily);
            await client.ConnectAsync(IPAddress.Parse(address), port, limit.Token);
            await using var tls = new SslStream(client.GetStream());
            await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = host,
                CertificateChainPolicy = new X509ChainPolicy
                {
                    RevocationMode = X509RevocationMode.NoCheck, UrlRetrievalTimeout = TimeSpan.FromSeconds(5)
                },
                // Данные не передаются, поэтому принимаем любой сертификат, а ошибки записываем в результат.
                RemoteCertificateValidationCallback = (_, certificate, chain, errors) =>
                {
                    if (certificate is not null) result = Describe(host, port, new X509Certificate2(certificate), chain, errors);
                    return true;
                }
            }, limit.Token);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return result ?? CertificateInfo.Failed(host, port, DateTimeOffset.Now, "сервер не ответил вовремя");
        }
        catch (Exception ex) when (ex is SocketException or IOException or AuthenticationException or CryptographicException or ArgumentException)
        {
            return result ?? CertificateInfo.Failed(host, port, DateTimeOffset.Now, ex.Message);
        }
        return result ?? CertificateInfo.Failed(host, port, DateTimeOffset.Now, "сервер не прислал сертификат");
    }

    private static CertificateInfo Describe(string host, int port, X509Certificate2 certificate, X509Chain? chain, SslPolicyErrors errors)
    {
        using (certificate)
        {
            var problems = new List<string>();
            if (errors.HasFlag(SslPolicyErrors.RemoteCertificateNameMismatch)) problems.Add("выдан для другого домена");
            if (errors.HasFlag(SslPolicyErrors.RemoteCertificateChainErrors))
            {
                var status = (chain?.ChainStatus ?? []).Aggregate(X509ChainStatusFlags.NoError, (all, s) => all | s.Status);
                if (status.HasFlag(X509ChainStatusFlags.NotTimeValid)) problems.Add("срок действия истёк или не наступил");
                if ((status & (X509ChainStatusFlags.UntrustedRoot | X509ChainStatusFlags.PartialChain)) != 0)
                    problems.Add("издатель не является доверенным");
                if (problems.Count == 0) problems.Add($"ошибка цепочки: {status}");
            }
            return CertificateInfo.Received(host, port, DateTimeOffset.Now, Organization(certificate.IssuerName),
                certificate.NotBefore, certificate.NotAfter, problems.Count == 0 ? null : string.Join(", ", problems));
        }
    }

    /// <summary>Организация издателя, а если она не указана, то его имя.</summary>
    private static string Organization(X500DistinguishedName issuer)
    {
        string? name = null;
        foreach (var part in issuer.EnumerateRelativeDistinguishedNames())
        {
            if (part.HasMultipleElements) continue;
            var oid = part.GetSingleElementType().Value;
            if (oid == "2.5.4.10" && part.GetSingleElementValue() is { Length: > 0 } organization) return organization;
            if (oid == "2.5.4.3") name = part.GetSingleElementValue();
        }
        return string.IsNullOrEmpty(name) ? "Неизвестный издатель" : name;
    }
}

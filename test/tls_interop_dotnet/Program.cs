// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: Apache-2.0
//
// Minimal .NET TLS 1.3 peer for cross-language interop tests
// (ci/tls-interop-smoke.sh). Uses only the BCL.

using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;

internal static class Program
{
    private static X509Certificate2 LoadPemWithKey(string certPath, string keyPath)
    {
        X509Certificate2 cert = X509Certificate2.CreateFromPemFile(certPath, keyPath);
        // SChannel on Windows cannot use the ephemeral key created from PEM;
        // reimport as PKCS#12 so SslStream has a usable persisted key handle.
        if (OperatingSystem.IsWindows())
        {
            return new X509Certificate2(cert.Export(X509ContentType.Pkcs12));
        }
        return cert;
    }

    private static async Task<int> Main(string[] args)
    {
        if (args.Length < 3)
        {
            Console.Error.WriteLine(
                "usage: tls_interop_dotnet server <cert> <key> | " +
                "client <host> <port> <cert> <key> <ca>");
            return 2;
        }
        string mode = args[0];
        bool useTls12 =
            Environment.GetEnvironmentVariable("TLS_INTEROP_DOTNET_TLS12") == "1";
        SslProtocols protocols = useTls12 ? SslProtocols.Tls12 : SslProtocols.Tls13;
        if (mode == "server")
        {
            var cert = LoadPemWithKey(args[1], args[2]);
            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            int port = ((IPEndPoint)listener.LocalEndpoint).Port;
            Console.WriteLine($"PORT {port}");
            Console.Out.Flush();
            using var client = await listener.AcceptTcpClientAsync();
            using var ssl = new SslStream(client.GetStream(), false);
            await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
            {
                ServerCertificate = cert,
                EnabledSslProtocols = protocols,
                ClientCertificateRequired = false,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
            });
            Console.WriteLine(
                $"DOTNET_SERVER_OK protocol={ssl.SslProtocol} " +
                $"cipher={ssl.NegotiatedCipherSuite}");
            return 0;
        }
        if (mode == "client")
        {
            if (args.Length < 6)
            {
                Console.Error.WriteLine("client needs host port cert key ca");
                return 2;
            }
            string host = args[1];
            int port = int.Parse(args[2]);
            var clientCert = LoadPemWithKey(args[3], args[4]);
            var ca = X509Certificate2.CreateFromPem(File.ReadAllText(args[5]));
            using var tcp = new TcpClient();
            await tcp.ConnectAsync(IPAddress.Loopback, port);
            using var ssl = new SslStream(tcp.GetStream(), false,
                (sender, cert, chain, errors) =>
                {
                    if (cert == null)
                        return false;
                    using var c = new X509Certificate2(cert);
                    using var ch = new X509Chain();
                    ch.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
                    ch.ChainPolicy.CustomTrustStore.Add(ca);
                    ch.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
                    bool built = ch.Build(c);
                    string? dns = c.GetNameInfo(X509NameType.DnsName, false);
                    return built && string.Equals(dns, "localhost",
                        StringComparison.OrdinalIgnoreCase);
                });
            await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = "localhost",
                ClientCertificates = new X509CertificateCollection { clientCert },
                EnabledSslProtocols = protocols,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
            });
            Console.WriteLine(
                $"DOTNET_CLIENT_OK protocol={ssl.SslProtocol} " +
                $"cipher={ssl.NegotiatedCipherSuite}");
            return 0;
        }
        Console.Error.WriteLine("unknown mode " + mode);
        return 2;
    }
}

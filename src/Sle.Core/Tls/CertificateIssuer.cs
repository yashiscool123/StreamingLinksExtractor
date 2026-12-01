using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Sle.Core.Tls;

/// <summary>
/// The local certificate authority behind opt-in HTTPS decryption: a root certificate that is created
/// once and kept as a PFX in the application's private storage, plus one short-lived leaf certificate
/// per host. Nothing here installs or trusts anything; each platform decides how the user approves the
/// root certificate.
/// </summary>
public sealed class CertificateIssuer : IDisposable
{
    private const string Subject =
        "CN=Streaming Link Extractor Local CA, O=Streaming Link Extractor, OU=Local only";

    private static readonly TimeSpan LeafLifetime = TimeSpan.FromDays(365);

    private readonly ConcurrentDictionary<string, X509Certificate2> _leaves =
        new(StringComparer.OrdinalIgnoreCase);

    private readonly object _leafGate = new();

    private CertificateIssuer(X509Certificate2 root, string path)
    {
        Root = root;
        FilePath = path;
    }

    /// <summary>The root certificate, with its private key.</summary>
    public X509Certificate2 Root { get; }

    /// <summary>Where the PFX lives. Never copy this file off the device.</summary>
    public string FilePath { get; }

    public string Thumbprint => Root.Thumbprint;

    /// <summary>Loads the CA from <paramref name="path"/>, creating it when missing or expired.</summary>
    public static CertificateIssuer LoadOrCreate(string path)
    {
        if (File.Exists(path))
        {
            try
            {
                var existing = X509CertificateLoader.LoadPkcs12FromFile(path, null,
                    X509KeyStorageFlags.UserKeySet | X509KeyStorageFlags.Exportable);

                if (existing.HasPrivateKey && existing.NotAfter > DateTime.Now.AddDays(30))
                    return new CertificateIssuer(existing, path);

                existing.Dispose();
            }
            catch (Exception)
            {
                // A damaged CA file is replaced rather than blocking the feature.
            }
        }

        var directory = Path.GetDirectoryName(path);
        if (!string.IsNullOrEmpty(directory)) Directory.CreateDirectory(directory);

        using var key = RSA.Create(3072);
        var request = new CertificateRequest(Subject, key, HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);

        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign | X509KeyUsageFlags.DigitalSignature,
            true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));

        using var created = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddYears(10));

        File.WriteAllBytes(path, created.Export(X509ContentType.Pfx));

        var root = X509CertificateLoader.LoadPkcs12FromFile(path, null,
            X509KeyStorageFlags.UserKeySet | X509KeyStorageFlags.Exportable);

        return new CertificateIssuer(root, path);
    }

    /// <summary>The root certificate without its private key, ready to be shown or installed.</summary>
    public X509Certificate2 GetPublicRoot() =>
        X509CertificateLoader.LoadCertificate(Root.Export(X509ContentType.Cert));

    /// <summary>PEM text a user can install by hand on Android or iOS.</summary>
    public string ExportRootPem()
    {
        var builder = new System.Text.StringBuilder();
        builder.AppendLine("-----BEGIN CERTIFICATE-----");

        foreach (var line in Convert.ToBase64String(Root.Export(X509ContentType.Cert))
                     .Chunk(64)
                     .Select(chunk => new string(chunk)))
        {
            builder.AppendLine(line);
        }

        builder.AppendLine("-----END CERTIFICATE-----");
        return builder.ToString();
    }

    /// <summary>A leaf certificate for one host, cached in memory.</summary>
    public X509Certificate2 GetLeaf(string host)
    {
        var name = string.IsNullOrWhiteSpace(host) ? "localhost" : host.Trim().TrimEnd('.');

        if (_leaves.TryGetValue(name, out var cached) && cached.NotAfter > DateTime.Now.AddDays(7))
            return cached;

        lock (_leafGate)
        {
            if (_leaves.TryGetValue(name, out cached) && cached.NotAfter > DateTime.Now.AddDays(7))
                return cached;

            var leaf = CreateLeaf(name);
            _leaves[name] = leaf;
            return leaf;
        }
    }

    private X509Certificate2 CreateLeaf(string host)
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest($"CN={host}", key, HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);

        var names = new SubjectAlternativeNameBuilder();
        if (IPAddress.TryParse(host, out var address)) names.AddIpAddress(address);
        else names.AddDnsName(host);

        request.CertificateExtensions.Add(names.Build());
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, false));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            new OidCollection { new("1.3.6.1.5.5.7.3.1") }, false));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));

        using var signed = request.Create(Root, DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.Add(LeafLifetime), RandomNumberGenerator.GetBytes(16));

        using var withKey = signed.CopyWithPrivateKey(key);

        // SslStream needs a persisted key on Windows, so the leaf is round-tripped through a PFX.
        return X509CertificateLoader.LoadPkcs12(withKey.Export(X509ContentType.Pfx), null,
            X509KeyStorageFlags.UserKeySet | X509KeyStorageFlags.Exportable);
    }

    public void Dispose()
    {
        foreach (var leaf in _leaves.Values) leaf.Dispose();
        _leaves.Clear();
        Root.Dispose();
    }
}

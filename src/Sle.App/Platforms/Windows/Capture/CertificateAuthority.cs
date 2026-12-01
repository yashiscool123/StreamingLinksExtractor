using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Sle.App.Capture;

/// <summary>
/// The local certificate authority behind opt-in HTTPS decryption.
///
/// It is a normal PFX in the user's profile, trusted only in the current user's root store, and it
/// signs one short-lived leaf certificate per host on demand. Nothing is installed unless the user
/// switches the option on, and <see cref="Untrust"/> removes it again.
/// </summary>
internal sealed class CertificateAuthority : IDisposable
{
    private const string Subject =
        "CN=Streaming Link Extractor Local CA, O=Streaming Link Extractor, OU=Local only";

    private static readonly TimeSpan LeafLifetime = TimeSpan.FromDays(365);

    private readonly ConcurrentDictionary<string, X509Certificate2> _leaves =
        new(StringComparer.OrdinalIgnoreCase);

    private readonly object _leafGate = new();

    private CertificateAuthority(X509Certificate2 root) => Root = root;

    public X509Certificate2 Root { get; }

    public string Thumbprint => Root.Thumbprint;

    public bool IsTrusted => IsTrustedInCurrentUser(Root);

    /// <summary>Loads the CA from disk, replacing a damaged or expiring one.</summary>
    public static CertificateAuthority LoadOrCreate(string path)
    {
        if (File.Exists(path))
        {
            try
            {
                var existing = X509CertificateLoader.LoadPkcs12FromFile(path, null,
                    X509KeyStorageFlags.UserKeySet | X509KeyStorageFlags.Exportable);

                if (existing.HasPrivateKey && existing.NotAfter > DateTime.Now.AddDays(30))
                    return new CertificateAuthority(existing);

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

        return new CertificateAuthority(root);
    }

    /// <summary>
    /// Adds the CA to the current user's root store. Windows shows its own confirmation prompt; a
    /// refusal simply leaves <see cref="IsTrusted"/> false.
    /// </summary>
    public bool EnsureTrusted()
    {
        if (IsTrusted) return true;

        try
        {
            using var store = new X509Store(StoreName.Root, StoreLocation.CurrentUser);
            store.Open(OpenFlags.ReadWrite);

            using var publicOnly = X509CertificateLoader.LoadCertificate(Root.Export(X509ContentType.Cert));
            store.Add(publicOnly);
        }
        catch (Exception)
        {
            // Reported through IsTrusted.
        }

        return IsTrusted;
    }

    /// <summary>Removes the CA from the current user's root store; the PFX stays for reuse.</summary>
    public void RemoveTrust()
    {
        try
        {
            using var store = new X509Store(StoreName.Root, StoreLocation.CurrentUser);
            store.Open(OpenFlags.ReadWrite);

            foreach (var match in store.Certificates
                         .Find(X509FindType.FindByThumbprint, Thumbprint, validOnly: false))
            {
                store.Remove(match);
            }
        }
        catch (Exception)
        {
            // A store that cannot be opened already means the CA is not trusted from this process.
        }
    }

    public static void Untrust(string path)
    {
        if (!File.Exists(path)) return;

        try
        {
            using var authority = LoadOrCreate(path);
            authority.RemoveTrust();
        }
        catch (Exception)
        {
            // Best effort: the user can also remove it in "Manage user certificates".
        }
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

    private static bool IsTrustedInCurrentUser(X509Certificate2 certificate)
    {
        try
        {
            using var store = new X509Store(StoreName.Root, StoreLocation.CurrentUser);
            store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);

            return store.Certificates
                .Find(X509FindType.FindByThumbprint, certificate.Thumbprint, validOnly: false)
                .Count > 0;
        }
        catch (Exception)
        {
            return false;
        }
    }

    public void Dispose()
    {
        foreach (var leaf in _leaves.Values) leaf.Dispose();
        _leaves.Clear();
        Root.Dispose();
    }
}

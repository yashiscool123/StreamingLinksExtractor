using System.Security.Cryptography.X509Certificates;
using Sle.Core.Tls;

namespace Sle.App.Capture;

/// <summary>
/// The Windows side of opt-in HTTPS decryption: the shared <see cref="CertificateIssuer"/> plus the
/// current user's root store. Nothing is installed unless the user switches the option on, and
/// <see cref="RemoveTrust"/> takes it out again.
/// </summary>
internal sealed class CertificateAuthority : IDisposable
{
    private readonly CertificateIssuer _issuer;

    private CertificateAuthority(CertificateIssuer issuer) => _issuer = issuer;

    public X509Certificate2 Root => _issuer.Root;

    public string Thumbprint => _issuer.Thumbprint;

    public bool IsTrusted => IsTrustedInCurrentUser(_issuer.Root);

    public static CertificateAuthority LoadOrCreate(string path) =>
        new(CertificateIssuer.LoadOrCreate(path));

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
            store.Add(_issuer.GetPublicRoot());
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

    public X509Certificate2 GetLeaf(string host) => _issuer.GetLeaf(host);

    public void Dispose() => _issuer.Dispose();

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
}

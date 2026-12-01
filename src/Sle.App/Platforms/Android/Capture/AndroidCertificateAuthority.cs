using System.Security.Cryptography;
using Java.Security;
using Java.Security.Cert;
using Sle.App.Services;
using Sle.Core.Tls;

namespace Sle.App.Capture;

/// <summary>
/// The Android side of opt-in HTTPS decryption. Android 11 and later refuse to let an app install a
/// CA certificate, so the user installs the exported PEM by hand; everything here prepares that file,
/// reports whether the certificate is actually trusted, and opens the screen where it is installed.
/// </summary>
internal static class AndroidCertificateAuthority
{
    public static string KeyPath => Path.Combine(FileSystem.AppDataDirectory, "sle.ca.pfx");

    public static CertificateIssuer LoadOrCreate() => CertificateIssuer.LoadOrCreate(KeyPath);

    /// <summary>True when this root certificate is in the user's CA store.</summary>
    public static bool IsTrusted(CertificateIssuer issuer)
    {
        try
        {
            using var store = KeyStore.GetInstance("AndroidCAStore")!;
            store.Load(null, null);

            var wanted = issuer.Thumbprint;
            var aliases = store.Aliases()!;

            while (aliases.HasMoreElements)
            {
                var alias = aliases.NextElement()?.ToString();
                if (string.IsNullOrEmpty(alias)) continue;
                if (store.GetCertificate(alias) is not X509Certificate certificate) continue;

                var encoded = certificate.GetEncoded();
                if (encoded is null) continue;

                if (Convert.ToHexString(SHA1.HashData(encoded)) == wanted) return true;
            }
        }
        catch (Exception)
        {
            // A store that cannot be read simply means "not trusted yet".
        }

        return false;
    }

    /// <summary>
    /// Writes SLE-ca.pem into the downloads folder, where the system certificate installer can find
    /// it. Returns the path so the caller can tell the user exactly what to pick.
    /// </summary>
    public static string ExportPem(CertificateIssuer issuer)
    {
        var directory = PlatformEngine.DefaultDownloadFolder;
        Directory.CreateDirectory(directory);

        var path = Path.Combine(directory, "SLE-ca.pem");
        File.WriteAllText(path, issuer.ExportRootPem());
        return path;
    }

    /// <summary>Opens the system screen that installs a CA certificate.</summary>
    public static void OpenInstallSettings()
    {
        var intent = new Android.Content.Intent(Android.Provider.Settings.ActionSecuritySettings);
        intent.AddFlags(Android.Content.ActivityFlags.NewTask);
        Android.App.Application.Context.StartActivity(intent);
    }
}

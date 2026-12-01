using System.Net;
using Android.Content;
using Android.Content.PM;
using Android.Net;
using Java.Net;
using Microsoft.Maui.ApplicationModel;

namespace Sle.App.Capture;

/// <summary>
/// Maps a captured TCP flow back to the app that owns the socket.
/// API 29+ exposes ConnectivityManager.getConnectionOwnerUid for exactly this.
/// </summary>
internal static class AndroidAppResolver
{
    private static readonly Dictionary<int, (string App, string Package)> Cache = new();
    private static readonly object Gate = new();
    private static readonly (string, string) Unknown = ("Unknown app", "uid:unknown");

    public static (string App, string Package) Resolve(IPAddress clientAddress, int clientPort,
        IPAddress serverAddress, int serverPort, int protocol = 6)
    {
        var uid = TryGetUid(clientAddress, clientPort, serverAddress, serverPort, protocol);
        if (uid < 0) return Unknown;

        lock (Gate)
        {
            if (Cache.TryGetValue(uid, out var cached)) return cached;

            var resolved = LookupPackage(uid);
            Cache[uid] = resolved;
            return resolved;
        }
    }

    private static int TryGetUid(IPAddress clientAddress, int clientPort, IPAddress serverAddress,
        int serverPort, int protocol)
    {
        try
        {
            if (OperatingSystem.IsAndroidVersionAtLeast(29))
            {
                var context = Platform.AppContext;
                var manager = context.GetSystemService(Context.ConnectivityService) as ConnectivityManager;
                if (manager is null) return -1;

                var local = new InetSocketAddress(clientAddress.ToString(), clientPort);
                var remote = new InetSocketAddress(serverAddress.ToString(), serverPort);
                // The binding takes the raw protocol number (6 = TCP, 17 = UDP) on this level.
                return manager.GetConnectionOwnerUid(protocol, local, remote);
            }
        }
        catch (Exception)
        {
            // Fall through: the platform refused the query.
        }

        return -1;
    }

    private static (string, string) LookupPackage(int uid)
    {
        try
        {
            var context = Platform.AppContext;
            var pm = context.PackageManager;
            if (pm is null) return Unknown;

            var packages = pm.GetPackagesForUid(uid);
            if (packages is null || packages.Length == 0)
                return ("uid " + uid, "uid:" + uid);

            var package = packages[0];
            var info = pm.GetApplicationInfo(package, 0);
            var label = info is null ? package : pm.GetApplicationLabel(info);
            var name = string.IsNullOrWhiteSpace(label) ? package : label;
            return (name!, package);
        }
        catch (Exception)
        {
            return ("uid " + uid, "uid:" + uid);
        }
    }
}

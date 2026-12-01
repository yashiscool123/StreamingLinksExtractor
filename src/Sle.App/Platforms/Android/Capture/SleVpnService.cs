using System.Net;
using Android.App;
using Android.Content;
using Android.Net;
using Android.OS;
using Microsoft.Maui.ApplicationModel;
using Sle.App.Services;
using Sle.Core.Configuration;
using Sle.Core.Models;
using Sle.Core.Storage;

namespace Sle.App.Capture;

/// <summary>
/// Foreground VPN service: it stays alive until the user presses Stop, the notification action is
/// used, Android revokes the tunnel, or the process is killed from outside (STICKY restart).
/// </summary>
[Service(Exported = false, Permission = "android.permission.BIND_VPN_SERVICE",
         ForegroundServiceType = global::Android.Content.PM.ForegroundService.TypeSpecialUse)]
[IntentFilter(new[] { "android.net.VpnService" })]
public sealed class SleVpnService : global::Android.Net.VpnService
{
    public const string ActionStart = "com.sle.streaminglinks.START";
    public const string ActionStop = "com.sle.streaminglinks.STOP";
    public const string ExtraFolder = "folder";
    public const string ExtraCredentials = "credentials";

    private const string ChannelId = "sle_capture";
    private const string PrefsName = "sle.capture";
    private const string PrefFolder = "folder";
    private const string PrefCredentials = "credentials";
    private const int NotificationId = 4711;
    private const string Tag = "SLE";

    private static readonly IPAddress TunnelAddress = IPAddress.Parse("10.8.0.1");
    private static readonly IPAddress FakeDns = IPAddress.Parse("10.8.0.2");

    private ParcelFileDescriptor? _tun;
    private VpnTunnel? _tunnel;
    private CsvLogWriter? _writer;
    private PowerManager.WakeLock? _wakeLock;

    public static bool IsRunning { get; private set; }

    public static string? CurrentCsvPath { get; private set; }

    public static event Action? StateChanged;

    public override IBinder? OnBind(Intent? intent) => null;

    public override StartCommandResult OnStartCommand(Intent? intent, StartCommandFlags flags, int startId)
    {
        var action = intent?.Action;

        if (action == ActionStop)
        {
            StopCapture();
            return StartCommandResult.NotSticky;
        }

        var prefs = GetSharedPreferences(PrefsName, FileCreationMode.Private);

        var folder = intent?.GetStringExtra(ExtraFolder);
        if (string.IsNullOrWhiteSpace(folder))
        {
            folder = prefs?.GetString(PrefFolder, null);
        }

        if (string.IsNullOrWhiteSpace(folder))
            folder = PlatformEngine.DefaultDownloadFolder;

        var includeCredentials = intent?.HasExtra(ExtraCredentials) == true
            ? intent.GetBooleanExtra(ExtraCredentials, false)
            : prefs?.GetBoolean(PrefCredentials, false) ?? false;

        StartCapture(folder!, includeCredentials);
        return StartCommandResult.Sticky;
    }

    private void StartCapture(string folder, bool includeCredentials)
    {
        if (IsRunning) return;

        GetSharedPreferences(PrefsName, FileCreationMode.Private)!
            .Edit()!
            .PutString(PrefFolder, folder)!
            .PutBoolean(PrefCredentials, includeCredentials)!
            .Apply();

        // Post the notification first: the system started this as a foreground service and
        // kills it if StartForeground does not arrive promptly.
        StartForeground(NotificationId, BuildNotification());

        try
        {
            Directory.CreateDirectory(folder);
            _writer = new CsvLogWriter(folder, DateTimeOffset.Now);
            CurrentCsvPath = _writer.FilePath;

            // The diagnostic log rides beside this capture's CSV, and only when it was asked for.
            if (CaptureHub.Settings.DiagnosticLog) RequestLog.Start(_writer.FilePath);
        }
        catch (Exception ex)
        {
            Log("output folder unusable: " + ex.Message);
            StopForeground(StopForegroundFlags.Remove);
            StopSelf();
            return;
        }

        var builder = new Builder(this);
        builder.SetSession("Streaming Link Extractor");
        builder.AddAddress(TunnelAddress.ToString(), 32);
        builder.AddRoute("0.0.0.0", 0);
        builder.AddDnsServer(FakeDns.ToString());
        builder.SetMtu(1500);

        if (Build.VERSION.SdkInt >= BuildVersionCodes.Q)
            builder.SetMetered(false);

        var resolvers = ReadPhysicalDnsServers();

        try
        {
            _tun = builder.Establish();
        }
        catch (Exception ex)
        {
            Log("establish failed: " + ex.Message);
        }

        if (_tun is null)
        {
            Log("VPN establish returned null");
            RequestLog.Stop();
            _writer?.Dispose();
            _writer = null;
            StopForeground(StopForegroundFlags.Remove);
            StopSelf();
            return;
        }

        AcquireWakeLock();

        var input = new JavaInputStreamAdapter(new Java.IO.FileInputStream(_tun.FileDescriptor));
        var output = new JavaOutputStreamAdapter(new Java.IO.FileOutputStream(_tun.FileDescriptor));

        _tunnel = new VpnTunnel(input, output, fd => Protect(fd), OnCaptured, Log, resolvers,
            includeCredentials, BuildTlsOptions());
        _tunnel.Start();

        IsRunning = true;
        StateChanged?.Invoke();
        Log("capture started -> " + CurrentCsvPath);
    }

    /// <summary>
    /// Decryption is armed only when it is switched on, the CA is really in the user's store and at
    /// least one application was selected; anything less leaves the tunnel exactly as it was.
    /// </summary>
    private VpnTlsOptions? BuildTlsOptions()
    {
        var settings = Sle.App.Services.CaptureHub.Settings;

        if (!settings.TlsInterception || settings.DecryptPackages.Count == 0) return null;

        try
        {
            var issuer = AndroidCertificateAuthority.LoadOrCreate();

            if (!AndroidCertificateAuthority.IsTrusted(issuer))
            {
                issuer.Dispose();
                Log("decrypt off: the local CA is not installed");
                return null;
            }

            return new VpnTlsOptions(issuer,
                new HashSet<string>(settings.DecryptPackages, StringComparer.Ordinal), null,
                settings.ForceTcpForQuic);
        }
        catch (Exception ex)
        {
            Log("decrypt off: " + ex.Message);
            return null;
        }
    }

    private void StopCapture()
    {
        _tunnel?.Stop();
        _tunnel = null;

        try
        {
            _tun?.Close();
        }
        catch (Exception)
        {
            // ignored
        }

        _tun = null;

        RequestLog.Stop();
        _writer?.Dispose();
        _writer = null;

        ReleaseWakeLock();

        IsRunning = false;
        StateChanged?.Invoke();

        StopForeground(StopForegroundFlags.Remove);
        StopSelf();
    }

    public override void OnDestroy()
    {
        StopCapture();
        base.OnDestroy();
    }

    public override void OnRevoke()
    {
        Log("tunnel revoked by the system");
        StopCapture();
        base.OnRevoke();
    }

    private void OnCaptured(CaptureRecord record)
    {
        CaptureStore.Shared.Add(record);
        _writer?.Append(record);
    }

    private List<IPAddress> ReadPhysicalDnsServers()
    {
        var list = new List<IPAddress>();
        try
        {
            var manager = GetSystemService(ConnectivityService) as ConnectivityManager;
            var network = manager?.ActiveNetwork;
            var properties = network is null ? null : manager?.GetLinkProperties(network);
            if (properties is not null)
            {
                foreach (var server in properties.DnsServers)
                {
                    var text = server?.HostAddress;
                    if (string.IsNullOrEmpty(text)) continue;
                    if (IPAddress.TryParse(text, out var parsed) &&
                        parsed.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
                        list.Add(parsed);
                }
            }
        }
        catch (Exception)
        {
            // Fall back to the default resolver set.
        }

        return list;
    }

    private void AcquireWakeLock()
    {
        try
        {
            var power = GetSystemService(PowerService) as PowerManager;
            _wakeLock = power?.NewWakeLock(WakeLockFlags.Partial, "SLE:capture");
            _wakeLock?.Acquire();
        }
        catch (Exception)
        {
            // A missing wake lock must not stop capture.
        }
    }

    private void ReleaseWakeLock()
    {
        try
        {
            if (_wakeLock?.IsHeld == true) _wakeLock.Release();
        }
        catch (Exception)
        {
            // ignored
        }
        _wakeLock = null;
    }

    private Notification BuildNotification()
    {
        if (Build.VERSION.SdkInt >= BuildVersionCodes.O)
        {
            var channel = new NotificationChannel(ChannelId, "Capture", NotificationImportance.Low)
            {
                Description = "Streaming URL capture"
            };
            var manager = GetSystemService(NotificationService) as NotificationManager;
            manager?.CreateNotificationChannel(channel);
        }

        var openIntent = new Intent(this, typeof(MainActivity));
        openIntent.AddFlags(ActivityFlags.SingleTop);
        var openPending = PendingIntent.GetActivity(this, 10, openIntent, PendingIntentFlags.Immutable);

        var stopIntent = new Intent(this, typeof(SleVpnService));
        stopIntent.SetAction(ActionStop);
        var stopPending = PendingIntent.GetService(this, 11, stopIntent, PendingIntentFlags.Immutable);

        Notification.Builder builder = Build.VERSION.SdkInt >= BuildVersionCodes.O
            ? new Notification.Builder(this, ChannelId)
            : new Notification.Builder(this);

        builder.SetContentTitle("Streaming Link Extractor")
            .SetContentText("Capturing streaming URLs. Press Stop to finish.")
            .SetSmallIcon(global::Android.Resource.Drawable.IcMenuUpload)
            .SetOngoing(true)
            .SetContentIntent(openPending)
            .AddAction(new Notification.Action.Builder(
                global::Android.Resource.Drawable.IcMediaPause, "Stop", stopPending).Build());

        return builder.Build()!;
    }

    private void Log(string message)
    {
        global::Android.Util.Log.Info(Tag, message);
        CaptureStatus.Report(message);
    }
}

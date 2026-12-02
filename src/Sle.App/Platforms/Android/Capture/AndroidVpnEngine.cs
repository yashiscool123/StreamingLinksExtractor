using Android.App;
using Android.Content;
using Microsoft.Maui.ApplicationModel;
using Sle.App.Services;
using Sle.Core.Models;

namespace Sle.App.Capture;

/// <summary>Starts and stops <see cref="SleVpnService"/>, including the system VPN consent prompt.</summary>
public sealed class AndroidVpnEngine : ICaptureEngine
{
    // Spelled as a string because the Manifest.Permission constant is annotated API 33 and the
    // version check below is invisible to the platform analyzer.
    private const string PostNotifications = "android.permission.POST_NOTIFICATIONS";

    public string Name => "android-vpn";

    public bool IsRunning => SleVpnService.IsRunning;

    public async Task StartAsync(Action<CaptureRecord> sink)
    {
        var context = Platform.AppContext;

        var consent = global::Android.Net.VpnService.Prepare(context);
        if (consent is not null)
        {
            var activity = MainActivity.Current;
            if (activity is null)
                throw new InvalidOperationException("Open the app window to grant VPN permission.");

            var tcs = new TaskCompletionSource<bool>();
            MainActivity.VpnConsent = tcs;
            activity.StartActivityForResult(consent, MainActivity.RequestVpnConsent);

            var granted = await tcs.Task;
            if (!granted)
                throw new InvalidOperationException("VPN permission was not granted.");
        }

        // Android 13+ hides every notification until POST_NOTIFICATIONS is granted, and the ongoing
        // notification is the only place the service's Stop action lives. Ask here; a refusal is
        // reported by the system and must not stop capture from starting.
        if (global::Android.OS.Build.VERSION.SdkInt >= global::Android.OS.BuildVersionCodes.Tiramisu &&
            context.CheckSelfPermission(PostNotifications) !=
                global::Android.Content.PM.Permission.Granted)
        {
            var activity = MainActivity.Current;
            if (activity is not null)
            {
                var permission = new TaskCompletionSource<bool>();
                MainActivity.NotificationPermission = permission;
                activity.RequestPermissions(
                    new[] { PostNotifications }, MainActivity.RequestNotifications);
                await permission.Task;
            }
        }

        var settings = CaptureHub.Settings;
        var folder = settings.OutputFolder;
        if (string.IsNullOrWhiteSpace(folder))
            throw new InvalidOperationException("Choose an output folder first.");

        var intent = new Intent(context, typeof(SleVpnService));
        intent.SetAction(SleVpnService.ActionStart);
        intent.PutExtra(SleVpnService.ExtraFolder, folder);
        intent.PutExtra(SleVpnService.ExtraCredentials, settings.CaptureCredentials);

        if (global::Android.OS.Build.VERSION.SdkInt >= global::Android.OS.BuildVersionCodes.O)
            context.StartForegroundService(intent);
        else
            context.StartService(intent);

        // The service sets the real status; give it a moment so the UI reports the truth.
        for (var i = 0; i < 40 && !SleVpnService.IsRunning; i++)
            await Task.Delay(50);
    }

    public Task StopAsync()
    {
        var context = Platform.AppContext;
        var intent = new Intent(context, typeof(SleVpnService));
        intent.SetAction(SleVpnService.ActionStop);
        context.StartService(intent);
        return Task.CompletedTask;
    }
}

/// <summary>Last engine message, shown in the UI on Android where the service owns the work.</summary>
public static class CaptureStatus
{
    public static string? Last { get; private set; }

    public static event Action? Changed;

    public static void Report(string message)
    {
        Last = message;
        Changed?.Invoke();
    }
}

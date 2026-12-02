using Android.App;
using Android.Content;
using Android.Content.PM;
using Android.OS;
using Sle.App.Capture;
using Sle.App.Services;

namespace Sle.App;

[Activity(
    Theme = "@style/Maui.SplashTheme",
    MainLauncher = true,
    LaunchMode = LaunchMode.SingleTop,
    ConfigurationChanges = ConfigChanges.ScreenSize | ConfigChanges.Orientation | ConfigChanges.UiMode |
                           ConfigChanges.ScreenLayout | ConfigChanges.SmallestScreenSize | ConfigChanges.Density)]
[IntentFilter(
    new[] { Intent.ActionMain },
    Categories = new[] { "android.intent.category.LEANBACK_LAUNCHER" })]
public class MainActivity : MauiAppCompatActivity
{
    public const int RequestVpnConsent = 1001;
    public const int RequestFolder = 1002;
    public const int RequestNotifications = 1003;

    internal static TaskCompletionSource<bool>? VpnConsent;
    internal static TaskCompletionSource<string?>? FolderSelection;
    internal static TaskCompletionSource<bool>? NotificationPermission;

    public static Activity? Current { get; private set; }

    protected override void OnCreate(Bundle? savedInstanceState)
    {
        base.OnCreate(savedInstanceState);
        Current = this;
    }

    protected override void OnResume()
    {
        base.OnResume();
        Current = this;
    }

    public override void OnRequestPermissionsResult(int requestCode, string[] permissions,
        [global::Android.Runtime.GeneratedEnum] global::Android.Content.PM.Permission[] grantResults)
    {
        base.OnRequestPermissionsResult(requestCode, permissions, grantResults);

        if (requestCode != RequestNotifications) return;

        NotificationPermission?.TrySetResult(
            grantResults.Length > 0 && grantResults[0] == global::Android.Content.PM.Permission.Granted);
        NotificationPermission = null;
    }

    protected override void OnActivityResult(int requestCode, Result resultCode, Intent? data)
    {
        base.OnActivityResult(requestCode, resultCode, data);

        switch (requestCode)
        {
            case RequestVpnConsent:
                VpnConsent?.TrySetResult(resultCode == Result.Ok);
                VpnConsent = null;
                break;

            case RequestFolder:
                FolderSelection?.TrySetResult(
                    resultCode == Result.Ok ? AndroidFolderPicker.ResolveTreePath(data) : null);
                FolderSelection = null;
                break;
        }
    }
}

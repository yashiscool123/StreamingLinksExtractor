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

    internal static TaskCompletionSource<bool>? VpnConsent;
    internal static TaskCompletionSource<string?>? FolderSelection;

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

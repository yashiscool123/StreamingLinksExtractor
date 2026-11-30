namespace Sle.App.Services;

public static class PlatformEngine
{
#if ANDROID
    public static string Name => "android-vpn";

    public static ICaptureEngine Create() => new Sle.App.Capture.AndroidVpnEngine();

    public static string DefaultDownloadFolder => "/storage/emulated/0/Download";
#else
    public static string Name => "windows-proxy";

    public static ICaptureEngine Create() => new Sle.App.Capture.WindowsProxyEngine();

    public static string DefaultDownloadFolder =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads");
#endif
}

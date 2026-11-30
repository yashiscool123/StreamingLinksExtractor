using System.Runtime.InteropServices;
using Microsoft.Win32;
using Sle.Core.Configuration;

namespace Sle.App.Capture;

/// <summary>
/// Switches the per-user WinINET proxy to the SLE capture proxy and restores the previous
/// values on stop. No administrator rights and no driver are involved.
/// </summary>
internal static class SystemProxyConfig
{
    private const string KeyPath = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";

    [DllImport("wininet.dll", SetLastError = true)]
    private static extern bool InternetSetOption(IntPtr handle, int option, IntPtr buffer, int length);

    private const int InternetOptionRefresh = 37;
    private const int InternetOptionSettingsChanged = 39;

    public static void Enable(string endpoint, AppSettings settings)
    {
        using var key = Registry.CurrentUser.OpenSubKey(KeyPath, writable: true);
        if (key is null) return;

        settings.PreviousProxyEnable = key.GetValue("ProxyEnable")?.ToString() ?? "0";
        settings.PreviousProxyServer = key.GetValue("ProxyServer")?.ToString();
        settings.PreviousProxyOverride = key.GetValue("ProxyOverride")?.ToString();

        key.SetValue("ProxyEnable", 1, RegistryValueKind.DWord);
        key.SetValue("ProxyServer", endpoint, RegistryValueKind.String);
        key.SetValue("ProxyOverride", "<local>", RegistryValueKind.String);

        Refresh();
    }

    public static void Restore(AppSettings settings)
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(KeyPath, writable: true);
            if (key is null) return;

            var wasEnabled = settings.PreviousProxyEnable == "1";
            key.SetValue("ProxyEnable", wasEnabled ? 1 : 0, RegistryValueKind.DWord);

            if (string.IsNullOrEmpty(settings.PreviousProxyServer))
                key.DeleteValue("ProxyServer", throwOnMissingValue: false);
            else
                key.SetValue("ProxyServer", settings.PreviousProxyServer, RegistryValueKind.String);

            if (string.IsNullOrEmpty(settings.PreviousProxyOverride))
                key.DeleteValue("ProxyOverride", throwOnMissingValue: false);
            else
                key.SetValue("ProxyOverride", settings.PreviousProxyOverride, RegistryValueKind.String);

            Refresh();
        }
        catch (Exception)
        {
            // Restoring is best effort; the user can clear the proxy in Windows settings.
        }
    }

    private static void Refresh()
    {
        InternetSetOption(IntPtr.Zero, InternetOptionSettingsChanged, IntPtr.Zero, 0);
        InternetSetOption(IntPtr.Zero, InternetOptionRefresh, IntPtr.Zero, 0);
    }
}

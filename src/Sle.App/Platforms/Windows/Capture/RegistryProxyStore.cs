using System.Runtime.InteropServices;
using Microsoft.Win32;

namespace Sle.App.Capture;

/// <summary>
/// The real store: the current user's WinINET proxy values, plus the WinINET refresh broadcast
/// that makes already-running applications pick the change up.
/// </summary>
internal sealed class RegistryProxyStore : IProxySettingsStore
{
    private const string KeyPath = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";

    [DllImport("wininet.dll", SetLastError = true)]
    private static extern bool InternetSetOption(IntPtr handle, int option, IntPtr buffer, int length);

    private const int InternetOptionRefresh = 37;
    private const int InternetOptionSettingsChanged = 39;

    public bool IsAvailable
    {
        get
        {
            try
            {
                using var key = Open();
                return key is not null;
            }
            catch (Exception)
            {
                return false;
            }
        }
    }

    public string? GetValue(string name)
    {
        try
        {
            using var key = Open();
            return key?.GetValue(name)?.ToString();
        }
        catch (Exception)
        {
            return null;
        }
    }

    public void SetString(string name, string value)
    {
        using var key = Open();
        key?.SetValue(name, value, RegistryValueKind.String);
    }

    public void SetDword(string name, int value)
    {
        using var key = Open();
        key?.SetValue(name, value, RegistryValueKind.DWord);
    }

    public void Delete(string name)
    {
        using var key = Open();
        key?.DeleteValue(name, throwOnMissingValue: false);
    }

    public void Refresh()
    {
        InternetSetOption(IntPtr.Zero, InternetOptionSettingsChanged, IntPtr.Zero, 0);
        InternetSetOption(IntPtr.Zero, InternetOptionRefresh, IntPtr.Zero, 0);
    }

    private static RegistryKey? Open() =>
        Registry.CurrentUser.OpenSubKey(KeyPath, writable: true);
}

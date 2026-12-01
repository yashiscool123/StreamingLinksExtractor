using Sle.Core.Configuration;

namespace Sle.App.Capture;

/// <summary>
/// The WinINET proxy values SLE reads and writes. The registry is behind this seam so the
/// save/restore/recover decisions can be exercised without touching the machine's real proxy.
/// </summary>
internal interface IProxySettingsStore
{
    bool IsAvailable { get; }

    string? GetValue(string name);

    void SetString(string name, string value);

    void SetDword(string name, int value);

    void Delete(string name);

    void Refresh();
}

/// <summary>
/// Switches the per-user WinINET proxy to the SLE capture proxy and restores the previous
/// values on stop. No administrator rights and no driver are involved.
///
/// A stopped capture always restores; a capture that was force-killed cannot, so the values
/// SLE saved before switching are also used at launch by <see cref="TryRecover"/> to undo a
/// proxy that is still pointed at a dead SLE port.
/// </summary>
internal static class SystemProxyConfig
{
    internal const string ProxyEnableValue = "ProxyEnable";
    internal const string ProxyServerValue = "ProxyServer";
    internal const string ProxyOverrideValue = "ProxyOverride";

    public static void Enable(string endpoint, AppSettings settings) =>
        Enable(new RegistryProxyStore(), endpoint, settings);

    public static void Restore(AppSettings settings) => Restore(new RegistryProxyStore(), settings);

    /// <summary>
    /// Launch-time repair for a capture that was killed instead of stopped. Returns true when the
    /// registry was still pointed at the endpoint SLE wrote and has now been put back.
    /// </summary>
    public static bool TryRecover(AppSettings settings) => Recover(new RegistryProxyStore(), settings);

    internal static void Enable(IProxySettingsStore store, string endpoint, AppSettings settings)
    {
        if (!store.IsAvailable) return;

        settings.PreviousProxyEnable = store.GetValue(ProxyEnableValue) ?? "0";
        settings.PreviousProxyServer = store.GetValue(ProxyServerValue);
        settings.PreviousProxyOverride = store.GetValue(ProxyOverrideValue);

        store.SetDword(ProxyEnableValue, 1);
        store.SetString(ProxyServerValue, endpoint);
        store.SetString(ProxyOverrideValue, "<local>");

        settings.ActiveProxyEndpoint = endpoint;
        store.Refresh();
    }

    internal static void Restore(IProxySettingsStore store, AppSettings settings)
    {
        if (!store.IsAvailable) return;
        if (!HasSnapshot(settings)) return;

        try
        {
            ApplyPrevious(store, settings);
            Forget(settings);
            store.Refresh();
        }
        catch (Exception)
        {
            // Restoring is best effort; the user can clear the proxy in Windows settings.
        }
    }

    /// <summary>
    /// Restores the pre-capture values only when the proxy is still exactly what SLE left behind.
    /// Any other value belongs to the user (or another tool) and is never overwritten.
    /// </summary>
    internal static bool Recover(IProxySettingsStore store, AppSettings settings)
    {
        if (!store.IsAvailable) return false;
        if (settings.ActiveProxyEndpoint is not { Length: > 0 } endpoint) return false;

        try
        {
            var enabled = store.GetValue(ProxyEnableValue) == "1";
            var current = store.GetValue(ProxyServerValue);
            var stillOurs = enabled && string.Equals(current, endpoint, StringComparison.OrdinalIgnoreCase);

            if (!stillOurs)
            {
                // Nothing of SLE's is left in the registry, so the saved values are history: drop
                // them rather than let a later Stop restore over whatever the user chose since.
                Forget(settings);
                return false;
            }

            ApplyPrevious(store, settings);
            Forget(settings);
            store.Refresh();
            return true;
        }
        catch (Exception)
        {
            return false;
        }
    }

    private static bool HasSnapshot(AppSettings settings) =>
        settings.PreviousProxyEnable is not null ||
        settings.PreviousProxyServer is not null ||
        settings.PreviousProxyOverride is not null ||
        settings.ActiveProxyEndpoint is not null;

    private static void ApplyPrevious(IProxySettingsStore store, AppSettings settings)
    {
        store.SetDword(ProxyEnableValue, settings.PreviousProxyEnable == "1" ? 1 : 0);

        if (string.IsNullOrEmpty(settings.PreviousProxyServer))
            store.Delete(ProxyServerValue);
        else
            store.SetString(ProxyServerValue, settings.PreviousProxyServer);

        if (string.IsNullOrEmpty(settings.PreviousProxyOverride))
            store.Delete(ProxyOverrideValue);
        else
            store.SetString(ProxyOverrideValue, settings.PreviousProxyOverride);
    }

    private static void Forget(AppSettings settings)
    {
        settings.PreviousProxyEnable = null;
        settings.PreviousProxyServer = null;
        settings.PreviousProxyOverride = null;
        settings.ActiveProxyEndpoint = null;
    }
}

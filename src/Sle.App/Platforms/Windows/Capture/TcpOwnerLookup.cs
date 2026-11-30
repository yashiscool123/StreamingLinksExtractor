using System.Diagnostics;
using System.Net;
using System.Runtime.InteropServices;

namespace Sle.App.Capture;

/// <summary>
/// Maps a loopback connection's local port to the owning process, so a captured URL can be
/// attributed to the Windows application that requested it.
/// </summary>
internal static class TcpOwnerLookup
{
    private const int AfInet = 2;
    private const int TcpTableOwnerPidAll = 5;

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedTcpTable(IntPtr buffer, ref int size, bool order,
        int addressFamily, int tableClass, uint reserved);

    public static (string Application, string ProcessName) Resolve(int localPort)
    {
        var pid = FindOwningPid(localPort);
        if (pid <= 0) return ("Unknown app", "pid:unknown");

        try
        {
            using var process = Process.GetProcessById((int)pid);
            var name = process.ProcessName;
            var title = string.IsNullOrWhiteSpace(process.MainWindowTitle) ? null : process.MainWindowTitle;
            return (string.IsNullOrWhiteSpace(title) ? name : $"{name} — {title}", name);
        }
        catch (Exception)
        {
            return ("pid " + pid, "pid:" + pid);
        }
    }

    private static uint FindOwningPid(int localPort)
    {
        var size = 0;
        GetExtendedTcpTable(IntPtr.Zero, ref size, false, AfInet, TcpTableOwnerPidAll, 0);
        if (size <= 0) return 0;

        var buffer = Marshal.AllocHGlobal(size);
        try
        {
            var status = GetExtendedTcpTable(buffer, ref size, false, AfInet, TcpTableOwnerPidAll, 0);
            if (status != 0) return 0;

            var rows = Marshal.ReadInt32(buffer);
            var rowSize = 24; // MIB_TCPROW_OWNER_PID: 6 DWORDs
            var rowPtr = IntPtr.Add(buffer, 4);

            for (var i = 0; i < rows; i++)
            {
                var row = IntPtr.Add(rowPtr, i * rowSize);
                var entryLocalPort = Marshal.ReadInt32(row, 8);
                var port = (entryLocalPort & 0xFF) << 8 | (entryLocalPort >> 8) & 0xFF;
                if (port != localPort) continue;

                var remotePort = Marshal.ReadInt32(row, 16);
                var remote = (remotePort & 0xFF) << 8 | (remotePort >> 8) & 0xFF;

                // The tunnel only accepts loopback clients; ignore the listening socket rows.
                if (remote == 0) continue;

                return (uint)Marshal.ReadInt32(row, 20);
            }

            return 0;
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }
}

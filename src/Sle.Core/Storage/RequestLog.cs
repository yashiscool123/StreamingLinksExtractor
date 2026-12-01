using System.Globalization;
using System.Text;

namespace Sle.Core.Storage;

/// <summary>
/// Opt-in diagnostic log: every request head an engine read, written verbatim to
/// <c>SLE_yyyyMMdd_HHmmss.requests.log</c> beside the CSV, including heads the sniffer could not parse.
///
/// Off unless the user switched it on. A head can carry authorization headers, cookies and tokens,
/// so this file is at least as sensitive as a CSV written with credential capture on: it is never
/// enabled by default and never uploaded anywhere.
/// </summary>
public static class RequestLog
{
    /// <summary>A head larger than this is truncated; nothing below it is guessed at.</summary>
    private const int MaxHeadBytes = 32 * 1024;

    /// <summary>Soft cap so a chatty or hostile application cannot fill the disk through a toggle.</summary>
    private const int MaxEntries = 100_000;

    private static readonly object Gate = new();
    private static StreamWriter? _writer;
    private static string? _path;
    private static int _entries;

    public static bool IsEnabled
    {
        get { lock (Gate) return _writer is not null; }
    }

    /// <summary>The file this capture writes, or null while the log is off.</summary>
    public static string? FilePath
    {
        get { lock (Gate) return _path; }
    }

    /// <summary><c>SLE_20261201_201105.csv</c> becomes <c>SLE_20261201_201105.requests.log</c>.</summary>
    public static string BuildFileName(string csvPath) =>
        Path.GetFileNameWithoutExtension(csvPath) + ".requests.log";

    /// <summary>
    /// An observer for a scanner, or null while the log is off - the scanners then copy no bytes at
    /// all, so a disabled log costs nothing on the capture path.
    /// </summary>
    public static Action<byte[]>? Observer(string source) =>
        IsEnabled ? head => Write(source, head) : null;

    public static void Start(string? csvPath)
    {
        Stop();

        if (string.IsNullOrWhiteSpace(csvPath)) return;

        var directory = Path.GetDirectoryName(csvPath);
        if (string.IsNullOrEmpty(directory)) return;

        try
        {
            var path = Path.Combine(directory, BuildFileName(csvPath));
            var writer = new StreamWriter(path, append: true, new UTF8Encoding(false)) { AutoFlush = true };

            writer.WriteLine("# SLE diagnostic request log, " +
                DateTimeOffset.Now.ToString("yyyy-MM-dd'T'HH:mm:ss.fffzzz", CultureInfo.InvariantCulture));
            writer.WriteLine("# source timestamp, byte count, then the head exactly as it arrived.");

            lock (Gate)
            {
                _writer = writer;
                _path = path;
                _entries = 0;
            }
        }
        catch (Exception)
        {
            // A log that cannot be opened must never stop capture.
        }
    }

    public static void Stop()
    {
        lock (Gate)
        {
            try
            {
                _writer?.Dispose();
            }
            catch (Exception)
            {
                // Closing a file the OS already released must not throw.
            }

            _writer = null;
            _path = null;
            _entries = 0;
        }
    }

    /// <summary>Appends one head with a marker line naming the engine and its size.</summary>
    public static void Write(string source, ReadOnlySpan<byte> head)
    {
        lock (Gate)
        {
            if (_writer is null) return;

            if (_entries >= MaxEntries)
            {
                if (_entries == MaxEntries)
                {
                    _entries++;

                    try
                    {
                        _writer.WriteLine($"# {MaxEntries} heads reached, this log stops here.");
                    }
                    catch (Exception)
                    {
                        // Best effort.
                    }
                }

                return;
            }

            _entries++;

            try
            {
                var length = Math.Min(head.Length, MaxHeadBytes);

                _writer.Write("# ");
                _writer.Write(DateTimeOffset.UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'",
                    CultureInfo.InvariantCulture));
                _writer.Write(' ');
                _writer.Write(source);
                _writer.Write(' ');
                _writer.Write(length.ToString(CultureInfo.InvariantCulture));
                _writer.Write(" bytes\n");
                _writer.Write(Encoding.Latin1.GetString(head[..length]));

                if (length == 0 || head[length - 1] != (byte)'\n') _writer.Write('\n');
            }
            catch (Exception)
            {
                // Diagnostics never break capture.
            }
        }
    }
}

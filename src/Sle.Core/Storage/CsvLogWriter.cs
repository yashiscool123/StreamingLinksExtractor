using System.Globalization;
using System.Text;
using Sle.Core.Models;

namespace Sle.Core.Storage;

/// <summary>
/// Appends captured URLs to <c>SLE_yyyyMMdd_HHmmss.csv</c> in the chosen folder.
///
/// Every captured request is written as its own row. There is no (application, URL) dedupe here, so a
/// segment requested 200 times produces 200 rows, each with its own timestamp and its own request
/// headers. Rows are flushed as they arrive, so a killed task still leaves a usable file.
/// </summary>
public sealed class CsvLogWriter : IDisposable
{
    public const string FilePrefix = "SLE_";

    /*
     * The first nine columns are the original contract and never move. Request detail columns are
     * appended after them, so existing downstream readers keep working.
     */
    public const string Header =
        "timestamp_utc,application,package_or_process,url,host,scheme,method,hits,engine," +
        "user_agent,referer,accept,content_type,range,headers,credentials";

    private static readonly UTF8Encoding Utf8 = new(encoderShouldEmitUTF8Identifier: false);

    private readonly object _gate = new();
    private FileStream _stream;
    private int _rows;
    private bool _disposed;

    public CsvLogWriter(string directory, DateTimeOffset startedAt)
    {
        if (string.IsNullOrWhiteSpace(directory))
            throw new ArgumentException("A destination folder is required.", nameof(directory));

        Directory.CreateDirectory(directory);
        FilePath = Path.Combine(directory, BuildFileName(startedAt));

        _stream = OpenStream();
        if (_stream.Length == 0)
        {
            var preamble = Encoding.UTF8.GetPreamble();
            _stream.Write(preamble, 0, preamble.Length);
            WriteLine(Header);
        }
    }

    public string FilePath { get; }

    /// <summary>Rows appended so far; one row per captured request.</summary>
    public int Rows
    {
        get { lock (_gate) return _rows; }
    }

    public static string BuildFileName(DateTimeOffset startedAt) =>
        $"{FilePrefix}{startedAt.ToLocalTime().ToString("yyyyMMdd_HHmmss", CultureInfo.InvariantCulture)}.csv";

    public void Append(CaptureRecord record)
    {
        lock (_gate)
        {
            if (_disposed) return;

            WriteLine(Format(record));
            _rows++;
        }
    }

    private static string Format(CaptureRecord record) =>
        string.Join(',',
            Csv(record.TimestampUtc.ToLocalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffzzz", CultureInfo.InvariantCulture)),
            Csv(record.Application),
            Csv(record.ProcessId),
            Csv(record.Url),
            Csv(record.Host),
            Csv(record.Scheme),
            Csv(record.Method),
            Math.Max(1, record.Hits).ToString(CultureInfo.InvariantCulture),
            Csv(record.Engine),
            Csv(record.UserAgent),
            Csv(record.Referer),
            Csv(record.Accept),
            Csv(record.ContentType),
            Csv(record.Range),
            Csv(record.Headers),
            Csv(record.Credentials));

    private static string Csv(string value)
    {
        if (value.Length == 0) return string.Empty;
        var needsQuotes = value.AsSpan().IndexOfAny(",\"\r\n") >= 0;
        if (!needsQuotes) return value;
        return "\"" + value.Replace("\"", "\"\"") + "\"";
    }

    private FileStream OpenStream()
    {
        var stream = new FileStream(FilePath, FileMode.OpenOrCreate, FileAccess.ReadWrite,
            FileShare.ReadWrite, 4096);
        stream.Seek(0, SeekOrigin.End);
        return stream;
    }

    private void WriteLine(string line)
    {
        var bytes = Utf8.GetBytes(line + Environment.NewLine);
        _stream.Write(bytes, 0, bytes.Length);
        _stream.Flush();
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed) return;
            _disposed = true;

            try
            {
                _stream.Flush();
                _stream.Dispose();
            }
            catch (IOException)
            {
                // Closing a file that the OS already released must not throw.
            }
        }
    }
}

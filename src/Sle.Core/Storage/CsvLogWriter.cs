using System.Globalization;
using System.Text;
using Sle.Core.Models;

namespace Sle.Core.Storage;

/// <summary>
/// Appends captured URLs to <c>SLE_yyyyMMdd_HHmmss.csv</c> in the chosen folder.
///
/// Rows are deduplicated per (application, URL) exactly like <see cref="CaptureStore"/>: the first
/// sighting writes the row, and every repeat bumps that row's <c>hits</c> cell instead of appending
/// a duplicate line. Rows are flushed as they arrive, so a killed task still leaves a usable file.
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

    private const char KeySeparator = '\u001f';

    private static readonly UTF8Encoding Utf8 = new(encoderShouldEmitUTF8Identifier: false);

    private readonly object _gate = new();
    private readonly Dictionary<string, Row> _index = new(StringComparer.Ordinal);
    private readonly List<Row> _rows = new();
    private FileStream _stream;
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

    /// <summary>Unique rows written so far; repeats update an existing row.</summary>
    public int Rows => _rows.Count;

    public static string BuildFileName(DateTimeOffset startedAt) =>
        $"{FilePrefix}{startedAt.ToLocalTime().ToString("yyyyMMdd_HHmmss", CultureInfo.InvariantCulture)}.csv";

    public void Append(CaptureRecord record)
    {
        lock (_gate)
        {
            if (_disposed) return;

            var key = record.Application + KeySeparator + record.Url;
            if (_index.TryGetValue(key, out var existing))
            {
                existing.Record.Hits++;
                var hits = existing.Record.Hits.ToString(CultureInfo.InvariantCulture);

                // Only the hit counter changes, so a same-width count can be rewritten in place.
                if (hits.Length == existing.HitsLength)
                    OverwriteRow(existing);
                else
                    RewriteFile();

                return;
            }

            var copy = record.Clone();
            copy.Hits = Math.Max(1, record.Hits);

            var row = new Row(copy) { HitsLength = HitsDigits(copy) };
            row.Offset = WriteLine(Format(copy));
            _rows.Add(row);
            _index[key] = row;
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
            record.Hits.ToString(CultureInfo.InvariantCulture),
            Csv(record.Engine),
            Csv(record.UserAgent),
            Csv(record.Referer),
            Csv(record.Accept),
            Csv(record.ContentType),
            Csv(record.Range),
            Csv(record.Headers),
            Csv(record.Credentials));

    private static int HitsDigits(CaptureRecord record) =>
        record.Hits.ToString(CultureInfo.InvariantCulture).Length;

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

    private long WriteLine(string line) => WriteLineTo(_stream, line);

    private static long WriteLineTo(FileStream stream, string line)
    {
        var offset = stream.Position;
        var bytes = Utf8.GetBytes(line + Environment.NewLine);
        stream.Write(bytes, 0, bytes.Length);
        stream.Flush();
        return offset;
    }

    /// <summary>Rewrites one row in place; the line length is unchanged because only hits changed.</summary>
    private void OverwriteRow(Row row)
    {
        var bytes = Utf8.GetBytes(Format(row.Record) + Environment.NewLine);
        _stream.Position = row.Offset;
        _stream.Write(bytes, 0, bytes.Length);
        _stream.Position = _stream.Length;
        _stream.Flush();
    }

    /// <summary>
    /// Rebuilds the file when the hit counter gained a digit (9 -> 10, 99 -> 100, ...), which is the
    /// only thing that changes a row's length. The new file is written beside the old one and moved
    /// into place, so a failure leaves the existing CSV untouched.
    /// </summary>
    private void RewriteFile()
    {
        var temp = FilePath + ".rewrite";
        var offsets = new List<long>(_rows.Count);

        _stream.Dispose();
        try
        {
            using (var fresh = new FileStream(temp, FileMode.Create, FileAccess.Write, FileShare.None, 4096))
            {
                var preamble = Encoding.UTF8.GetPreamble();
                fresh.Write(preamble, 0, preamble.Length);
                WriteLineTo(fresh, Header);

                foreach (var row in _rows) offsets.Add(WriteLineTo(fresh, Format(row.Record)));
                fresh.Flush();
            }

            File.Move(temp, FilePath, overwrite: true);

            for (var i = 0; i < _rows.Count; i++)
            {
                _rows[i].Offset = offsets[i];
                _rows[i].HitsLength = HitsDigits(_rows[i].Record);
            }
        }
        finally
        {
            _stream = OpenStream();
            TryDelete(temp);
        }
    }

    private static void TryDelete(string path)
    {
        try
        {
            if (File.Exists(path)) File.Delete(path);
        }
        catch (IOException)
        {
            // A leftover temp file is harmless; the next rewrite overwrites it.
        }
        catch (UnauthorizedAccessException)
        {
            // Same: never let cleanup break capture.
        }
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

    private sealed class Row
    {
        public Row(CaptureRecord record) => Record = record;

        public CaptureRecord Record { get; }

        /// <summary>Byte position of the row's first character in the file.</summary>
        public long Offset { get; set; }

        /// <summary>Digit count currently written in the hits cell.</summary>
        public int HitsLength { get; set; }
    }
}

using Sle.Core.Models;

namespace Sle.Core.Storage;

/// <summary>
/// Process-wide captured-URL list. Records are deduplicated per (application, URL) and the
/// repeat counter is bumped, so a stream that requests the same segment URL 200 times keeps one row.
/// </summary>
public sealed class CaptureStore
{
    private readonly object _gate = new();
    private readonly List<CaptureRecord> _records = new();
    private readonly Dictionary<string, CaptureRecord> _index = new(StringComparer.Ordinal);

    public static CaptureStore Shared { get; } = new();

    public event Action<CaptureRecord>? Recorded;

    public event Action? Cleared;

    public int Count
    {
        get { lock (_gate) return _records.Count; }
    }

    public IReadOnlyList<CaptureRecord> Snapshot()
    {
        lock (_gate) return _records.ToArray();
    }

    /// <summary>Adds a record (or bumps the hit count of an identical one). Returns the stored row.</summary>
    public CaptureRecord Add(CaptureRecord incoming)
    {
        CaptureRecord stored;
        bool isNew;

        lock (_gate)
        {
            var key = incoming.Application + "\u001f" + incoming.Url;
            if (_index.TryGetValue(key, out var existing))
            {
                existing.Hits++;
                existing.LastSeenUtc = incoming.LastSeenUtc;
                stored = existing;
                isNew = false;
            }
            else
            {
                _records.Add(incoming);
                _index[key] = incoming;
                stored = incoming;
                isNew = true;
            }
        }

        if (isNew) Recorded?.Invoke(stored);
        return stored;
    }

    public void Clear()
    {
        lock (_gate)
        {
            _records.Clear();
            _index.Clear();
        }
        Cleared?.Invoke();
    }
}

using System.Text;

namespace Sle.Core.Inspectors;

/// <summary>
/// Ordered request headers exactly as they arrived, with case-insensitive lookup. Bounded so a
/// hostile or broken client cannot make a capture row arbitrarily large.
/// </summary>
public sealed class RequestHeaders
{
    public const int MaxHeaders = 200;
    public const int MaxValueLength = 4096;

    private readonly List<KeyValuePair<string, string>> _items = new();

    /// <summary>Shared empty set; never mutated.</summary>
    public static RequestHeaders None { get; } = new();

    public IReadOnlyList<KeyValuePair<string, string>> Items => _items;

    public int Count => _items.Count;

    internal void Add(string name, string value)
    {
        if (_items.Count >= MaxHeaders) return;
        name = name.Trim();
        if (name.Length == 0) return;
        _items.Add(new KeyValuePair<string, string>(name, value));
    }

    /// <summary>First value of a header, or an empty string when it is absent.</summary>
    public string Get(string name)
    {
        foreach (var item in _items)
        {
            if (string.Equals(item.Key, name, StringComparison.OrdinalIgnoreCase)) return item.Value;
        }

        return string.Empty;
    }

    /// <summary>All headers as "Name: value | Name: value".</summary>
    public string ToText() => Join(redactCredentials: false);

    /// <summary>Same, with credential-bearing values masked.</summary>
    public string ToTextRedacted() => Join(redactCredentials: true);

    private string Join(bool redactCredentials)
    {
        if (_items.Count == 0) return string.Empty;

        var builder = new StringBuilder();
        foreach (var item in _items)
        {
            if (builder.Length > 0) builder.Append(" | ");
            builder.Append(item.Key).Append(": ");
            builder.Append(redactCredentials && CredentialDetails.LooksSensitive(item.Key)
                ? "<redacted>"
                : item.Value);
        }

        return builder.ToString();
    }
}

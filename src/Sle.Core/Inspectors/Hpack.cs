using System.Text;

namespace Sle.Core.Inspectors;

/// <summary>
/// Decodes one HPACK header block (RFC 7541), the encoding HTTP/2 uses for every header it sends.
/// A browser's request path and query are inside that block, so reading them means decoding it.
///
/// One instance belongs to one connection direction: HPACK keeps a dynamic table that is shared by
/// the header blocks of that direction and by nothing else. Untrusted input: a malformed block
/// returns null instead of throwing.
/// </summary>
internal sealed class HpackDecoder
{
    /// <summary>Hard ceiling on the dynamic table, whatever the peer asks for.</summary>
    private const int MaxTableSize = 64 * 1024;

    /// <summary>The static table, RFC 7541 Appendix A (index 1..61).</summary>
    private static readonly (string Name, string Value)[] Static =
    {
        (":authority", ""),
        (":method", "GET"),
        (":method", "POST"),
        (":path", "/"),
        (":path", "/index.html"),
        (":scheme", "http"),
        (":scheme", "https"),
        (":status", "200"),
        (":status", "204"),
        (":status", "206"),
        (":status", "304"),
        (":status", "400"),
        (":status", "404"),
        (":status", "500"),
        ("accept-charset", ""),
        ("accept-encoding", "gzip, deflate"),
        ("accept-language", ""),
        ("accept-ranges", ""),
        ("accept", ""),
        ("access-control-allow-origin", ""),
        ("age", ""),
        ("allow", ""),
        ("authorization", ""),
        ("cache-control", ""),
        ("content-disposition", ""),
        ("content-encoding", ""),
        ("content-language", ""),
        ("content-length", ""),
        ("content-location", ""),
        ("content-range", ""),
        ("content-type", ""),
        ("cookie", ""),
        ("date", ""),
        ("etag", ""),
        ("expect", ""),
        ("expires", ""),
        ("from", ""),
        ("host", ""),
        ("if-match", ""),
        ("if-modified-since", ""),
        ("if-none-match", ""),
        ("if-range", ""),
        ("if-unmodified-since", ""),
        ("last-modified", ""),
        ("link", ""),
        ("location", ""),
        ("max-forwards", ""),
        ("proxy-authenticate", ""),
        ("proxy-authorization", ""),
        ("range", ""),
        ("referer", ""),
        ("refresh", ""),
        ("retry-after", ""),
        ("server", ""),
        ("set-cookie", ""),
        ("strict-transport-security", ""),
        ("transfer-encoding", ""),
        ("user-agent", ""),
        ("vary", ""),
        ("via", ""),
        ("www-authenticate", "")
    };

    private readonly List<(string Name, string Value)> _dynamic = new();
    private int _dynamicSize;
    private int _maxSize = 4096;

    /// <summary>Decodes a complete header block, or returns null when it is not valid HPACK.</summary>
    public List<(string Name, string Value)>? Decode(ReadOnlySpan<byte> block)
    {
        var result = new List<(string, string)>(16);
        var index = 0;

        try
        {
            while (index < block.Length)
            {
                var first = block[index];

                if ((first & 0x80) != 0)
                {
                    // Indexed header field.
                    var position = ReadInt(block, ref index, 7);
                    var entry = Lookup(position);
                    if (entry is null) return null;
                    result.Add(entry.Value);
                }
                else if ((first & 0x40) != 0)
                {
                    // Literal with incremental indexing: this one changes the dynamic table, so a
                    // failure here would desynchronise every later block.
                    var position = ReadInt(block, ref index, 6);
                    if (!ReadName(block, ref index, position, out var name, out var literal)) return null;
                    if (!ReadString(block, ref index, out var value)) return null;
                    result.Add((name, value));
                    if (literal) Add(name, value);
                }
                else if ((first & 0x20) != 0)
                {
                    // Dynamic table size update.
                    var size = ReadInt(block, ref index, 5);
                    if (size > MaxTableSize) return null;
                    _maxSize = size;
                    Evict();
                }
                else
                {
                    // Literal without indexing, or never indexed: both leave the table alone.
                    var position = ReadInt(block, ref index, 4);
                    if (!ReadName(block, ref index, position, out var name, out _)) return null;
                    if (!ReadString(block, ref index, out var value)) return null;
                    result.Add((name, value));
                }
            }
        }
        catch (Exception)
        {
            return null;
        }

        return result;
    }

    private bool ReadName(ReadOnlySpan<byte> block, ref int index, int position, out string name,
        out bool indexed)
    {
        if (position != 0)
        {
            var entry = Lookup(position);
            if (entry is null)
            {
                name = string.Empty;
                indexed = false;
                return false;
            }

            name = entry.Value.Name;
            indexed = true;
            return true;
        }

        indexed = false;
        return ReadString(block, ref index, out name);
    }

    private static int ReadInt(ReadOnlySpan<byte> block, ref int index, int prefixBits)
    {
        var mask = (1 << prefixBits) - 1;
        var value = block[index] & mask;
        index++;

        if (value < mask) return value;

        var shift = 0;
        while (index < block.Length)
        {
            var next = block[index++];
            value += (next & 0x7F) << shift;
            shift += 7;

            if ((next & 0x80) == 0) return value;
            if (shift > 28) throw new InvalidOperationException("HPACK integer overflow");
        }

        throw new InvalidOperationException("HPACK integer truncated");
    }

    private static bool ReadString(ReadOnlySpan<byte> block, ref int index, out string value)
    {
        value = string.Empty;
        if (index >= block.Length) return false;

        var huffman = (block[index] & 0x80) != 0;
        var length = ReadInt(block, ref index, 7);
        if (length < 0 || length > block.Length - index) return false;

        var bytes = block.Slice(index, length);
        index += length;

        if (!huffman)
        {
            value = Encoding.Latin1.GetString(bytes);
            return true;
        }

        if (!Huffman.TryDecode(bytes, out var decoded)) return false;
        value = decoded;
        return true;
    }

    private (string Name, string Value)? Lookup(int position)
    {
        if (position <= 0) return null;
        if (position <= Static.Length) return Static[position - 1];

        var dynamicIndex = position - Static.Length - 1;
        return dynamicIndex < _dynamic.Count ? _dynamic[dynamicIndex] : null;
    }

    private void Add(string name, string value)
    {
        var size = name.Length + value.Length + 32;
        if (size > _maxSize) return;

        _dynamic.Insert(0, (name, value));
        _dynamicSize += size;
        Evict();
    }

    private void Evict()
    {
        while (_dynamicSize > _maxSize && _dynamic.Count > 0)
        {
            var last = _dynamic[^1];
            _dynamicSize -= last.Name.Length + last.Value.Length + 32;
            _dynamic.RemoveAt(_dynamic.Count - 1);
        }
    }
}

/// <summary>
/// The HPACK static Huffman code (RFC 7541 Appendix B). Encoders use it for most header values, so
/// an h2 row cannot be read without it.
/// </summary>
internal static class Huffman
{
    // (code aligned to the least significant bit, length in bits)
    private static readonly (uint Code, byte Bits)[] Table =
    {
        (0x1ff8, 13), (0x7fffd8, 23), (0xfffffe2, 28), (0xfffffe3, 28), (0xfffffe4, 28),
        (0xfffffe5, 28), (0xfffffe6, 28), (0xfffffe7, 28), (0xfffffe8, 28), (0xffffea, 24),
        (0x3ffffffc, 30), (0xfffffe9, 28), (0xfffffea, 28), (0x3ffffffd, 30), (0xfffffeb, 28),
        (0xfffffec, 28), (0xfffffed, 28), (0xfffffee, 28), (0xfffffef, 28), (0xffffff0, 28),
        (0xffffff1, 28), (0xffffff2, 28), (0x3ffffffe, 30), (0xffffff3, 28), (0xffffff4, 28),
        (0xffffff5, 28), (0xffffff6, 28), (0xffffff7, 28), (0xffffff8, 28), (0xffffff9, 28),
        (0xffffffa, 28), (0xffffffb, 28), (0x14, 6), (0x3f8, 10), (0x3f9, 10),
        (0xffa, 12), (0x1ff9, 13), (0x15, 6), (0xf8, 8), (0x7fa, 11),
        (0x3fa, 10), (0x3fb, 10), (0xf9, 8), (0x7fb, 11), (0xfa, 8),
        (0x16, 6), (0x17, 6), (0x18, 6), (0x0, 5), (0x1, 5),
        (0x2, 5), (0x19, 6), (0x1a, 6), (0x1b, 6), (0x1c, 6),
        (0x1d, 6), (0x1e, 6), (0x1f, 6), (0x5c, 7), (0xfb, 8),
        (0x7ffc, 15), (0x20, 6), (0xffb, 12), (0x3fc, 10), (0x1ffa, 13),
        (0x21, 6), (0x5d, 7), (0x5e, 7), (0x5f, 7), (0x60, 7),
        (0x61, 7), (0x62, 7), (0x63, 7), (0x64, 7), (0x65, 7),
        (0x66, 7), (0x67, 7), (0x68, 7), (0x69, 7), (0x6a, 7),
        (0x6b, 7), (0x6c, 7), (0x6d, 7), (0x6e, 7), (0x6f, 7),
        (0x70, 7), (0x71, 7), (0x72, 7), (0xfc, 8), (0x73, 7),
        (0xfd, 8), (0x1ffb, 13), (0x7fff0, 19), (0x1ffc, 13), (0x3ffc, 14),
        (0x22, 6), (0x7ffd, 15), (0x3, 5), (0x23, 6), (0x4, 5),
        (0x24, 6), (0x5, 5), (0x25, 6), (0x26, 6), (0x27, 6),
        (0x6, 5), (0x74, 7), (0x75, 7), (0x28, 6), (0x29, 6),
        (0x2a, 6), (0x7, 5), (0x2b, 6), (0x76, 7), (0x2c, 6),
        (0x8, 5), (0x9, 5), (0x2d, 6), (0x77, 7), (0x78, 7),
        (0x79, 7), (0x7a, 7), (0x7b, 7), (0x7ffe, 15), (0x7fc, 11),
        (0x3ffd, 14), (0x1ffd, 13), (0xffffffc, 28), (0xfffe6, 20), (0x3fffd2, 22),
        (0xfffe7, 20), (0xfffe8, 20), (0x3fffd3, 22), (0x3fffd4, 22), (0x3fffd5, 22),
        (0x7fffd9, 23), (0x3fffd6, 22), (0x7fffda, 23), (0x7fffdb, 23), (0x7fffdc, 23),
        (0x7fffdd, 23), (0x7fffde, 23), (0xffffeb, 24), (0x7fffdf, 23), (0xffffec, 24),
        (0xffffed, 24), (0x3fffd7, 22), (0x7fffe0, 23), (0xffffee, 24), (0x7fffe1, 23),
        (0x7fffe2, 23), (0x7fffe3, 23), (0x7fffe4, 23), (0x1fffdc, 21), (0x3fffd8, 22),
        (0x7fffe5, 23), (0x3fffd9, 22), (0x7fffe6, 23), (0x7fffe7, 23), (0xffffef, 24),
        (0x3fffda, 22), (0x1fffdd, 21), (0xfffe9, 20), (0x3fffdb, 22), (0x3fffdc, 22),
        (0x7fffe8, 23), (0x7fffe9, 23), (0x1fffde, 21), (0x7fffea, 23), (0x3fffdd, 22),
        (0x3fffde, 22), (0xfffff0, 24), (0x1fffdf, 21), (0x3fffdf, 22), (0x7fffeb, 23),
        (0x7fffec, 23), (0x1fffe0, 21), (0x1fffe1, 21), (0x3fffe0, 22), (0x1fffe2, 21),
        (0x7fffed, 23), (0x3fffe1, 22), (0x7fffee, 23), (0x7fffef, 23), (0xfffea, 20),
        (0x3fffe2, 22), (0x3fffe3, 22), (0x3fffe4, 22), (0x7ffff0, 23), (0x3fffe5, 22),
        (0x3fffe6, 22), (0x7ffff1, 23), (0x3ffffe0, 26), (0x3ffffe1, 26), (0xfffeb, 20),
        (0x7fff1, 19), (0x3fffe7, 22), (0x7ffff2, 23), (0x3fffe8, 22), (0x1ffffec, 25),
        (0x3ffffe2, 26), (0x3ffffe3, 26), (0x3ffffe4, 26), (0x7ffffde, 27), (0x7ffffdf, 27),
        (0x3ffffe5, 26), (0xfffff1, 24), (0x1ffffed, 25), (0x7fff2, 19), (0x1fffe3, 21),
        (0x3ffffe6, 26), (0x7ffffe0, 27), (0x7ffffe1, 27), (0x3ffffe7, 26), (0x7ffffe2, 27),
        (0xfffff2, 24), (0x1fffe4, 21), (0x1fffe5, 21), (0x3ffffe8, 26), (0x3ffffe9, 26),
        (0xffffffd, 28), (0x7ffffe3, 27), (0x7ffffe4, 27), (0x7ffffe5, 27), (0xfffec, 20),
        (0xfffff3, 24), (0xfffed, 20), (0x1fffe6, 21), (0x3fffe9, 22), (0x1fffe7, 21),
        (0x1fffe8, 21), (0x7ffff3, 23), (0x3fffea, 22), (0x3fffeb, 22), (0x1ffffee, 25),
        (0x1ffffef, 25), (0xfffff4, 24), (0xfffff5, 24), (0x3ffffea, 26), (0x7ffff4, 23),
        (0x3ffffeb, 26), (0x7ffffe6, 27), (0x3ffffec, 26), (0x3ffffed, 26), (0x7ffffe7, 27),
        (0x7ffffe8, 27), (0x7ffffe9, 27), (0x7ffffea, 27), (0x7ffffeb, 27), (0xffffffe, 28),
        (0x7ffffec, 27), (0x7ffffed, 27), (0x7ffffee, 27), (0x7ffffef, 27), (0x7fffff0, 27),
        (0x3ffffee, 26), (0x3fffffff, 30)
    };

    private static readonly Node Root = Build();

    private sealed class Node
    {
        public Node? Zero;
        public Node? One;
        public int Symbol = -1;
    }

    private static Node Build()
    {
        var root = new Node();

        for (var symbol = 0; symbol < Table.Length; symbol++)
        {
            var (code, bits) = Table[symbol];
            var node = root;

            for (var bit = bits - 1; bit >= 0; bit--)
            {
                if (((code >> bit) & 1) == 0)
                {
                    node.Zero ??= new Node();
                    node = node.Zero;
                }
                else
                {
                    node.One ??= new Node();
                    node = node.One;
                }
            }

            node.Symbol = symbol;
        }

        return root;
    }

    /// <summary>
    /// Decodes a Huffman-coded string. Trailing bits must be the padding the spec requires: at most
    /// seven bits, all ones. An EOS symbol is an error, never a character.
    /// </summary>
    public static bool TryDecode(ReadOnlySpan<byte> encoded, out string value)
    {
        value = string.Empty;
        if (encoded.Length == 0) return true;

        var builder = new StringBuilder(encoded.Length);
        var node = Root;
        var bitsSinceSymbol = 0;
        var paddingIsValid = true;

        foreach (var octet in encoded)
        {
            for (var bit = 7; bit >= 0; bit--)
            {
                node = ((octet >> bit) & 1) == 0 ? node.Zero : node.One;
                bitsSinceSymbol++;

                if (node is null) return false;

                if (node.Symbol < 0) continue;

                if (node.Symbol == 256) return false; // EOS is never a valid character.
                if (node.Symbol > 255) return false;

                builder.Append((char)node.Symbol);
                node = Root;
                bitsSinceSymbol = 0;
                paddingIsValid = true;
            }

            if (node != Root) paddingIsValid = false;
        }

        if (node != Root || bitsSinceSymbol > 7 || !paddingIsValid) return false;

        value = builder.ToString();
        return true;
    }
}

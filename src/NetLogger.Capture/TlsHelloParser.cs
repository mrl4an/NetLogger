using System.Buffers.Binary;
using System.Text;

namespace NetLogger.Capture;

/// <summary>Разбор начальных сообщений TLS. Входные данные приходят из сети, поэтому любая длина проверяется.</summary>
public static class TlsHelloParser
{
    private const byte HandshakeRecord = 0x16;
    private const byte ClientHello = 1;
    private const byte ServerHello = 2;
    private const ushort ServerNameExtension = 0;
    private const ushort SupportedVersionsExtension = 43;

    public static bool LooksLikeClientHello(ReadOnlySpan<byte> data) =>
        data.Length >= 6 && data[0] == HandshakeRecord && data[1] == 3 && data[5] == ClientHello;

    /// <summary>Возвращает true, когда сообщение получено целиком; serverName равен null, если SNI нет.</summary>
    public static bool TryParseClientHello(ReadOnlySpan<byte> stream, out string? serverName)
    {
        serverName = null;
        if (!TryReadHandshake(stream, ClientHello, requireComplete: true, out var body)) return false;
        var r = new Reader(body);
        if (!r.Skip(2 + 32) || !r.SkipVector8() || !r.SkipVector16() || !r.SkipVector8()) return false;
        if (!r.TryU16(out _)) return true; // расширений нет
        while (r.TryU16(out var type) && r.TryU16(out var length) && r.TryTake(length, out var data))
        {
            if (type != ServerNameExtension) continue;
            var names = new Reader(data);
            if (names.Skip(2) && names.TryTake(1, out var kind) && kind[0] == 0 &&
                names.TryU16(out var nameLength) && names.TryTake(nameLength, out var name))
                serverName = ValidHostName(name);
            return true;
        }
        return true;
    }

    /// <summary>Достаёт согласованную версию; продолжение сообщения в следующих сегментах не требуется.</summary>
    public static string? ParseServerHelloVersion(ReadOnlySpan<byte> stream)
    {
        if (!TryReadHandshake(stream, ServerHello, requireComplete: false, out var body)) return null;
        var r = new Reader(body);
        if (!r.TryU16(out var version) || !r.Skip(32) || !r.SkipVector8() || !r.Skip(3)) return null;
        if (r.TryU16(out _))
            while (r.TryU16(out var type) && r.TryU16(out var length) && r.TryTake(length, out var data))
                if (type == SupportedVersionsExtension && data.Length == 2)
                {
                    version = BinaryPrimitives.ReadUInt16BigEndian(data);
                    break;
                }
        return version switch
        {
            0x0300 => "SSL 3.0", 0x0301 => "TLS 1.0", 0x0302 => "TLS 1.1", 0x0303 => "TLS 1.2", 0x0304 => "TLS 1.3",
            _ => "TLS"
        };
    }

    private static bool TryReadHandshake(ReadOnlySpan<byte> stream, byte type, bool requireComplete, out byte[] body)
    {
        // Сообщение может быть разбито на несколько записей TLS, в том числе нарочно.
        var message = new List<byte>();
        body = [];
        while (stream.Length >= 5 && stream[0] == HandshakeRecord && stream[1] == 3)
        {
            var length = BinaryPrimitives.ReadUInt16BigEndian(stream[3..]);
            var available = Math.Min(length, stream.Length - 5);
            message.AddRange(stream.Slice(5, available));
            if (message.Count >= 4)
            {
                if (message[0] != type) return false;
                var total = message[1] << 16 | message[2] << 8 | message[3];
                if (message.Count - 4 >= total)
                {
                    body = message.GetRange(4, total).ToArray();
                    return true;
                }
            }
            if (available < length) break;
            stream = stream[(5 + length)..];
        }
        if (requireComplete || message.Count < 4 || message[0] != type) return false;
        body = message.GetRange(4, message.Count - 4).ToArray();
        return true;
    }

    private static string? ValidHostName(ReadOnlySpan<byte> name)
    {
        if (name.Length is 0 or > 255) return null;
        foreach (var b in name)
            if (!char.IsAsciiLetterOrDigit((char)b) && b is not ((byte)'.' or (byte)'-' or (byte)'_')) return null;
        return Encoding.ASCII.GetString(name).ToLowerInvariant();
    }

    private ref struct Reader(ReadOnlySpan<byte> data)
    {
        private ReadOnlySpan<byte> _rest = data;

        public bool TryTake(int count, out ReadOnlySpan<byte> value)
        {
            value = default;
            if (_rest.Length < count) return false;
            value = _rest[..count];
            _rest = _rest[count..];
            return true;
        }

        public bool Skip(int count) => TryTake(count, out _);

        public bool TryU16(out ushort value)
        {
            value = 0;
            if (!TryTake(2, out var bytes)) return false;
            value = BinaryPrimitives.ReadUInt16BigEndian(bytes);
            return true;
        }

        public bool SkipVector8() => TryTake(1, out var length) && Skip(length[0]);
        public bool SkipVector16() => TryU16(out var length) && Skip(length);
    }
}

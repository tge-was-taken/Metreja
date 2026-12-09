using System.Buffers.Binary;
using System.Text;

namespace Metreja.Tool.Import;

internal sealed record NettraceEvent(
    string Provider,
    int EventId,
    int Version,
    long ThreadId,
    long Timestamp,
    ulong[] Stack,
    byte[] Payload);

internal sealed class NettraceTrace
{
    public long QpcFrequency { get; set; } = 1_000_000_000;
    public int PointerSize { get; set; } = 8;
    public int ProcessId { get; set; }
    public long SampleIntervalNs { get; set; } = 1_000_000;
    public List<NettraceEvent> Events { get; } = [];

    public long ToNanoseconds(long timestamp) =>
        QpcFrequency == 1_000_000_000 ? timestamp : (long)(timestamp * (1_000_000_000.0 / QpcFrequency));
}

/// <summary>
/// Reads EventPipe .nettrace files (format version 4/5, as written by .NET 5 and later).
/// </summary>
internal static class NettraceReader
{
    private const byte NullReferenceTag = 1;
    private const byte BeginPrivateObjectTag = 5;
    private const byte EndObjectTag = 6;

    private sealed record EventMetadata(string Provider, int EventId, int Version);

    private sealed class Parser(byte[] data, NettraceTrace trace)
    {
        private readonly Dictionary<int, EventMetadata> _metadata = [];
        private readonly Dictionary<int, ulong[]> _stacks = [];
        private int _pos;

        public void Parse()
        {
            ExpectAscii("Nettrace");
            var serializerName = ReadAscii(ReadInt32());
            if (serializerName != "!FastSerialization.1")
                throw new InvalidDataException($"Unsupported serializer '{serializerName}'");

            while (true)
            {
                var tag = data[_pos++];
                if (tag == NullReferenceTag)
                    break;
                Expect(tag, BeginPrivateObjectTag);
                Expect(data[_pos++], BeginPrivateObjectTag);
                Expect(data[_pos++], NullReferenceTag);
                _pos += 8; // type version, minimum reader version
                var typeName = ReadAscii(ReadInt32());
                Expect(data[_pos++], EndObjectTag);

                if (typeName == "Trace")
                {
                    ReadTraceHeader();
                }
                else
                {
                    var size = ReadInt32();
                    _pos = (_pos + 3) & ~3;
                    var end = _pos + size;
                    switch (typeName)
                    {
                        case "MetadataBlock":
                            ReadEventBlob(end, isMetadata: true);
                            break;
                        case "EventBlock":
                            ReadEventBlob(end, isMetadata: false);
                            break;
                        case "StackBlock":
                            ReadStackBlock();
                            break;
                    }
                    _pos = end;
                }

                Expect(data[_pos++], EndObjectTag);
            }
        }

        private void ReadTraceHeader()
        {
            _pos += 16; // SYSTEMTIME of session start
            _pos += 8; // QPC at session start
            trace.QpcFrequency = ReadInt64();
            trace.PointerSize = ReadInt32();
            trace.ProcessId = ReadInt32();
            _pos += 4; // processor count
            var samplingRateNs = ReadInt32();
            if (samplingRateNs > 0)
                trace.SampleIntervalNs = samplingRateNs;
        }

        private void ReadStackBlock()
        {
            var id = ReadInt32();
            var count = ReadInt32();
            for (var i = 0; i < count; i++, id++)
            {
                var size = ReadInt32();
                var frames = new ulong[size / trace.PointerSize];
                for (var f = 0; f < frames.Length; f++)
                {
                    frames[f] = trace.PointerSize == 8
                        ? BinaryPrimitives.ReadUInt64LittleEndian(data.AsSpan(_pos + (f * 8)))
                        : BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(_pos + (f * 4)));
                }
                _stacks[id] = frames;
                _pos += size;
            }
        }

        private void ReadEventBlob(int end, bool isMetadata)
        {
            var blockStart = _pos;
            var headerSize = ReadUInt16();
            var flags = ReadUInt16();
            _pos = blockStart + headerSize;
            var compressed = (flags & 1) != 0;

            int metadataId = 0, stackId = 0, payloadSize = 0;
            long threadId = 0, timestamp = 0;

            while (_pos < end)
            {
                if (compressed)
                {
                    var headerFlags = data[_pos++];
                    if ((headerFlags & 0x01) != 0)
                        metadataId = (int)ReadVarUInt();
                    if ((headerFlags & 0x02) != 0)
                    {
                        ReadVarUInt(); // sequence number delta
                        ReadVarUInt(); // capture thread id
                        ReadVarUInt(); // processor number
                    }
                    if ((headerFlags & 0x04) != 0)
                        threadId = (long)ReadVarUInt();
                    if ((headerFlags & 0x08) != 0)
                        stackId = (int)ReadVarUInt();
                    timestamp += (long)ReadVarUInt();
                    if ((headerFlags & 0x10) != 0)
                        _pos += 16; // activity id
                    if ((headerFlags & 0x20) != 0)
                        _pos += 16; // related activity id
                    if ((headerFlags & 0x80) != 0)
                        payloadSize = (int)ReadVarUInt();
                }
                else
                {
                    _pos += 4; // event size
                    metadataId = ReadInt32() & 0x7FFFFFFF;
                    _pos += 4; // sequence number
                    threadId = ReadInt64();
                    _pos += 12; // capture thread id, processor number
                    stackId = ReadInt32();
                    timestamp = ReadInt64();
                    _pos += 32; // activity ids
                    payloadSize = ReadInt32();
                }

                var payloadStart = _pos;
                _pos += payloadSize;
                if (!compressed)
                    _pos = blockStart + ((_pos - blockStart + 3) & ~3);

                if (isMetadata)
                {
                    ReadMetadata(payloadStart);
                }
                else if (_metadata.TryGetValue(metadataId, out var meta))
                {
                    var stack = _stacks.TryGetValue(stackId, out var s) ? s : [];
                    var payload = data.AsSpan(payloadStart, payloadSize).ToArray();
                    trace.Events.Add(new NettraceEvent(meta.Provider, meta.EventId, meta.Version, threadId, timestamp, stack, payload));
                }
            }
        }

        private void ReadMetadata(int start)
        {
            var span = data.AsSpan(start);
            var id = BinaryPrimitives.ReadInt32LittleEndian(span);
            var offset = 4;
            var provider = PayloadReader.ReadUtf16String(span, ref offset);
            var eventId = BinaryPrimitives.ReadInt32LittleEndian(span[offset..]);
            offset += 4;
            PayloadReader.ReadUtf16String(span, ref offset); // event name
            offset += 8; // keywords
            var version = BinaryPrimitives.ReadInt32LittleEndian(span[offset..]);
            _metadata[id] = new EventMetadata(provider, eventId, version);
        }

        private ulong ReadVarUInt()
        {
            ulong result = 0;
            var shift = 0;
            byte b;
            do
            {
                b = data[_pos++];
                result |= (ulong)(b & 0x7F) << shift;
                shift += 7;
            } while ((b & 0x80) != 0);
            return result;
        }

        private ushort ReadUInt16()
        {
            var value = BinaryPrimitives.ReadUInt16LittleEndian(data.AsSpan(_pos));
            _pos += 2;
            return value;
        }

        private int ReadInt32()
        {
            var value = BinaryPrimitives.ReadInt32LittleEndian(data.AsSpan(_pos));
            _pos += 4;
            return value;
        }

        private long ReadInt64()
        {
            var value = BinaryPrimitives.ReadInt64LittleEndian(data.AsSpan(_pos));
            _pos += 8;
            return value;
        }

        private string ReadAscii(int length)
        {
            var value = Encoding.ASCII.GetString(data, _pos, length);
            _pos += length;
            return value;
        }

        private void ExpectAscii(string expected)
        {
            if (ReadAscii(expected.Length) != expected)
                throw new InvalidDataException("Not a nettrace file");
        }

        private void Expect(byte actual, byte expected)
        {
            if (actual != expected)
                throw new InvalidDataException($"Malformed nettrace at offset {_pos - 1}: tag {actual}, expected {expected}");
        }
    }

    public static NettraceTrace Read(string path)
    {
        var trace = new NettraceTrace();
        try
        {
            new Parser(File.ReadAllBytes(path), trace).Parse();
        }
        catch (Exception ex) when (ex is ArgumentOutOfRangeException or IndexOutOfRangeException)
        {
            // A trace cut short (process killed) still yields the events read so far
            DebugLog.Write("import", $"nettrace ended early: {ex.Message}");
        }
        return trace;
    }
}

internal static class PayloadReader
{
    public static string ReadUtf16String(ReadOnlySpan<byte> span, ref int offset)
    {
        var start = offset;
        while (offset + 1 < span.Length && (span[offset] != 0 || span[offset + 1] != 0))
            offset += 2;
        var value = Encoding.Unicode.GetString(span[start..offset]);
        offset += 2;
        return value;
    }

    public static uint ReadUInt32(ReadOnlySpan<byte> span, ref int offset)
    {
        var value = BinaryPrimitives.ReadUInt32LittleEndian(span[offset..]);
        offset += 4;
        return value;
    }

    public static ulong ReadUInt64(ReadOnlySpan<byte> span, ref int offset)
    {
        var value = BinaryPrimitives.ReadUInt64LittleEndian(span[offset..]);
        offset += 8;
        return value;
    }
}

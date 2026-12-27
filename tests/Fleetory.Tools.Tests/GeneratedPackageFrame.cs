using System;
using System.Buffers.Binary;
using System.IO;
using System.Security.Cryptography;
using System.Text.Json;

namespace Fleetory.Pilot.Tests;

public static class GeneratedPackageFrame
{
    private const string Refusal = "Synthetic frame refused";
    private const int InvalidCases = 66;
    private const int MaxFrameSize = 65536;
    private const int MaxBatchSize = 1024 * 1024;

    public static byte[] Read(Stream input, bool batch)
    {
        if (batch)
            return ReadBatch(input);

        // Reserve one extra byte to detect oversized input without draining it.
        var buffer = new byte[MaxFrameSize + 1];
        int length = input.ReadAtLeast(buffer, buffer.Length, throwOnEndOfStream: false);
        return ReadFrame(buffer.AsSpan(0, length));
    }

    private static byte[] ReadBatch(Stream input)
    {
        var header = "FLEETORY-CASES-1\n"u8;
        Span<byte> actual = stackalloc byte[header.Length];
        Span<byte> length = stackalloc byte[4];
        var buffer = new byte[MaxFrameSize + 1];
        var digests = new string[3];
        int refused = 0;
        int remaining = MaxBatchSize - header.Length;

        try
        {
            input.ReadExactly(actual);
            if (!actual.SequenceEqual(header))
                throw Refused();

            for (int index = 0; index < digests.Length + InvalidCases; index++)
            {
                if (remaining < length.Length)
                    throw Refused();
                input.ReadExactly(length);
                remaining -= length.Length;

                uint size = BinaryPrimitives.ReadUInt32BigEndian(length);
                if (size > buffer.Length || size > remaining)
                    throw Refused();

                var frame = buffer.AsSpan(0, (int)size);
                input.ReadExactly(frame);
                remaining -= frame.Length;

                if (index < digests.Length)
                {
                    digests[index] = Hash(ReadFrame(frame));
                    continue;
                }

                try
                {
                    ReadFrame(frame);
                }
                catch (FormatException error) when (error.Message == Refusal && error.InnerException is null)
                {
                    refused++;
                    continue;
                }
                throw Refused();
            }

            if (input.ReadByte() != -1 || refused != InvalidCases)
                throw Refused();
            return JsonSerializer.SerializeToUtf8Bytes(new { digests, refused });
        }
        catch (EndOfStreamException)
        {
            throw Refused();
        }
    }

    private static string Hash(ReadOnlySpan<byte> data) =>
        Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();

    private static byte[] ReadFrame(ReadOnlySpan<byte> remaining)
    {
        if (remaining.Length is 0 or > MaxFrameSize)
            throw Refused();

        try
        {
            var header = "FLEETORY-MODEL-1\n"u8;
            if (!remaining.StartsWith(header))
                throw Refused();
            remaining = remaining[header.Length..];

            var records = new object[35];
            for (int index = 0; index < records.Length; index++)
            {
                if (remaining.IsEmpty || remaining[0] != index)
                    throw Refused();

                var start = remaining;
                remaining = remaining[1..];
                var repository = ReadRole(ref remaining);
                var timestamp = ReadRole(ref remaining);
                var record = start[..(start.Length - remaining.Length)];
                var blockSha256 = Hash(record);
                records[index] = new { index, blockSha256, repository, timestamp };
            }

            if (!remaining.IsEmpty)
                throw Refused();
            byte[] json = JsonSerializer.SerializeToUtf8Bytes(records);
            if (json.Length > 16384)
                throw Refused();
            return json;
        }
        catch (FormatException)
        {
            throw Refused();
        }
    }

    private static string[] ReadRole(ref ReadOnlySpan<byte> remaining)
    {
        if (remaining.Length < 2)
            throw Refused();
        int size = BinaryPrimitives.ReadUInt16BigEndian(remaining);
        remaining = remaining[2..];
        if (size is < 1 or > 1024 || size > remaining.Length)
            throw Refused();

        var value = remaining[..size].ToArray();
        remaining = remaining[size..];
        return GeneratedCrlExtensions.Read(value);
    }

    private static FormatException Refused() => new(Refusal);
}

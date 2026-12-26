using System;
using System.Formats.Asn1;
using System.Linq;

namespace Fleetory.Pilot.Tests;

public static class GeneratedCrlCases
{
    private static readonly Asn1Tag Name = new(TagClass.ContextSpecific, 0, true);
    private static readonly Asn1Tag Uri = new(TagClass.ContextSpecific, 6);

    private static readonly Asn1Tag Extensions = new(TagClass.ContextSpecific, 3, true);
    private const string CrlOid = "2.5.29.31";
    private static readonly byte[] Crl = Convert.FromHexString(
        "30133011A00FA00D860B6578616D706C652E6F7267");

    public static int[] Run()
    {
        int points = CheckPoints();
        int[] extensions = CheckExtensions();
        return [points, extensions[0], extensions[1], CheckPlacements()];
    }

    public static string[] RoundTrip(string[] inputs)
    {
        string[] result = GeneratedCrlExtensions.Read(EncodeExtensions(Extension(CrlOid, EncodePoints(inputs))));
        if (!result.SequenceEqual(inputs.OrderBy(s => s, StringComparer.Ordinal), StringComparer.Ordinal))
            throw new InvalidOperationException("The extension changed a generated address.");
        return result;
    }

    private static void ExpectRefusal(Func<byte[], string[]> read, byte[] data, string message)
    {
        try
        {
            read(data);
        }
        catch (FormatException error) when (error.GetType() == typeof(FormatException)
            && error.Message == message && error.InnerException is null)
        {
            return;
        }
        throw new InvalidOperationException("Invalid generated DER accepted.");
    }

    private static int CheckPlacements()
    {
        int checkedSlots = 0;
        for (int slot = 0; slot < 32; slot++)
        {
            var extensions = new byte[32][];
            for (int i = 0; i < extensions.Length; i++)
            {
                byte[] body = (byte[])Crl.Clone();
                if (i != slot)
                    body[10] = (byte)'x';
                extensions[i] = Extension(i == slot ? CrlOid : $"1.2.3.{i}", body);
            }
            string[] actual = GeneratedCrlExtensions.Read(EncodeExtensions(extensions));
            if (!actual.SequenceEqual(["example.org"], StringComparer.Ordinal))
                throw new InvalidOperationException("Wrong extension selected.");
            checkedSlots++;
        }
        return checkedSlots;
    }

    private static int CheckPoints()
    {
        int assertions = 0;

        void Accept(byte[] value, params string[] expected)
        {
            string[] actual = CrlDistributionPoints.Read(value);
            if (!actual.SequenceEqual(expected, StringComparer.Ordinal))
                throw new InvalidOperationException("Unexpected CRL metadata order or content.");
            assertions++;
        }

        void Refuse(byte[] value)
        {
            ExpectRefusal(CrlDistributionPoints.Read, value, "CRL metadata refused");
            assertions++;
        }

        // Independently encoded: one point, one fullName, one URI.
        byte[] literal = Crl;
        Accept(literal, "example.org");
        Accept(EncodePoints(["a"]), "a");
        Accept(EncodePoints(["z", "a"], ["A", "B"]), "A", "B", "a", "z");
        string[] maximum = Enumerable.Range(0, 8)
            .Select(i => new string((char)('a' + i), 512)).ToArray();
        Accept(EncodePoints(maximum.Reverse().ToArray()), maximum);
        Accept(EncodePoints(maximum.Reverse().Select(uri => new[] { uri }).ToArray()), maximum);

        Refuse(null!);
        Refuse([]);
        Refuse(EncodePoints());
        Refuse(EncodePoints(Array.Empty<string>()));
        Refuse(EncodePoints([""]));
        Refuse(EncodePoints([new string('a', 513)]));
        Refuse(EncodePoints(["a", "a"]));
        Refuse(EncodePoints(["a"], ["a"]));
        Refuse(EncodePoints(["a"], []));
        Refuse(EncodePoints(["a"], ["b", ""]));
        Refuse(EncodePoints(["ok"], ["late", "ok"]));
        string[] nine = [.. maximum, "extra"];
        Refuse(EncodePoints(nine));
        Refuse(EncodePoints(nine.Select(uri => new[] { uri }).ToArray()));
        foreach (char invalid in new[] { '\0', '\t', '\r', '\n', '\u001F', ' ', '\u007F' })
            Refuse(EncodePoints(["a" + invalid + "b"]));

        // Each mutation changes just one tag or its constructed bit.
        foreach (var (offset, tag) in new (int, byte)[]
        {
            (0, 0x31), (2, 0x10), (4, 0x80), (4, 0xA1),
            (6, 0x80), (6, 0xA1), (8, 0xA6), (8, 0x82), (8, 0x16),
            (10, 0x80), (10, 0xFF), (11, 0x80), (20, 0xFF),
        })
        {
            byte[] changed = (byte[])literal.Clone();
            changed[offset] = tag;
            Refuse(changed);
        }

        // Extra point fields, repeated distributionPoint and a non-URI GeneralName.
        Refuse(Convert.FromHexString("300D300BA005A00386016181020780"));
        Refuse(Convert.FromHexString("300D300BA005A003860161A2023000"));
        Refuse(Convert.FromHexString("3010300EA005A003860161A005A003860162"));
        Refuse(Convert.FromHexString("300C300AA008A006860161820162"));
        Refuse(Convert.FromHexString("30023000"));
        Refuse(Convert.FromHexString("30043002A000"));

        // Non-minimal, indefinite, oversized and inconsistent lengths.
        Refuse([0x30, 0x81, 0x13, .. literal[2..]]);
        Refuse([0x30, 0x82, 0, 0x13, .. literal[2..]]);
        Refuse([0x30, 0x80, .. literal[2..], 0, 0]);
        Refuse([0x30, 0x84, 0xFF, 0xFF, 0xFF, 0xFF]);
        Refuse(Convert.FromHexString("300A3008A006A00486810161"));
        Refuse(Convert.FromHexString("30093007A005A003860261"));
        Refuse([.. literal, 0]);
        Refuse([.. literal, .. literal]);
        for (int length = 1; length < literal.Length; length++)
            Refuse(literal[..length]);

        // The URI and count limits already bound any valid encoding below 8192.
        Refuse(EncodePoints([new string('x', 8193)]));
        return assertions;
    }

    private static byte[] EncodePoints(params string[][] points)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            foreach (string[] point in points)
            {
                using (writer.PushSequence())
                using (writer.PushSequence(Name))
                using (writer.PushSequence(Name))
                {
                    foreach (string uri in point)
                        writer.WriteCharacterString(UniversalTagNumber.IA5String, uri, Uri);
                }
            }
        }
        return writer.Encode();
    }

    private static int[] CheckExtensions()
    {
        int accepted = 0;
        int refused = 0;

        void Accept(byte[] encoded)
        {
            if (!GeneratedCrlExtensions.Read(encoded).SequenceEqual(["example.org"], StringComparer.Ordinal))
                throw new InvalidOperationException("Unexpected extension result.");
            accepted++;
        }

        void Refuse(byte[] encoded)
        {
            ExpectRefusal(GeneratedCrlExtensions.Read, encoded, "CRL extensions refused");
            refused++;
        }

        byte[] target = Extension(CrlOid, Crl);
        byte[] ordinary = Extension("1.2.3", [0xFF]);
        byte[] minimal = EncodeExtensions(target);
        Accept(minimal);
        Accept(EncodeExtensions(ordinary, target, Extension("1.2.4", Crl)));
        Accept(EncodeExtensions(target, Extension("1.2.3", new byte[8192])));
        Refuse(EncodeExtensions(target, Extension("1.2.3", [])));
        Refuse(EncodeExtensions(target, Extension("1.2.3", new byte[8193])));

        byte[][] others = Enumerable.Range(0, 32)
            .Select(i => Extension($"1.2.3.{i}", [0])).ToArray();
        Accept(EncodeExtensions([.. others[..31], target]));
        Refuse(EncodeExtensions([.. others, target]));
        Refuse(EncodeExtensions());
        Refuse(EncodeExtensions(ordinary));
        Refuse(EncodeExtensions(Extension("1.2.4", Crl)));
        Refuse(EncodeExtensions(target, ordinary, target));
        Refuse(EncodeExtensions(ordinary, target, Extension("1.2.3", [1])));

        // One octet for 1.2, then one per arc, plus the two TLV header octets.
        string oid = "1.2" + string.Concat(Enumerable.Repeat(".1", 61));
        Accept(EncodeExtensions(Extension(oid, [0]), target));
        Refuse(EncodeExtensions(Extension(oid + ".1", [0]), target));

        byte[] Sized(int lastSize) => EncodeExtensions(target,
            Extension("1.2.3", new byte[8192]), Extension("1.2.4", new byte[8192]),
            Extension("1.2.5", new byte[8192]), Extension("1.2.6", new byte[lastSize]));
        int remaining = 8192 - (Sized(8192).Length - 32768);
        byte[] limit = Sized(remaining);
        byte[] oversized = Sized(remaining + 1);
        if (limit.Length != 32768 || oversized.Length != 32769)
            throw new InvalidOperationException("Incorrect generated size boundary.");
        Accept(limit);
        Refuse(oversized);

        foreach (bool critical in new[] { false, true })
        {
            Refuse(EncodeExtensions(Extension(CrlOid, Crl, critical)));
            Refuse(EncodeExtensions(target, Extension("1.2.3", [1], critical)));
        }
        // The outer reader must normalize errors from the delegated CRL reader.
        Refuse(EncodeExtensions(Extension(CrlOid, [0x30, 0x00])));
        Refuse(EncodeExtensions(Extension(CrlOid, [])));

        Refuse(null!);
        Refuse([]);
        Refuse(minimal[..^1]);
        Refuse([.. minimal, 0]);
        Refuse([.. minimal, .. minimal]);
        Refuse([0xA3, 0x81, minimal[1], .. minimal[2..]]);
        Refuse([0xA3, 0x80, .. minimal[2..], 0, 0]);
        Refuse([0xA3, 0x84, 0xFF, 0xFF, 0xFF, 0xFF]);
        foreach (var (offset, tag) in new (int, byte)[]
        {
            (0, 0x83), (0, 0xA2), (2, 0x31), (4, 0x31),
            (6, 0x05), (11, 0x24), (11, 0x03),
        })
        {
            byte[] changed = (byte[])minimal.Clone();
            changed[offset] = tag;
            Refuse(changed);
        }

        // Valid DER values in the wrong positions or with surplus fields.
        Refuse(EncodeExtensions(Convert.FromHexString("300506032A0304"), target));
        Refuse(EncodeExtensions(Convert.FromHexString("3003040100"), target));
        Refuse(EncodeExtensions(Convert.FromHexString("300704010006022A03"), target));
        Refuse(EncodeExtensions(Convert.FromHexString("300906022A030401000500"), target));
        Refuse(EncodeExtensions(Convert.FromHexString("300A06022A03040100040100"), target));
        Refuse([0xA3, (byte)(minimal[1] + 2), .. minimal[2..], 0x05, 0x00]);
        Refuse([0xA3, (byte)(minimal[1] + 2), 0x30, (byte)(minimal[3] + 2),
            .. minimal[4..], 0x05, 0x00]);
        // Non-canonical OID and an unterminated base-128 arc.
        Refuse([0xA3, 0x23, 0x30, 0x21, 0x30, 0x1F, 0x06, 0x04, 0x55, 0x1D, 0x80, 0x1F,
            .. minimal[11..]]);
        byte[] brokenOid = (byte[])minimal.Clone();
        brokenOid[10] |= 0x80;
        Refuse(brokenOid);
        return [accepted, refused];
    }

    private static byte[] Extension(string oid, byte[] value, bool? critical = null)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            writer.WriteObjectIdentifier(oid);
            if (critical.HasValue)
                writer.WriteBoolean(critical.Value);
            writer.WriteOctetString(value);
        }
        return writer.Encode();
    }

    private static byte[] EncodeExtensions(params byte[][] extensions)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence(Extensions))
        using (writer.PushSequence())
        {
            foreach (byte[] extension in extensions)
                writer.WriteEncodedValue(extension);
        }
        return writer.Encode();
    }
}

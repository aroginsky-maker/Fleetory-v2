#nullable enable

using System;
using System.Collections.Generic;
using System.Formats.Asn1;
using System.Linq;

namespace Fleetory.Pilot;

// Synthetic [3] EXPLICIT Extensions fixtures only. No certificate or trust decisions.
public static class GeneratedCrlExtensions
{
    private static readonly Asn1Tag ExtensionsTag = new(TagClass.ContextSpecific, 3, isConstructed: true);

    public static string[] Read(byte[] encoded)
    {
        if (encoded is not { Length: > 0 and <= 32768 })
            throw Refused();

        try
        {
            var reader = new AsnReader(encoded, AsnEncodingRules.DER);
            var wrapper = reader.ReadSequence(ExtensionsTag);
            reader.ThrowIfNotEmpty();
            var extensions = wrapper.ReadSequence();
            wrapper.ThrowIfNotEmpty();

            return ReadExtensions(extensions);
        }
        catch (Exception error) when (error is AsnContentException or FormatException)
        {
            throw Refused();
        }
    }

    private static string[] ReadExtensions(AsnReader extensions)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        string[]? points = null;
        while (extensions.HasData)
        {
            if (seen.Count == 32)
                throw Refused();

            var extension = extensions.ReadSequence();
            var oidBytes = extension.ReadEncodedValue();
            if (oidBytes.Length > 64)
                throw Refused();

            var oidReader = new AsnReader(oidBytes, AsnEncodingRules.DER);
            string oid = oidReader.ReadObjectIdentifier();
            oidReader.ThrowIfNotEmpty();
            if (!seen.Add(oid))
                throw Refused();

            // In this restricted profile even an explicitly encoded FALSE is refused.
            if (!extension.TryReadPrimitiveOctetString(out var value) || value.Length is < 1 or > 8192)
                throw Refused();
            extension.ThrowIfNotEmpty();

            if (oid == "2.5.29.31")
                points = CrlDistributionPoints.Read(value.ToArray());
        }
        return points ?? throw Refused();
    }

    private static FormatException Refused() => new("CRL extensions refused");
}

internal static class CrlDistributionPoints
{
    private static readonly Asn1Tag Name = new(TagClass.ContextSpecific, 0, isConstructed: true);
    private static readonly Asn1Tag UriTag = new(TagClass.ContextSpecific, 6);

    internal static string[] Read(byte[] value)
    {
        if (value is not { Length: > 0 and <= 8192 })
            throw Refused();

        try
        {
            var reader = new AsnReader(value, AsnEncodingRules.DER);
            var points = reader.ReadSequence();
            reader.ThrowIfNotEmpty();

            var uris = new SortedSet<string>(StringComparer.Ordinal);
            int count = 0;
            while (points.HasData)
            {
                if (++count > 8)
                    throw Refused();

                ReadPoint(points.ReadSequence(), uris);
            }

            if (count == 0)
                throw Refused();
            return uris.ToArray();
        }
        catch (AsnContentException)
        {
            throw Refused();
        }
    }

    private static void ReadPoint(AsnReader point, SortedSet<string> uris)
    {
        var distributionPoint = point.ReadSequence(Name);
        point.ThrowIfNotEmpty();
        var fullName = distributionPoint.ReadSequence(Name);
        distributionPoint.ThrowIfNotEmpty();
        if (!fullName.HasData)
            throw Refused();

        while (fullName.HasData)
        {
            if (uris.Count == 8 || fullName.PeekTag().IsConstructed)
                throw Refused();

            // Preserve the raw IA5 text as untrusted metadata.
            string uri = fullName.ReadCharacterString(UniversalTagNumber.IA5String, UriTag);
            if (uri.Length is < 1 or > 512 || uri.Any(c => c <= ' ' || c >= '\x7f') || !uris.Add(uri))
                throw Refused();
        }
    }

    private static FormatException Refused() => new("CRL metadata refused");
}

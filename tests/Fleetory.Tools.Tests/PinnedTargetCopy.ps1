function ConvertTo-GeneratedTargetCopy([byte[]]$Archive, [string]$ExpectedSha256) {
    if ($null -eq $Archive -or $Archive.Length -eq 0 -or $Archive.Length -gt 16MB -or
        $Archive.Length % 10240 -ne 0 -or $ExpectedSha256 -cnotmatch '\A[0-9a-f]{64}\z' -or
        (Get-DeliveryDigest $Archive) -cne $ExpectedSha256) {
        throw 'Generated target context pin or size refused.'
    }

    $inputStream = [IO.MemoryStream]::new($Archive, $false)
    $outputStream = [IO.MemoryStream]::new()
    $reader = $writer = $null
    try {
        $reader = [System.Formats.Tar.TarReader]::new($inputStream, $true)
        $writer = [System.Formats.Tar.TarWriter]::new($outputStream, [System.Formats.Tar.TarEntryFormat]::Ustar, $true)
        $regularFile = [System.Formats.Tar.TarEntryType]::RegularFile
        $names = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        $previousName = ''
        $header = 0
        $total = 0L
        for ($index = 0; $index -lt 5; $index++) {
            # Check the physical entry type before TarReader can consume a metadata header.
            if ($header + 512 -gt $Archive.Length -or $Archive[$header + 156] -ne [byte][char]'0') {
                throw 'Generated target context entry refused.'
            }
            $entry = $reader.GetNextEntry($false)
            if ($null -eq $entry -or $entry.Format -ne [System.Formats.Tar.TarEntryFormat]::Ustar -or
                $entry.EntryType -ne $regularFile -or $entry.Uid -ne 0 -or $entry.Gid -ne 0 -or
                [int]$entry.Mode -ne 420 -or $entry.Length -le 0 -or $entry.Length -gt (15MB - $total)) {
                throw 'Generated target context entry refused.'
            }
            $checksum = 8 * 32
            for ($byteIndex = 0; $byteIndex -lt 512; $byteIndex++) {
                if ($byteIndex -lt 148 -or $byteIndex -ge 156) { $checksum += $Archive[$header + $byteIndex] }
            }
            $header += 512 + $entry.Length + ((512 - $entry.Length % 512) % 512)
            if ($checksum -ne $entry.Checksum -or $header -gt $Archive.Length) {
                throw 'Generated target context header refused.'
            }
            if ($index -eq 0) {
                if ($entry.Name -cne 'Dockerfile' -or $entry.Length -gt 4096) { throw 'Generated target recipe refused.' }
                continue
            }
            $total += $entry.Length
            if ($entry.Name.Length -gt 108 -or $entry.Name -cnotmatch '\Apublish/[A-Za-z0-9][A-Za-z0-9_.-]{0,95}\.(dll|json|pdb)\z' -or
                [string]::CompareOrdinal($previousName, $entry.Name) -ge 0 -or -not $names.Add($entry.Name)) {
                throw 'Generated target publication filename refused.'
            }
            $previousName = $entry.Name
            $copy = [System.Formats.Tar.UstarTarEntry]::new($regularFile, 'tool/' + $entry.Name.Substring(8))
            $copy.Uid = $copy.Gid = 0
            $copy.Mode = $entry.Mode
            $copy.ModificationTime = [DateTimeOffset]::UnixEpoch
            $copy.DataStream = $entry.DataStream
            $writer.WriteEntry($copy)
        }
        # Python USTAR writes two zero blocks, then pads to its next 10240-byte record.
        $trailerLength = $Archive.Length - $header
        if ($trailerLength -lt 1024 -or $trailerLength -gt 10752) { throw 'Generated target context trailer refused.' }
        for ($offset = $header; $offset -lt $Archive.Length; $offset++) {
            if ($Archive[$offset] -ne 0) { throw 'Generated target context trailer refused.' }
        }
        $writer.Dispose()
        if ($outputStream.Length -gt 16MB) { throw 'Generated target copy size refused.' }
        return ,$outputStream.ToArray()
    } finally {
        if ($null -ne $writer) { $writer.Dispose() }
        if ($null -ne $reader) { $reader.Dispose() }
        $outputStream.Dispose()
        $inputStream.Dispose()
    }
}

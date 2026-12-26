#requires -Version 7.3
. (Join-Path $PSScriptRoot 'PublicBuildTargetPolicy.ps1')

# Internal worker of the held client. All three entry points share a single attempt.
function Invoke-PublicBuildTargetTransaction($Owner,[Fleetory.Pilot.PublicSdkPublicationPipe]$Publication,
    [byte[]]$Profile,[scriptblock]$UseImage,[scriptblock]$Policy,[string[]]$Bases,$BaseCommands,[scriptblock]$SchemaCore,
    [scriptblock]$PostgresCore=$null){
    $client=$Owner.Dispatch
    $source=$Owner.Image
    $window=@{Age=[Diagnostics.Stopwatch]::StartNew();Lost=$false}
    if(($null -eq $UseImage) -eq ($null -eq $PostgresCore) -or ($null -ne $PostgresCore -and $null -eq $SchemaCore) -or
        $Bases.Count -ne 3 -or $BaseCommands.Count -ne 3){throw 'Target worker inputs refused.'}
    # Do not interrupt an outstanding create on controller loss. Keep its complete
    # reply for cleanup and remember even a transient failure for the next gate.
    $observe={
        try{$Publication.RequireSource($source,$client)}catch{$window.Lost=$true}
        if($window.Age.Elapsed.TotalSeconds -ge 75){$window.Lost=$true}
    }.GetNewClosure()
    function Assert-TargetOwner {
        & $observe
        if($window.Lost){throw 'Target owner lost.'}
    }
    function Send-Target([string[]]$Argv,[byte[]]$Bytes=$null,[int]$Limit=8192,[switch]$Cleanup){
        if($null -ne $Owner.Pending){throw 'Target command already pending.'}
        $ticket=@{Limit=$Limit;Observe=$null}
        if(-not $Cleanup){Assert-TargetOwner;$ticket.Observe=$observe}
        $Owner.Pending=$ticket
        try{
            $reply=& $client $Argv $Bytes $ticket
            if($reply -isnot [Tuple[int,byte[],byte[]]] -or $reply.Item2.Length -gt $Limit){throw 'Target native reply refused.'}
            return $reply
        }finally{$Owner.Pending=$null}
    }
    # Supply the reference from the original command. Keep the raw nested JSON
    # for the peer's duplicate-key and inventory checks, without re-serialization.
    $baseIds=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $null=$baseIds.Add($Owner.ImageId)
    $utf8=[Text.UTF8Encoding]::new($false,$true)
    $observations=for($i=0;$i -lt $Bases.Count;$i++){
        $reply=Send-Target $BaseCommands[$i]
        if($reply.Item1 -ne 0 -or $reply.Item3.Length -ne 0){throw 'Target base inspection failed.'}
        $doc=[Text.Json.JsonDocument]::Parse($utf8.GetString($reply.Item2))
        try{
            $root=$doc.RootElement
            $fields=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
            foreach($p in $root.EnumerateObject()){
                if(-not $fields.Add($p.Name)){throw 'Duplicate target base field.'}
            }
            if(-not $fields.SetEquals([string[]]@('id','layers','labels')) -or
                -not $baseIds.Add($root.GetProperty('id').GetString())){throw 'Target base inventory refused.'}
            $raw=$root.GetRawText()
            $raw.Substring(0,$raw.Length-1)+',"reference":"'+$Bases[$i]+'"}'
        }finally{$doc.Dispose()}
    }
    Assert-TargetOwner
    $tar=$Publication.TargetContext($utf8.GetBytes('['+($observations -join ',')+']'),$Profile)
    $intent=$utf8.GetString($Publication.TargetIntent())|ConvertFrom-Json -AsHashtable
    $nonce=$intent.nonce
    if([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($tar)).ToLowerInvariant() -cne $intent.contextSha256){
        throw 'Target build input refused.'
    }
    $target=@{Fixture=$nonce;Root='public-probe';ImageName='public-probe';ProbeHash=$intent.probeSha256;
        ImageClaimed=$false;ImageId=$null;Stores=[Collections.Generic.List[object]]::new()}
    $build=[Func[Tuple[int,byte[],byte[]]]]{Send-Target (& $Policy 'probe-build') $tar}
    $image=[Fleetory.Pilot.AuditImageCustody]::Build($target,$client,$tar,$build)
    if($baseIds.Contains($image)){throw 'Target image identity reused.'}
    try{
        Assert-TargetOwner
        $inspect=[Func[Tuple[int,byte[],byte[]]]]{Send-Target (& $Policy 'probe-state' $image)}
        $Publication.InspectTargetImage($target,$client,$inspect)
        $store=@{Id=$null;Session=$Owner.Sdk.Session;Name=('fleetory-probe-copy-'+$nonce.Replace('-',''));Role='public-probe-copy';Started=$false}
        $stack=@{Fixture=$nonce;ImageName=$target.ImageName;ImageId=$image;LifetimeSeconds=75;Stores=@($store)}
        $create=[Func[Tuple[int,byte[],byte[]]]]{Send-Target (& $Policy 'copy-create' $image $nonce)}
        $copy=[Fleetory.Pilot.AuditContainerCustody]::Create($stack,$store,$client,$create)
        if($copy -ceq $Owner.Sdk.Id){throw 'Target copy identity reused.'}
        try{
            Assert-TargetOwner
            $stopped=[Func[Tuple[int,byte[],byte[]]]]{Send-Target (& $Policy 'copy-state' $copy)}
            $Publication.InspectStoppedCopy($stack,$store,$client,$stopped)
            $read=[Func[Tuple[int,byte[],byte[]]]]{Send-Target (& $Policy 'copy-bytes' $copy) -Limit 16777216}
            $receipt=$Publication.VerifyTargetReadback($read)
        }finally{
            $remove=[Func[Tuple[int,byte[],byte[]]]]{Send-Target (& $Policy 'copy-rm' $copy) -Cleanup}
            [Fleetory.Pilot.AuditContainerCustody]::Remove($stack,$store,$client,$remove)
            $gone=[Func[Tuple[int,byte[],byte[]]]]{Send-Target (& $Policy 'copy-gone' $copy) -Cleanup}
            [Fleetory.Pilot.AuditContainerCustody]::ConfirmRemoval($stack,$store,$client,$gone)
        }
        Assert-TargetOwner
        $Publication.RequireVerifiedTarget($target,$client)
        $lease=$null
        try{
            if($null -eq $SchemaCore){
                $ack=@(& $UseImage $target $client $receipt)
            }else{
                # Only the closed-copy path may run restore-schema. Keep the
                # publication, target clock and original executable throughout.
                $alive={
                    & $observe
                    if(-not $window.Lost){
                        try{$Publication.RequireVerifiedTarget($target,$client)}catch{$window.Lost=$true}
                    }
                    return -not $window.Lost
                }.GetNewClosure()
                $runSchema={param([string[]]$Arguments,[bool]$Cleanup)
                    Send-Target $Arguments -Limit 262144 -Cleanup:$Cleanup
                }
                $lease=& $SchemaCore $target $client $alive $window.Age $runSchema $null @($Owner.Sdk.Id,$copy)
                if($lease -isnot [Fleetory.Pilot.PublicOwnedSchemaLease]){throw 'Target schema lease refused.'}
                Assert-TargetOwner
                $Publication.RequireVerifiedTarget($target,$client)
                if($null -eq $PostgresCore){
                    $ack=@(& $UseImage $target $client $receipt $lease)
                }else{
                    # Generated only. The caller cannot provide SQL, a database,
                    # a command or a replacement client through this entry.
                    if($target.Stores.Count -ne 1){throw 'Generated schema identity unavailable.'}
                    $reserved=@($Owner.Sdk.Id,$copy,$target.Stores[0].Id)
                    $runPostgres={param([string[]]$Arguments,[byte[]]$InputBytes,[bool]$Cleanup)
                        $reply=Send-Target $Arguments $InputBytes -Limit 262144 -Cleanup:$Cleanup
                        if($Arguments[0] -ceq 'image' -and $baseIds.Contains($utf8.GetString($reply.Item2).TrimEnd("`r","`n"))){
                            throw 'Generated PostgreSQL base identity reused.'
                        }
                        return $reply
                    }
                    $pin='07731dd6edf9caa00e5621ea372a37dfca3148aefd0f1e31a3c055f7bfcab79d'
                    $ack=@(& $PostgresCore $target $client $alive $window.Age $runPostgres $lease $reserved $pin)
                }
                $lease.RequireTransferred($target,$client)
            }
            Assert-TargetOwner
            if($ack.Count -ne 1 -or $ack[0] -isnot [bool] -or -not $ack[0]){throw 'Target consumer acknowledgement refused.'}
            $Publication.RequireVerifiedTarget($target,$client)
        }finally{
            if($null -ne $lease){$lease.Dispose()}
        }
    }finally{
        $removeImage=[Func[Tuple[int,byte[],byte[]]]]{Send-Target (& $Policy 'probe-rm' $image) -Cleanup}
        [Fleetory.Pilot.AuditImageCustody]::Remove($target,$client,$removeImage)
        $imageGone=[Func[Tuple[int,byte[],byte[]]]]{Send-Target (& $Policy 'probe-gone' $image) -Cleanup}
        [Fleetory.Pilot.AuditImageCustody]::ConfirmRemoval($target,$client,$imageGone)
    }
    Assert-TargetOwner
    if(-not [Fleetory.Pilot.AuditImageCustody]::Closed($target,$client)){throw 'Target image closure refused.'}
    return $true
}

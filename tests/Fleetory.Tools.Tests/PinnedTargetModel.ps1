# Portable target model. Only the original dispatch callback can produce replies.
# The publication child and both custody tables are real. No Docker CLI is run.
function Test-PeerRefusal($Fault){
    return $Fault -cin @('bad-profile','wrong-base','image-label','image-layers','image-time',
        'running','mounted','copy-time','copy-environment','wrong-image','copy-limit','copy-privileged','copy-missing','wrong-bytes')
}
function Get-TargetCases($Prefix){
    $open=$Prefix+',open'
    $build=$open+',context,probe-build'
    $image=$build+',probe-state'
    $create=$image+',copy-create'
    $stopped=$create+',copy-state'
    $readback=$stopped+',copy-bytes'
    $cases=[ordered]@{}
    foreach($fault in $script:trialPayload.nonces.Keys){
        $trace=switch -CaseSensitive ($fault){
            {$_ -cin @('bad-profile','wrong-base')} {$open;break}
            {$_ -cin @('unknown-build','foreign-image','foreign-client','different-context','build-stderr')} {$build;break}
            {$_ -cin @('image-label','image-layers','image-time','image-stderr')} {$image;break}
            {$_ -cin @('unknown-create','foreign-store','create-stderr','copy-controller-loss')} {$create;break}
            {$_ -cin @('copy-stderr','copy-empty','wrong-bytes')} {$readback;break}
            {$_ -cin @('target-ok','loss-verified','false-absence','early-release','bad-image-absence')} {$readback+',verified';break}
            default {$stopped}
        }
        if($fault -ceq 'early-release'){$trace+=',early'}
        if($trace.Contains('copy-create') -and $fault -cne 'unknown-create'){$trace+=',copy-rm,copy-gone'}
        if($trace.Contains('probe-build') -and $fault -cne 'unknown-build'){$trace+=',probe-rm,probe-gone'}
        if(-not (Test-PeerRefusal $fault)){$trace+=',closed'}
        $cases[$fault]=$trace
    }
    return $cases
}
function Assert-TargetOutcome($Model,$Reason){
    $fault=$Model.Fault
    $rejected=Test-PeerRefusal $fault
    $exit=if($rejected){37}else{0}
    Assert-Model ($null -ne $Model.PeerExit -and $Model.PeerExit -eq $exit) "target peer exit $($Model.PeerExit)"
    $knownImage=$Model.Trace.Contains('probe-rm')
    $knownCopy=$Model.Trace.Contains('copy-rm')
    if($knownImage){
        $closed=[Fleetory.Pilot.AuditImageCustody]::Closed($Model.Target,$Model.Native.Invoke)
        Assert-Model ($closed -eq ($fault -cne 'bad-image-absence')) 'target image closure'
    }
    if($knownCopy){
        $closed=[Fleetory.Pilot.AuditContainerCustody]::Closed($Model.Stack,$Model.Store,$Model.Native.Invoke)
        Assert-Model ($closed -eq ($fault -cne 'false-absence')) 'copy closure'
    }
    if($rejected -or $fault -ceq 'target-ok'){return}
    $expected=switch -CaseSensitive ($fault){
        {$_ -cin @('unknown-build','unknown-create')} {'Audit native ID reply refused.';break}
        {$_ -cin @('foreign-image','different-context','build-stderr')} {'Audit image live custody refused.';break}
        'foreign-store' {'Audit container live custody refused: unclaimed-store.'}
        'create-stderr' {'Audit container live custody refused: publication-copy.'}
        {$_ -cin @('copy-controller-loss','loss-verified','false-absence','bad-image-absence','early-release')} {'Public SDK output handoff refused.';break}
        default {'SDK publication private pipe refused.'}
    }
    Assert-Model ($Reason -ceq $expected) "wrong target refusal $Reason"
}
function Get-ObservedTarget($Model,[bool]$Image){
    $data=$script:trialPayload.target
    $value=if($Image){$data.image.Clone()}else{$data.stopped.Clone()}
    $value.labels=$Model.Intent.labels.Clone()
    if($Image){
        $value.created=$Model.ImageCreated
    }else{
        $value.labels['fleetory.audit.control.copy']='public-probe-readback.v1'
        $value.name='/'+$Model.Store.Name
        $value.created=$Model.CopyCreated
    }
    switch -CaseSensitive ($Model.Fault){
        'image-label' {$value.labels['fleetory.audit.control.reservation']='0'*64}
        'image-layers' {$value.layers=@('sha256:'+('1'*64))}
        'image-time' {$value.created='1970-01-01T00:00:00Z'}
        'running' {if(-not $Image){$value.running=$true}}
        'mounted' {if(-not $Image){$value.mounts=@(@{Type='bind'})}}
        'copy-time' {if(-not $Image){$value.created='1970-01-01T00:00:00Z'}}
        'copy-environment' {if(-not $Image){$value.environment=@('OTHER=1')}}
        'wrong-image' {if(-not $Image){$value.configImage=$Model.Image}}
        'copy-limit' {if(-not $Image){$value.ulimits=@(@{Name='core';Hard=$false;Soft=0})}}
        'copy-privileged' {if(-not $Image){$value.privileged=$true}}
        'copy-missing' {if(-not $Image){$value.Remove('command')}}
    }
    return ,([Text.Encoding]::UTF8.GetBytes(($value|ConvertTo-Json -Depth 10 -Compress)))
}
function Invoke-TargetReply($Step,[byte[]]$Bytes){
    $m=$script:probe
    $m.Trace.Add($Step)
    $img=$script:trialPayload.target.image.id
    $id=$script:trialPayload.target.stopped.id
    $diagnostic=[byte[]]@()
    $reply=[byte[]]@()
    switch -CaseSensitive ($Step){
        'probe-build' {
            $m.ImageCreated=[DateTime]::UtcNow.ToString('O')
            $m.Derived=ConvertTo-GeneratedTargetCopy $Bytes $m.Intent.contextSha256
            if($m.Fault -ceq 'unknown-build'){return New-ImageReply $img}
            if($m.Fault -ceq 'build-stderr'){$diagnostic=[byte[]]@(1)}
            $reply=[Text.Encoding]::ASCII.GetBytes($img+"`n")
        }
        'probe-state' {
            $reply=[byte[]](Get-ObservedTarget $m $true)
            if($m.Fault -ceq 'image-stderr'){$diagnostic=[byte[]]@(1)}
        }
        'copy-create' {
            $m.CopyCreated=[DateTime]::UtcNow.ToString('O')
            if($m.Fault -ceq 'unknown-create'){return New-ImageReply $id}
            if($m.Fault -ceq 'copy-controller-loss'){$m.Active=$false}
            if($m.Fault -ceq 'create-stderr'){$diagnostic=[byte[]]@(1)}
            $reply=[Text.Encoding]::ASCII.GetBytes($id+"`n")
        }
        'copy-state' {$reply=[byte[]](Get-ObservedTarget $m $false)}
        'copy-bytes' {
            if($m.Fault -cne 'copy-empty'){$reply=$m.Derived.Clone()}
            if($m.Fault -ceq 'wrong-bytes'){$reply[512]=$reply[512] -bxor 1}
            if($m.Fault -ceq 'copy-stderr'){$diagnostic=[byte[]]@(1)}
        }
        'copy-rm' {return New-ImageReply ($id+"`n")}
        'copy-gone' {
            if($m.Fault -ceq 'false-absence'){$id='f'*64}
            return New-ImageReply '' ("Error: no such container: "+$id+"`n")
        }
        'probe-rm' {return New-ImageReply ("Deleted: "+$img+"`n")}
        'probe-gone' {
            if($m.Fault -ceq 'bad-image-absence'){$img=$m.Image}
            return New-ImageReply '' ("Error: no such image: "+$img+"`n")
        }
        default {throw 'Unknown target operation'}
    }
    return [Tuple]::Create(0,$reply,$diagnostic)
}
function New-TargetOperation($Client,$Step,[byte[]]$Bytes=$null){
    $invoke={& $Client @('target-model',$Step) $Bytes}.GetNewClosure()
    return [Func[Tuple[int,byte[],byte[]]]]$invoke
}
function Close-TargetModel($Model,$Client,$Built,$Created){
    try{
        if($Created){
            [Fleetory.Pilot.AuditContainerCustody]::Remove($Model.Stack,$Model.Store,$Client,(New-TargetOperation $Client 'copy-rm'))
            try{
                [Fleetory.Pilot.AuditContainerCustody]::ConfirmRemoval($Model.Stack,$Model.Store,$Client,(New-TargetOperation $Client 'copy-gone'))
            }catch{if($Model.Fault -cne 'false-absence'){throw}}
        }
    }finally{
        if($Built){
            [Fleetory.Pilot.AuditImageCustody]::Remove($Model.Target,$Client,(New-TargetOperation $Client 'probe-rm'))
            try{
                [Fleetory.Pilot.AuditImageCustody]::ConfirmRemoval($Model.Target,$Client,(New-TargetOperation $Client 'probe-gone'))
            }catch{if($Model.Fault -cne 'bad-image-absence'){throw}}
        }
    }
}
function Invoke-TargetModel($Publication,$Context,$Client){
    $m=$script:probe
    $data=$script:trialPayload.target
    $bases=[Convert]::FromBase64String($data.bases)
    $profile=[Convert]::FromBase64String($data.profile)
    if($m.Fault -ceq 'bad-profile'){$profile[0]=$profile[0] -bxor 1}
    if($m.Fault -ceq 'wrong-base'){$bases=[Text.Encoding]::ASCII.GetBytes([Text.Encoding]::ASCII.GetString($bases).Replace('codenotary','other-owner'))}
    $tar=$Publication.TargetContext($bases,$profile)
    $m.Trace.Add('context')
    $m.Intent=[Text.Encoding]::UTF8.GetString($Publication.TargetIntent())|ConvertFrom-Json -AsHashtable
    $nonce=$script:trialPayload.nonces[$m.Fault]
    Assert-Model ($m.Intent.nonce -ceq [guid]::ParseExact($nonce,'N').ToString('D') -and
        $m.Intent.probeSha256 -ceq $data.probePin -and $m.Intent.bundleManifestSha256 -ceq $script:trialPayload.manifestPin) 'target intent'
    $m.Target=@{Fixture=$nonce;Root='generated';ImageName='generated';ImageClaimed=$false;ImageId=$null;ProbeHash=$data.probePin}
    $built=$false;$created=$false
    try{
        $build=New-TargetOperation $Client 'probe-build' $tar
        if($m.Fault -ceq 'different-context'){$tar=$tar.Clone();$tar[512]=$tar[512] -bxor 1}
        $Publication.RequireSource($Context,$Client)
        $image=[Fleetory.Pilot.AuditImageCustody]::Build($m.Target,$Client,$tar,$build)
        $built=$true
        $candidate=if($m.Fault -ceq 'foreign-image'){$m.Target.Clone()}else{$m.Target}
        $observer=if($m.Fault -ceq 'foreign-client'){[object]::new()}else{$Client}
        $inspect=New-TargetOperation $Client 'probe-state'
        $Publication.InspectTargetImage($candidate,$observer,$inspect)
        Assert-PinnedRefusal {$Publication.InspectTargetImage($candidate,$observer,$inspect)} 'SDK publication private pipe refused.'
        $m.Store=@{Id=$null;Session=$m.Session;Name=('fleetory-probe-copy-'+$nonce);Role='public-probe-copy';Started=$false}
        $m.Stack=@{Fixture=$nonce;ImageName='generated';ImageId=$image;LifetimeSeconds=75;Stores=@($m.Store)}
        $Publication.RequireSource($Context,$Client)
        $null=[Fleetory.Pilot.AuditContainerCustody]::Create($m.Stack,$m.Store,$Client,(New-TargetOperation $Client 'copy-create'))
        $created=$true
        $store=if($m.Fault -ceq 'foreign-store'){$m.Store.Clone()}else{$m.Store}
        $state=New-TargetOperation $Client 'copy-state'
        $Publication.InspectStoppedCopy($m.Stack,$store,$Client,$state)
        Assert-PinnedRefusal {$Publication.InspectStoppedCopy($m.Stack,$store,$Client,$state)} 'SDK publication private pipe refused.'
        $operation=New-TargetOperation $Client 'copy-bytes'
        if($m.Fault -ceq 'raw-bypass'){
            Assert-PinnedRefusal {$null=$Publication.VerifyReadback($m.Derived)} 'SDK publication private pipe refused.'
        }
        $receipt=$Publication.VerifyTargetReadback($operation)
        Assert-Model ((Get-DeliveryDigest $receipt) -ceq $script:trialPayload.receiptPin) 'target receipt'
        $m.Trace.Add('verified')
        Assert-PinnedRefusal {$null=$Publication.VerifyTargetReadback($operation)} 'SDK publication private pipe refused.'
        if($m.Fault -ceq 'early-release'){$Publication.Dispose();$m.Trace.Add('early')}
        if($m.Fault -ceq 'loss-verified'){$m.Active=$false}
    }finally{Close-TargetModel $m $Client $built $created}
}

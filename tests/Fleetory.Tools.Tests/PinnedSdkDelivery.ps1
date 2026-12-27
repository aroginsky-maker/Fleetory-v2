# Generated input only. The Python test owns the temporary parent and checks
# every retained namespace after both original processes have exited.
function Get-DeliveryDigest([byte[]]$Bytes){
    return [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($Bytes)).ToLowerInvariant()
}
function Read-GeneratedDelivery {
    $buffer=[char[]]::new(16777217)
    $count=[Console]::In.ReadBlock($buffer,0,$buffer.Length)
    if($count -le 0 -or $count -eq $buffer.Length){throw 'Generated delivery size refused'}
    $body=[string]::new($buffer,0,$count)
    if((Get-DeliveryDigest ([Text.Encoding]::UTF8.GetBytes($body))) -cne $DeliverySha256){throw 'Generated delivery pin refused'}
    return $body|ConvertFrom-Json -AsHashtable
}
function Get-DeliveryCases($Prefix){
    $opened=$Prefix+',open'
    $built=$opened+',context'
    $verified=$built+',verified,closed'
    return [ordered]@{
        'publish'=$verified
        'other-output'=($verified+',other-closed')
        'other-scope'=$Prefix
        'owner-copy'=($opened+',closed')
        'substitute-controller'=($opened+',closed')
        'missing-readback'=($built+',closed')
        'corrupt-copy'=($built+',refused')
        'publication-loss'=$verified
    }
}
function Assert-DeliveryOutcome($Model,$Reason){
    if($script:trialPayload.Contains('commands')){Assert-CommandOutcome $Model $Reason;return}
    if($script:trialPayload.Contains('target')){Assert-TargetOutcome $Model $Reason;return}
    $exit=if($Model.Fault -cin @('corrupt-copy','other-scope')){37}else{0}
    Assert-Model ($null -ne $Model.PeerExit -and $Model.PeerExit -eq $exit) "publication exit $($Model.PeerExit)"
    if($Model.Fault -ceq 'publish'){return}
    $message=if($Model.Fault -ceq 'owner-copy'){'SDK publication private pipe refused.'}else{'Public SDK output handoff refused.'}
    Assert-Model ($Reason -ceq $message) "wrong publication refusal $Reason"
}
function Invoke-OtherSdkPublication($Primary,$Age,$StillAlive){
    # A different, live owner on the same clock publishes the same four files.
    # Keep the real source and its unconsumed output alive through the whole swap.
    $sample=[Text.Encoding]::ASCII.GetBytes('independent generated image context')
    $samplePin=Get-DeliveryDigest $sample
    $second=New-PinnedSdkModel 'normal' $Age ('d'*64) ('e'*64)
    $separate={param([string[]]$Arguments,[byte[]]$InputBytes)
        Invoke-PinnedModelReply $second $Arguments $InputBytes $samplePin
    }
    $bindOther={param($Context,$Client)
        Assert-Model ([object]::ReferenceEquals($Client,$separate)) 'second image client'
        $second.Context=$Context
        $second.Trace.Add('bind')
        return $second.Session
    }
    $useOther={param($Context,$Client)
        $native=@{Invoke=$Client;BindSdk=$bindOther}
        $other=Invoke-PublicBuildSdkTransaction $native $Context $Client $StillAlive {}
        try{
            $other.BindPublicationScope($Age)
            Assert-Model ($other.IsClosed() -and $other.GetByteCount() -eq $Primary.GetByteCount()) 'other output'
            $second.Trace.Add('use')
            $ack=Invoke-GeneratedPublication $other $Context $Client $Age $StillAlive
            $other.RequireDelivered($Context,$Client)
            Assert-PinnedRefusal {$other.RequireDelivered($script:probe.Context,$Client)} 'Public SDK output handoff refused.'
            Assert-PinnedRefusal {$other.RequireDelivered($Context,$script:probe.Original)} 'Public SDK output handoff refused.'
            return $ack
        }finally{$other.Dispose()}
    }
    $result=Invoke-PublicBuildImageTransaction $sample $samplePin $separate $StillAlive $useOther
    Assert-Model ($result.imageClosed -and $result.result -is [bool] -and $result.result -and $Primary.IsClosed()) 'other closure'
    Assert-Model (($second.Trace -join ',') -ceq ($throughUse+',image-rm,image-absent')) 'other SDK trace'
    $script:probe.Trace.Add('other-closed')
    # A successful callback from the other publication cannot deliver the primary.
    return $true
}
function Test-GeneratedReadback($Publication,$Output,$Context,$Client){
    $m=$script:probe
    $fixtureData=$script:trialPayload
    $Publication.RequireSource($Context,$Client)
    if($m.Fault -ceq 'other-output'){
        Assert-PinnedRefusal {$Publication.RequireSource($m.Context,$Client)} 'SDK publication private pipe refused.'
        Assert-PinnedRefusal {$Publication.RequireSource($Context,$m.Original)} 'SDK publication private pipe refused.'
        $Publication.RequireSource($Context,$Client)
    }
    if($m.Fault -ceq 'owner-copy'){$Publication.RequireSource($Context.Clone(),$Client)}
    Assert-Model ((Get-DeliveryDigest $Publication.Manifest()) -ceq $fixtureData.manifestPin) 'manifest mismatch'
    if($fixtureData.Contains('commands')){Invoke-TargetCommands $Publication;return}
    if($fixtureData.Contains('target')){Invoke-TargetModel $Publication $Context $Client;return}
    if($m.Fault -ceq 'substitute-controller'){$m.Active=$false}
    $recipe=[Text.Encoding]::ASCII.GetBytes($fixtureData.recipe)
    Assert-Model ((Get-DeliveryDigest $Publication.Context($recipe)) -ceq $fixtureData.contextPin) 'context mismatch'
    $m.Trace.Add('context')
    Assert-PinnedRefusal {$null=$Publication.Context($recipe)} 'SDK publication private pipe refused.'
    if($m.Fault -ceq 'missing-readback'){return}
    $copy=[Convert]::FromBase64String($fixtureData.readback)
    if($m.Fault -ceq 'corrupt-copy'){$copy[512]=$copy[512] -bxor 1}
    try{$receipt=$Publication.VerifyReadback($copy)}
    catch{
        if($m.Fault -cne 'corrupt-copy'){throw}
        $m.Trace.Add('refused')
        return
    }
    Assert-Model ((Get-DeliveryDigest $receipt) -ceq $fixtureData.receiptPin) 'receipt mismatch'
    $m.Trace.Add('verified')
    Assert-PinnedRefusal {$null=$Publication.VerifyReadback($copy)} 'SDK publication private pipe refused.'
    Assert-PinnedRefusal {$Output.RequireDelivered($Context,$Client)} 'Public SDK output handoff refused.'
}
function Invoke-GeneratedPublication($Output,$Context,$Client,$Age,$StillAlive){
    $m=$script:probe
    $nonce=$script:trialPayload.nonces[$m.Fault]
    $root=Join-Path $FixtureRoot ('fleetory-sdk-publication-'+$nonce)
    $uuid=[guid]::ParseExact($nonce,'N').ToString('D')
    $plan=[Text.Encoding]::UTF8.GetBytes($script:trialPayload.planTemplate.Replace('00000000-0000-0000-0000-000000000001',$uuid))
    $code=[Convert]::FromBase64String($script:trialPayload.codeFrame)
    $start=[Action[Diagnostics.Process]]{param($p)$script:probe.Executable.Start($p)}
    $check=[Action[Diagnostics.Process]]{param($p)[Fleetory.Pilot.NativeExecutableLease]::AssertStarted($p)}
    if($m.Fault -ceq 'other-scope'){$Age=[Diagnostics.Stopwatch]::StartNew()}
    if($m.Fault -ceq 'substitute-controller'){$StillAlive={return $true}}
    $factory=[Fleetory.Pilot.PublicSdkPublicationChild]::Start($m.Executable.GetLaunchPath(),$m.Bootstrap,
        $BootstrapSha256,$code,$PublicationSha256,$root,$nonce,$Age,[Func[bool]]$StillAlive,$start,$check)
    $publication=$null
    try{
        $child=$factory.OriginalProcess()
        $publication=$factory.Open($Output,$plan)
        $m.Trace.Add('open')
        Assert-PinnedRefusal {$null=$Output.Take()} 'Public SDK output handoff refused.'
        Test-GeneratedReadback $publication $Output $Context $Client
    }finally{
        try{
            if($null -ne $publication){
                try{$publication.Dispose();$m.Trace.Add('closed')}
                catch{if($m.Fault -cne 'corrupt-copy' -and
                    -not ($script:trialPayload.Contains('target') -and (Test-PeerRefusal $m.Fault))){throw}}
                $m.PeerExit=$publication.ExitCode
            }elseif($m.Fault -ceq 'other-scope'){
                $child.StandardInput.Close()
                Assert-Model ($child.WaitForExit(5000)) 'unconfirmed refused child exit'
                $m.PeerExit=$child.ExitCode
            }
        }finally{$factory.Dispose()}
    }
    if($m.Fault -ceq 'publication-loss'){$m.Active=$false}
    # Even a consumer reporting success cannot acknowledge a skipped or failed readback.
    return $true
}

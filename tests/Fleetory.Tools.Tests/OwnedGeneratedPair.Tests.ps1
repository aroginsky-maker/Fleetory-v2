# Only modeled native replies. No Docker invocations, credential reads or file-based claims.
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot '../../eng/pilot/AuditDataResourceOwnership.ps1')
$script:checks=0
function Expect([bool]$value,[string]$label){if(-not $value){throw "Failed $label in $case"};$script:checks++}
function Deny([scriptblock]$call){
    $denied=$false
    try{& $call|Out-Null}catch{$denied=$true}
    Expect $denied 'expected refusal'
}
function Reply([int]$code,[string]$line,[string]$diagnostic=''){
    return [Tuple]::Create($code,[Text.Encoding]::ASCII.GetBytes($line),[Text.Encoding]::ASCII.GetBytes($diagnostic))
}
function Store([bool]$database,[string]$symbol){
    $kind=if($database){'generated-schema-postgres'}else{'generated-backend-netns'}
    $s=@{Session=[guid]::NewGuid().ToString('D');Name='generated-'+$symbol;Role=$kind;Started=[DateTimeOffset]::UtcNow;Id=$null}
    $null=$ctx.Stores.Add($s)
    $token=$symbol*64
    $null=[Fleetory.Pilot.AuditContainerCustody]::Create($ctx,$s,$client,[Func[Tuple[int,byte[],byte[]]]]{Reply 0 ($token+"`n")})
    return $s
}
function CloseStore($s){
    [Fleetory.Pilot.AuditContainerCustody]::Remove($ctx,$s,$client,[Func[Tuple[int,byte[],byte[]]]]{Reply 0 ($s.Id+"`n")})
    [Fleetory.Pilot.AuditContainerCustody]::ConfirmRemoval($ctx,$s,$client,[Func[Tuple[int,byte[],byte[]]]]{Reply 1 '' ('Error: no such container: '+$s.Id+"`n")})
}
function MakePair {return [Fleetory.Pilot.GeneratedPairCapture]::Open($ctx,$client,[Func[bool]]{return $script:online},$watch)}
$cases=@(
    'complete','image-copy','client-copy','store-copy','bad-role','original-image-reused',
    'source-replay','bad-header','small','oversize','wrong-output','error-output','cancel-in-read','no-audit','not-closed',
    'wrong-order','same-pg-id','same-audit-id','target-copy','target-client','wrong-target','post-restore-replay',
    'cancel-in-restore','changed-bytes','throw-in-restore','clock-stop','controller-lost','premature-finish','incomplete-cleanup','explicit-dispose',
    'wrong-identity','competing-use','missing-audit-proof','extra-audit-proof','wrong-audit-count','truncated-audit-proof'
)
foreach($case in $cases){
    $watch=[Diagnostics.Stopwatch]::StartNew()
    $ctx=@{Fixture=[guid]::NewGuid().ToString('D');Root='generated';ImageName='generated';ProbeHash=('a'*64);ImageId=$null;ImageClaimed=$false;LifetimeSeconds=75;Stores=[Collections.ArrayList]::new()}
    $client=[object]::new()
    $image='sha256:'+('b'*64)
    $script:online=$true;$script:reads=0;$script:sends=0;$script:raw=$null;$script:sent=$null
    $null=[Fleetory.Pilot.AuditImageCustody]::Build($ctx,$client,[byte[]]@(1),[Func[Tuple[int,byte[],byte[]]]]{Reply 0 ($image+"`n")})
    $pg=Store $true '1';$audit=Store $false '2'
    $pair=MakePair
    $readPg=[Func[Tuple[int,byte[],byte[]]]]{
        $script:reads++
        $payload='PGDMP'+('x'*59)
        if($case -ceq 'bad-header'){$payload='X'*64}
        if($case -ceq 'small'){$payload=$payload.Substring(0,63)}
        if($case -ceq 'oversize'){$payload='PGDMP'+('x'*262140)}
        if($case -ceq 'cancel-in-read'){$script:online=$false}
        $script:raw=[Text.Encoding]::ASCII.GetBytes($payload)
        $code=if($case -ceq 'wrong-output'){1}else{0}
        $err=if($case -ceq 'error-output'){'diagnostic'}else{''}
        return [Tuple]::Create($code,$script:raw,[Text.Encoding]::ASCII.GetBytes($err))
    }
    $readAudit=[Func[Tuple[int,byte[],byte[]]]]{
        $script:reads++
        $err="Backing up transactions from 1 to 5`nDone`n"
        switch($case){
            'missing-audit-proof'{$err=''}
            'extra-audit-proof'{$err+='extra'}
            'wrong-audit-count'{$err=$err.Replace('5','4')}
            'truncated-audit-proof'{$err=$err.TrimEnd()}
        }
        Reply 0 ('IMMUBACKUP'+('y'*54)) $err
    }
    $send=[Action[byte[],string]]{
        param($bytes,$digest)
        $script:sends++;$script:sent=$bytes
        Expect ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant() -ceq $digest) 'sealed bytes'
        if($case -ceq 'changed-bytes'){$bytes[18]=$bytes[18] -bxor 1}
        if($case -ceq 'throw-in-restore'){throw 'controlled fixture fault'}
        if($case -ceq 'cancel-in-restore'){$script:online=$false}
        if($case -ceq 'competing-use'){Deny {$pair.Restore($ctx,$client,$ta,$false,$send)}}
    }
    try{
        if($case -ceq 'original-image-reused'){Deny {MakePair};continue}
        if($case -cin 'image-copy','client-copy','store-copy','bad-role'){
            $context=$ctx;$who=$client;$store=$pg
            if($case -ceq 'image-copy'){$context=$ctx.Clone()}
            if($case -ceq 'client-copy'){$who=[object]::new()}
            if($case -ceq 'store-copy'){$store=$pg.Clone()}
            if($case -ceq 'bad-role'){$store=$audit}
            Deny {$pair.Capture($context,$who,$store,$true,$readPg)}
            Expect ($script:reads -eq 0) 'foreign read'
            continue
        }
        if($case -cin 'bad-header','small','oversize','wrong-output','error-output','cancel-in-read'){
            Deny {$pair.Capture($ctx,$client,$pg,$true,$readPg)}
            $script:online=$true
            Deny {$pair.Capture($ctx,$client,$pg,$true,$readPg)}
            Expect ($script:reads -eq 1 -and ($script:raw|Where-Object {$_ -ne 0}|Select-Object -First 1) -eq $null) 'poisoned capture'
            continue
        }
        $pair.Capture($ctx,$client,$pg,$true,$readPg)
        Expect ([BitConverter]::ToString($script:raw) -ceq [BitConverter]::ToString([byte[]]::new(64))) 'capture not wiped'
        if($case -ceq 'source-replay'){Deny {$pair.Capture($ctx,$client,$pg,$true,$readPg)};Expect ($script:reads -eq 1) 'duplicate read';continue}
        if($case -ceq 'no-audit'){Deny {$pair.Seal($ctx,$client)};continue}
        if($case -like '*-audit-proof' -or $case -ceq 'wrong-audit-count'){
            Deny {$pair.Capture($ctx,$client,$audit,$false,$readAudit)}
            Deny {$pair.Capture($ctx,$client,$audit,$false,$readAudit)}
            Expect ($script:reads -eq 2) 'invalid audit receipt retried'
            continue
        }
        $pair.Capture($ctx,$client,$audit,$false,$readAudit)
        if($case -ceq 'not-closed'){Deny {$pair.Seal($ctx,$client)};continue}
        CloseStore $audit;CloseStore $pg
        $pair.Seal($ctx,$client)
        Expect ($pair.Size($true) -eq 64 -and $pair.Size($false) -eq 64) 'sealed lengths'
        $tp=Store $true $(if($case -ceq 'same-pg-id'){'1'}else{'3'})
        $ta=Store $false $(if($case -ceq 'same-audit-id'){'2'}else{'4'})
        if($case -ceq 'clock-stop'){$watch.Stop()}
        if($case -ceq 'controller-lost'){$script:online=$false}
        if($case -ceq 'explicit-dispose'){$pair.Dispose()}
        if($case -ceq 'wrong-identity'){$ctx.Fixture=[guid]::NewGuid().ToString('D')}
        if($case -ceq 'wrong-order'){Deny {$pair.Restore($ctx,$client,$ta,$false,$send)};Expect ($script:sends -eq 0) 'audit first';continue}
        if($case -cin 'wrong-identity','target-copy','target-client','wrong-target','clock-stop','controller-lost','same-pg-id','explicit-dispose'){
            $to=$tp;$who=$client
            if($case -ceq 'target-copy'){$to=$tp.Clone()}
            if($case -ceq 'target-client'){$who=[object]::new()}
            if($case -ceq 'wrong-target'){$to=$ta}
            Deny {$pair.Restore($ctx,$who,$to,$true,$send)}
            Expect ($script:sends -eq 0) 'foreign dispatch'
            continue
        }
        if($case -cin 'cancel-in-restore','changed-bytes','throw-in-restore','competing-use'){
            Deny {$pair.Restore($ctx,$client,$tp,$true,$send)}
            $script:online=$true
            Deny {$pair.Restore($ctx,$client,$tp,$true,$send)}
            Expect ($script:sends -eq 1 -and ($script:sent|Where-Object {$_ -ne 0}) -eq $null) 'failed dispatch must be consumed and wiped'
            continue
        }
        $pair.Restore($ctx,$client,$tp,$true,$send)
        if($case -ceq 'premature-finish'){Deny {$pair.Finish($ctx,$client)};continue}
        if($case -ceq 'same-audit-id'){Deny {$pair.Restore($ctx,$client,$ta,$false,$send)};Expect ($script:sends -eq 1) 'reused audit';continue}
        $pair.Restore($ctx,$client,$ta,$false,$send)
        if($case -ceq 'post-restore-replay'){
            Deny {$pair.Restore($ctx,$client,$ta,$false,$send)}
            Expect ($script:sends -eq 2) 'replay before finish'
            continue
        }
        if($case -ceq 'incomplete-cleanup'){Deny {$pair.Finish($ctx,$client)};continue}
        CloseStore $ta;CloseStore $tp
        $pair.Finish($ctx,$client)
        Deny {$pair.Restore($ctx,$client,$tp,$true,$send)}
        Deny {$pair.Finish($ctx,$client)}
        Expect ($script:sends -eq 2 -and ($script:sent|Where-Object {$_ -ne 0}) -eq $null) 'late dispatch'
    }finally{$pair.Dispose();$watch.Stop()}
}
Write-Output ('GENERATED ARCHIVE PAIR PASS: '+$cases.Count+' cases, '+$script:checks+' assertions')

param([string]$Repository,[string]$Python,
    [ValidateSet('natural','before-read','after-read')][string]$Point)
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
. (Join-Path $Repository 'eng/pilot/ImmuDataRoundtripPolicy.ps1')
. (Join-Path $Repository 'eng/pilot/HistoricalRecoveryInFlight.ps1')
. (Join-Path $Repository 'eng/pilot/historical/RetainedControllerPipe.ps1')
# Test-local interception only. The real parent and original pipe remain held.
function Invoke-ControllerReadProbe($Context,[string]$Mode){
 $originalRead=${function:Get-HistoricalNativeBirth}
 function Get-HistoricalNativeBirth([Diagnostics.Process]$Process){
  if($Mode -ceq 'live-error'){throw [IO.IOException]::new('Generated live read error')}
  if($Mode -ceq 'live-mismatch'){return @{kind='wrong';token='wrong'}}
  if($Mode -ceq 'after-read'){$sample=& $originalRead $Process}
  [Console]::Out.WriteLine('in-birth-read')
  [Console]::Out.Flush()
  if(-not $Process.WaitForExit(5000)){throw 'Controller exit not observed in read'}
  if($Mode -ceq 'before-read'){return & $originalRead $Process}
  return $sample
 }
 Assert-RetainedControllerPipe $Context
}
$watch=[Diagnostics.Stopwatch]::StartNew();$context=$null
try{
 $context=New-RetainedControllerPipe $Python $watch
 try{$null=Get-RetainedControllerPipeFinalSnapshot $context;throw 'Live final snapshot accepted'}catch{
  if($_.Exception.GetBaseException().Message -cne 'Audit data fixture refused: controller-final-snapshot-requires-loss'){throw}
 }
 try{Invoke-ControllerReadProbe $context 'live-error';throw 'Live read error ignored'}catch{
  if($_.Exception.GetBaseException().Message -cne 'Generated live read error'){throw}
 }
 try{Invoke-ControllerReadProbe $context 'live-mismatch';throw 'Live mismatch ignored'}catch{
  if($_.Exception.GetBaseException().Message -cne 'Audit data fixture refused: controller-parent-birth'){throw}
 }
 if((Get-RetainedControllerPipeSnapshot $context).lossObserved){throw 'Live read failure classified as loss'}
 Arm-RetainedControllerPipe $context '01234567-89ab-cdef-0123-456789abcdef'
 $deadline=[Diagnostics.Stopwatch]::StartNew();$lost=$false
 if($Point -cne 'natural'){
  try{Invoke-ControllerReadProbe $context $Point;throw 'Exited controller admitted during read'}catch{
   if($_.Exception.GetBaseException() -isnot [OperationCanceledException]){throw};$lost=$true
  }
 }
 while(-not $lost -and $deadline.ElapsedMilliseconds -lt 5000){
  try{Assert-RetainedControllerPipe $context}catch{
   if($_.Exception.GetBaseException() -isnot [OperationCanceledException]){throw};$lost=$true;break
  }
  Start-Sleep -Milliseconds 1
 }
 if(-not $lost){throw 'Parent loss not observed'}
 try{Assert-RetainedControllerPipe $context;throw 'Lost controller readmitted'}catch{
  if($_.Exception.GetBaseException() -isnot [OperationCanceledException]){throw}
 }
 $early=Get-RetainedControllerPipeSnapshot $context
 $state=Read-RetainedControllerPipeState $context
 $waited=$state.parent.WaitForExit(1000)
 $late=Get-RetainedControllerPipeFinalSnapshot $context
 if(-not $waited -or -not $late.parentExited -or -not $late.lossObserved){throw 'Held parent final exit not verified'}
 @{schema='fleetory.parent-death-observation-diagnostic.v1';point=$Point;liveErrorsPreserved=$true;lateWorkRefused=$true;early=$early;late=$late;heldParentWaitReturned=$waited;nativeResourcesCreated=$false}|ConvertTo-Json -Depth 8 -Compress
}finally{Close-RetainedControllerPipe $context}
exit 0

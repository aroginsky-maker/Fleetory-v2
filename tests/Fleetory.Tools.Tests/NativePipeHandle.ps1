#requires -Version 7.3
# Unix pipe capabilities can remain true after disposal. Observe the exact handle.
function Get-ObservedPipeHandle([IO.Stream]$Reader){
    if($Reader -is [IO.FileStream]){return $Reader.SafeFileHandle}
    if($Reader -is [IO.Pipes.PipeStream]){return $Reader.SafePipeHandle}
    throw 'Unexpected native pipe.'
}

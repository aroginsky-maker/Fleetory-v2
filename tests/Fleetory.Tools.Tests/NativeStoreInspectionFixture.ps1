#requires -Version 7.3
function New-NativeStoreInspection([string]$Session, [string]$Id, [string]$ImageId,
    [DateTimeOffset]$Created, [string]$DatabaseId, [switch]$Untagged, [int]$ProcessId = 351) {
    if ($DatabaseId) {
        $role = 'audit'
        $user = '3322:3322'
        $image = Get-NativeAuditReference $Session $Untagged.IsPresent $ImageId
        $network = "container:$DatabaseId"
        $tmpfs = $script:nativeAuditTmpfs.Clone()
    } else {
        $role = 'journal'
        $user = '999:999'
        $image = $script:nativeJournalImage
        $network = 'none'
        $tmpfs = $script:nativeJournalTmpfs.Clone()
    }
    $record = @{
        Id = $Id
        Name = "/fleetory-native-$role-" + $Session.Replace('-','')
        Image = $ImageId
        Created = $Created.ToString('O')
        Config = @{
            Image = $image
            Labels = @{ "fleetory.native-$role.session" = $Session }
            User = $user
            Entrypoint = @('/bin/sh')
            Cmd = @('-c','exec /bin/sleep 3300')
        }
        Path = '/bin/sh'
        Args = @('-c','exec /bin/sleep 3300')
        RestartCount = 0
        State = @{
            Status = 'running'
            Running = $true
            Paused = $false
            Restarting = $false
            Dead = $false
            Pid = $ProcessId
            StartedAt = $Created.AddMilliseconds($(if($DatabaseId){2}else{1})).ToString('O')
        }
        Mounts = @()
        HostConfig = @{
            RestartPolicy = @{ Name = 'no'; MaximumRetryCount = 0 }
            AutoRemove = $true
            NetworkMode = $network
            ReadonlyRootfs = $true
            Privileged = $false
            PublishAllPorts = $false
            PortBindings = @{}
            PidMode = ''
            IpcMode = 'private'
            CapAdd = @()
            CapDrop = @('ALL')
            SecurityOpt = @('no-new-privileges')
            Memory = 402653184
            NanoCpus = 1000000000
            PidsLimit = 128
            Binds = @()
            Devices = @()
            DeviceRequests = @()
            VolumesFrom = @()
            Tmpfs = $tmpfs
            Ulimits = @(@{ Name = 'core'; Soft = 0; Hard = 0 })
        }
    }
    if ($DatabaseId) { $record.NetworkSettings = @{ Networks = @{} } }
    return $record
}

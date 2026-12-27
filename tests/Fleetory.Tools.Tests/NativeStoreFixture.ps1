#requires -Version 7.3
# Shared store constraints; ownership, namespace and tmpfs layouts stay role-specific.
function Test-NativeStoreZero($Value){return ($Value -is [int] -or $Value -is [long]) -and $Value -eq 0}
function Assert-NativeStoreRuntime($Info,[string]$User,[string]$Category,[int]$LifetimeSeconds=3300){
    Assert-NativeSigner ($LifetimeSeconds -cin @(3300,660)) 'store-lifetime'
    Assert-NativeSigner ($User -cin @('999:999','3322:3322') -and $Category -cin @('journal','audit')) 'store-profile'
    # AutoRemove acts only on exit. Check the daemon's launch record and current
    # process state as well as the configured command before admitting work.
    $state=$Info.State
    $restart=$Info.HostConfig.RestartPolicy
    $timer='exec /bin/sleep '+$LifetimeSeconds
    Assert-NativeSigner ($state.Status -ceq 'running' -and [object]::Equals($state.Running,$true) -and
        [object]::Equals($state.Paused,$false) -and [object]::Equals($state.Restarting,$false) -and
        [object]::Equals($state.Dead,$false) -and ($state.Pid -is [long] -or $state.Pid -is [int]) -and $state.Pid -gt 0 -and
        (Test-NativeStoreZero $Info.RestartCount) -and $restart.Name -ceq 'no' -and (Test-NativeStoreZero $restart.MaximumRetryCount) -and
        [object]::Equals($Info.HostConfig.AutoRemove,$true) -and
        $Info.Path -ceq '/bin/sh' -and $Info.Args -is [array] -and $Info.Args.Count -eq 2 -and
        $Info.Args[0] -ceq '-c' -and $Info.Args[1] -ceq $timer -and
        $Info.HostConfig.ReadonlyRootfs -eq $true -and $Info.HostConfig.Privileged -eq $false -and $Info.Config.User -ceq $User -and
        $Info.HostConfig.PublishAllPorts -eq $false -and @($Info.HostConfig.PortBindings.Keys).Count -eq 0 -and @($Info.Mounts).Count -eq 0 -and
        $Info.HostConfig.PidMode -ceq '' -and $Info.HostConfig.IpcMode -ceq 'private' -and
        ($null -eq $Info.HostConfig.CapAdd -or @($Info.HostConfig.CapAdd).Count -eq 0) -and (@($Info.HostConfig.CapDrop)-join '|') -ceq 'ALL' -and
        (@($Info.HostConfig.SecurityOpt)-join '|') -cin @('no-new-privileges','no-new-privileges:true') -and
        $Info.HostConfig.Memory -eq 402653184 -and $Info.HostConfig.NanoCpus -eq 1000000000 -and $Info.HostConfig.PidsLimit -eq 128 -and
        ($null -eq $Info.HostConfig.Binds -or @($Info.HostConfig.Binds).Count -eq 0) -and
        ($null -eq $Info.HostConfig.Devices -or @($Info.HostConfig.Devices).Count -eq 0) -and
        ($null -eq $Info.HostConfig.DeviceRequests -or @($Info.HostConfig.DeviceRequests).Count -eq 0) -and
        ($null -eq $Info.HostConfig.VolumesFrom -or @($Info.HostConfig.VolumesFrom).Count -eq 0) -and
        $Info.Config.Entrypoint -is [array] -and $Info.Config.Entrypoint.Count -eq 1 -and $Info.Config.Entrypoint[0] -ceq '/bin/sh' -and
        $Info.Config.Cmd -is [array] -and $Info.Config.Cmd.Count -eq 2 -and $Info.Config.Cmd[0] -ceq '-c' -and $Info.Config.Cmd[1] -ceq $timer -and
        @($Info.HostConfig.Ulimits).Count -eq 1 -and $Info.HostConfig.Ulimits[0].Name -ceq 'core' -and
        $Info.HostConfig.Ulimits[0].Soft -eq 0 -and $Info.HostConfig.Ulimits[0].Hard -eq 0) ($Category+'-runtime')
}

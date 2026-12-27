function Get-PublicTargetBases {
    return ,([string[]]@(
        'codenotary/immudb:1.11.2@sha256:f2efcf6a3de73b31691e0afb8dfec972642aaf0699b93387d1ec6074aedb2953'
        'codenotary/immuadmin:1.11.2@sha256:fd52f498485dcaf792677bf7d4b5b12c3bc77af80ab0718981aea9fd085ee8bd'
        'mcr.microsoft.com/dotnet/aspnet:10.0@sha256:e4f02c02f087efd118ac2d279306df7ef2c686945dd9e42e53a5666564830cd7'
    ))
}

function Get-PublicTargetArguments {
    param([string]$Step, [string]$Value, [string]$Nonce)

    if ($args.Count -ne 0) {
        throw 'Unexpected public target arguments.'
    }
    if ($Step -cnotmatch '\A(?:base-state|probe-(?:build|state|rm|gone)|copy-(?:create|state|bytes|rm|gone))\z') {
        throw 'Unknown public target step.'
    }
    if ($Step -ceq 'copy-create') {
        if ($Nonce -cnotmatch '\A[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\z' -or
            $Nonce -ceq '00000000-0000-0000-0000-000000000000') {
            throw 'Invalid public copy nonce.'
        }
    } elseif ($PSBoundParameters.ContainsKey('Nonce')) {
        throw 'Unexpected public target nonce.'
    }

    if ($Step -ceq 'probe-build') {
        if ($PSBoundParameters.ContainsKey('Value')) {
            throw 'Unexpected public target value.'
        }
    } elseif ($Step -ceq 'base-state') {
        if ([Array]::IndexOf((Get-PublicTargetBases), $Value) -lt 0) {
            throw 'Unknown public base reference.'
        }
    } elseif ($Step -ceq 'copy-create' -or $Step -clike 'probe-*') {
        if ($Value -cnotmatch '\Asha256:[0-9a-f]{64}\z') {
            throw 'Invalid public probe image ID.'
        }
    } elseif ($Value -cnotmatch '\A[0-9a-f]{64}\z') {
        throw 'Invalid public copy container ID.'
    }

    switch -CaseSensitive -Exact ($Step) {
        'base-state' {
            $format = '{"id":{{json .Id}},"layers":{{json .RootFS.Layers}},"labels":{{if .Config.Labels}}{{json .Config.Labels}}{{else}}{}{{end}}}'
            return ,([string[]]@('image', 'inspect', '--format', $format, $Value))
        }
        'probe-build' {
            return ,([string[]]@('build', '--quiet', '--network=none', '--pull=false', '--no-cache', '--force-rm', '--file', 'Dockerfile', '-'))
        }
        'probe-state' {
            $format = '{"schema":"fleetory.audit-probe-image-observation.v1","id":{{json .Id}},' +
                '"tags":{{if .RepoTags}}{{json .RepoTags}}{{else}}[]{{end}},"digests":{{if .RepoDigests}}{{json .RepoDigests}}{{else}}[]{{end}},' +
                '"created":{{json .Created}},"labels":{{json .Config.Labels}},"rootfs":{{json .RootFS.Type}},"layers":{{json .RootFS.Layers}},' +
                '"os":{{json .Os}},"architecture":{{json .Architecture}},"user":{{json .Config.User}}}'
            return ,([string[]]@('image', 'inspect', '--format', $format, $Value))
        }
        'copy-create' {
            $name = 'fleetory-probe-copy-' + $Nonce.Replace('-', '')
            return ,([string[]]@(
                'create', '--name', $name, '--label', 'fleetory.audit.control.copy=public-probe-readback.v1',
                '--network=none', '--read-only', '--cap-drop=ALL', '--security-opt=no-new-privileges:true', '--memory=64m',
                '--cpus=0.25', '--pids-limit=32', '--restart=no', '--ulimit=core=0:0', '--entrypoint=/bin/true', $Value
            ))
        }
        'copy-state' {
            $format = '{"schema":"fleetory.retained-guardian-copy-observation.v1","id":{{json .Id}},"name":{{json .Name}},' +
                '"imageId":{{json .Image}},"created":{{json .Created}},"labels":{{json .Config.Labels}},"configImage":{{json .Config.Image}},' +
                '"user":{{json .Config.User}},"entrypoint":{{json .Config.Entrypoint}},"command":{{json .Config.Cmd}},"running":{{json .State.Running}},' +
                '"paused":{{json .State.Paused}},"restarting":{{json .State.Restarting}},"dead":{{json .State.Dead}},' +
                '"networkMode":{{json .HostConfig.NetworkMode}},"networks":{{json .NetworkSettings.Networks}},"readonly":{{json .HostConfig.ReadonlyRootfs}},' +
                '"privileged":{{json .HostConfig.Privileged}},"capDrop":{{json .HostConfig.CapDrop}},"capAdd":{{json (index .HostConfig "CapAdd")}},' +
                '"securityOpt":{{json .HostConfig.SecurityOpt}},"memory":{{json .HostConfig.Memory}},"nanoCpus":{{json .HostConfig.NanoCpus}},' +
                '"pidsLimit":{{json .HostConfig.PidsLimit}},"mounts":{{json .Mounts}},"ports":{{json (index .NetworkSettings "Ports")}},' +
                '"portBindings":{{json (index .HostConfig "PortBindings")}},"binds":{{json (index .HostConfig "Binds")}},"tmpfs":{{json (index .HostConfig "Tmpfs")}},' +
                '"volumesFrom":{{json (index .HostConfig "VolumesFrom")}},"devices":{{json (index .HostConfig "Devices")}},' +
                '"deviceRequests":{{json (index .HostConfig "DeviceRequests")}},"pidMode":{{json .HostConfig.PidMode}},"ipcMode":{{json .HostConfig.IpcMode}},' +
                '"utsMode":{{json .HostConfig.UTSMode}},"usernsMode":{{json .HostConfig.UsernsMode}},"restart":{{json .HostConfig.RestartPolicy}},' +
                '"autoRemove":{{json .HostConfig.AutoRemove}},"publishAllPorts":{{json .HostConfig.PublishAllPorts}},"environment":{{json .Config.Env}},' +
                '"ulimits":{{json .HostConfig.Ulimits}},"status":{{json .State.Status}},"pid":{{json .State.Pid}}}'
            return ,([string[]]@('container', 'inspect', '--format', $format, $Value))
        }
        'copy-bytes' {
            return ,([string[]]@('cp', ($Value + ':/tool/.'), '-'))
        }
        'copy-rm' {
            return ,([string[]]@('container', 'rm', $Value))
        }
        'copy-gone' {
            return ,([string[]]@('container', 'inspect', $Value))
        }
        'probe-rm' {
            return ,([string[]]@('image', 'rm', '--no-prune', $Value))
        }
        'probe-gone' {
            return ,([string[]]@('image', 'inspect', $Value))
        }
    }
}

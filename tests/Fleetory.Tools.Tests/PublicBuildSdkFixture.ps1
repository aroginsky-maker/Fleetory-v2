# Shared deterministic replies for the standalone and composed SDK transactions.
function Invoke-GeneratedSdkReply($m,[string[]]$Arguments,[byte[]]$InputBytes){
    $text='';$errorText='';$exit=0
    switch($Arguments[0]){
        'create' {$m.Created++;$text=if($m.Fault -ceq 'create-unknown'){'truncated'}else{$m.ContainerId+"`n"}}
        'start' {
            $m.Started++;$text=$m.ContainerId+"`n"
            if($m.Fault -ceq 'start-truncated'){$text=$m.ContainerId}
            if($m.Fault -ceq 'start-diagnostic'){$errorText='unexpected start diagnostic'}
        }
        'rm' {$m.Removed++;$m.Gone=$true;$text=if($m.Fault -ceq 'remove-unknown'){'truncated'}else{$m.ContainerId+"`n"}}
        'cp' {$m.Copied++;$text='generated output archive placeholder'}
        'logs' {$text='generated SDK log fixture'}
        'exec' {
            if($Arguments[2] -ceq '/usr/bin/tar'){
                $m.Copied++;$text='generated output archive placeholder'
                if($m.Fault -ceq 'output-empty'){$text=''}
                if($m.Fault -ceq 'output-stderr'){$errorText='unexpected tar diagnostic'}
                if($m.Fault -ceq 'output-error'){$exit=1}
                break
            }
            if($Arguments[4] -ceq 'printf x > /work/release'){$m.Released=$true}
        }
        'inspect' {
            $m.Inspected++
            if($m.Gone){$exit=1;$errorText='Error: no such container: '+$m.ContainerId+"`n";break}
            $info=@{Id=$m.ContainerId;Image=$m.Image;Name=('/fleetory-public-build-'+$m.Session.Replace('-',''));
                Config=@{User='65534:65534';WorkingDir='/work';Entrypoint=@('/usr/bin/timeout');
                    Cmd=@('--signal=TERM','--kill-after=5s','300s','/bin/sh','/payload/control/build.sh');
                    Env=@('TMPDIR=/run/fleetory-build-tmp');Labels=@{'fleetory.public-build.session'=$m.Session;'fleetory.public-build.context'=$m.Context.SourceContextSha256;'fleetory.public-build.profile'='retained-public-offline-build.v1'}};
                HostConfig=@{NetworkMode='none';ReadonlyRootfs=$true;AutoRemove=$false;Privileged=$false;Memory=2147483648;NanoCpus=2000000000;PidsLimit=128;
                    CapDrop=@('ALL');CapAdd=$null;Devices=$null;DeviceRequests=$null;PidMode='';IpcMode='private';UTSMode='';Ulimits=@(@{Name='core';Hard=0;Soft=0});SecurityOpt=@('no-new-privileges');Binds=$null;PortBindings=@{};
                    Tmpfs=@{'/work'='rw,noexec,nosuid,nodev,size=1073741824,uid=65534,gid=65534,mode=0700';
                        '/run/fleetory-build-tmp'='rw,noexec,nosuid,nodev,size=67108864,uid=65534,gid=65534,mode=0700'}};
                Mounts=@();State=@{Status=$(if($m.Started){if($m.Released -or $m.Fault -ceq 'exit-code'){'exited'}else{'running'}}else{'created'});Running=($m.Started -and -not $m.Released -and $m.Fault -cne 'exit-code');ExitCode=$(if($m.Fault -ceq 'exit-code'){1}else{0})}}
            switch($m.Fault){
                'root' {$info.HostConfig.ReadonlyRootfs=$false}
                'memory' {$info.HostConfig.Memory=4294967296}
                'network' {$info.HostConfig.NetworkMode='host'}
                'mount' {$info.HostConfig.Binds=@('/:/host')}
                'environment' {$info.Config.Env=@('TMPDIR=/tmp')}
                'capability' {$info.HostConfig.CapAdd=@('SYS_ADMIN')}
                'label' {$info.Config.Labels['fleetory.public-build.context']='wrong'}
                'workdir' {$info.Config.WorkingDir='/'}
                'command' {$info.Config.Cmd=@('/bin/sh')}
                'core-limit' {$info.HostConfig.Ulimits[0].Hard=1}
                'pid-mode' {$info.HostConfig.PidMode='host'}
                'device-request' {$info.HostConfig.DeviceRequests=@(@{Count=-1})}
                'unexpected-mount' {$info.Mounts=@(@{Type='bind';Source='/';Destination='/host'})}
            }
            $text=ConvertTo-Json -InputObject @($info) -Depth 12 -Compress
        }
        default {throw 'Unmodeled command'}
    }
    $buffer=[Text.Encoding]::UTF8.GetBytes($text)
    if($Arguments[0] -ceq 'exec' -and $Arguments[2] -ceq '/usr/bin/tar'){$m.OutputReplyBuffer=$buffer}
    return [Tuple]::Create($exit,$buffer,[Text.Encoding]::UTF8.GetBytes($errorText))
}

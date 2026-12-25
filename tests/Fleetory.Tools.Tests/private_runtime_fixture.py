"""Prepare public test runtime copies without changing shared host permissions."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import sys


def windows_git_core(executable):
    path = Path(executable).resolve(strict=True)
    if path.name.lower() != 'git.exe':
        raise ValueError('Unexpected Windows Git fixture entrypoint.')
    if path.parent.name.lower() == 'bin' and path.parent.parent.name.lower() in ('ucrt64', 'mingw64'):
        return path
    if path.parent.name.lower() not in ('cmd', 'bin'):
        raise ValueError('Unsupported Windows Git fixture layout.')
    root = path.parent.parent
    candidates = [root / name / 'bin/git.exe' for name in ('ucrt64', 'mingw64')]
    present = [p for p in candidates if p.is_file()]
    if len(present) != 1:
        raise ValueError('Windows Git core fixture layout is missing or ambiguous.')
    return present[0]


def private_powershell(executable, root):
    executable = Path(executable).resolve(strict=True)
    if os.name != 'posix':
        return executable
    target = Path(root).resolve(strict=True) / 'powershell'
    expected = hashlib.sha256(executable.read_bytes()).digest()
    shutil.copytree(executable.parent, target, symlinks=True)
    for directory, _, _ in os.walk(target, followlinks=False):
        Path(directory).chmod(0o700)
    copied = target / executable.name
    if hashlib.sha256(copied.read_bytes()).digest() != expected:
        raise ValueError('Private runtime copy differs from selected executable.')
    return copied


def private_git(executable, root):
    executable = Path(executable).resolve(strict=True)
    target = Path(root).resolve(strict=True) / 'git-runtime'
    expected = hashlib.sha256(executable.read_bytes()).digest()
    if os.name == 'nt':
        # The selected Git-for-Windows core entrypoint needs its adjacent public DLLs.
        shutil.copytree(executable.parent, target, symlinks=True)
    else:
        target.mkdir(mode=0o700)
        shutil.copy2(executable, target / executable.name)
    copied = target / executable.name
    if hashlib.sha256(copied.read_bytes()).digest() != expected or copied.stat().st_nlink != 1:
        raise ValueError('Private Git copy differs from selected executable or has aliases.')
    return copied


def _copy_dotnet(executable, root):
    executable=Path(executable).resolve(strict=True)
    target=Path(root).resolve(strict=True)/'dotnet-runtime'
    target.mkdir(mode=0o700)
    expected=hashlib.sha256(executable.read_bytes()).digest()
    shutil.copy2(executable,target/executable.name)
    for name in ('host','shared','packs','sdk-manifests','metadata','templates'):
        source=executable.parent/name
        if source.exists():
            shutil.copytree(source,target/name,symlinks=True)
    sdk=executable.parent/'sdk/10.0.405'
    if not sdk.is_dir():
        raise ValueError('Selected public SDK is missing.')
    (target/'sdk').mkdir(mode=0o700)
    shutil.copytree(sdk,target/'sdk'/sdk.name,symlinks=True)
    for directory,_,_ in os.walk(target,followlinks=False):
        Path(directory).chmod(0o700)
    copied=target/executable.name
    if hashlib.sha256(copied.read_bytes()).digest()!=expected or copied.stat().st_nlink!=1:
        raise ValueError('Private dotnet copy differs from selected executable or has aliases.')
    return copied


def private_dotnet(executable, root):
    # Pinning the public muxer must not require changing shared runner directory permissions.
    if os.name!='posix':
        return Path(executable).resolve(strict=True)
    return _copy_dotnet(executable,root)


def _file_identity(info):
    return info.st_dev, info.st_ino, info.st_mode, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def measure_docker_candidate(candidate):
    """Measure a bounded local file without invoking it or consulting a Docker config."""
    path = Path(candidate).resolve(strict=True)
    before = path.stat()
    if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= 67108864:
        raise ValueError('Docker fixture file outside bound.')
    identity = _file_identity(before)
    with path.open('rb') as stream:
        held = os.fstat(stream.fileno())
        # Windows supplies different mode and change-time metadata via path and handle.
        if (not os.path.samestat(held, before) or not stat.S_ISREG(held.st_mode)
                or held.st_size != before.st_size or held.st_mtime_ns != before.st_mtime_ns):
            raise ValueError('Docker fixture changed on open.')
        data = stream.read(before.st_size + 1)
        if (len(data) != before.st_size or _file_identity(os.fstat(stream.fileno())) != _file_identity(held)
                or _file_identity(path.stat()) != identity):
            raise ValueError('Docker fixture changed during measurement.')
    return dict(path=str(path), sha256=hashlib.sha256(data).hexdigest(), bytes=len(data))


if __name__ == '__main__':
    if sys.argv[1:] != ['--docker-commitment']:
        raise SystemExit(2)
    selected = shutil.which('docker.exe') if os.name == 'nt' else '/usr/bin/docker'
    if not selected or not Path(selected).is_absolute():
        raise SystemExit(3)
    print(json.dumps(measure_docker_candidate(selected), allow_nan=False))

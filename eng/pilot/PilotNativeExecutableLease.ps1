#requires -Version 7.3
# A trusted-host byte lease, not release provenance or native-resource custody.
if (-not ('Fleetory.Pilot.NativeExecutableLease' -as [type])) {
    Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Microsoft.Win32.SafeHandles;
namespace Fleetory.Pilot {
    public sealed class NativeExecutableLease : IDisposable {
        private static readonly ConditionalWeakTable<Process,NativeExecutableLease> Started=new();
        private readonly int owner=Environment.ProcessId, thread=Environment.CurrentManagedThreadId;
        private readonly string path, digest;
        private readonly FileStream file;
        private readonly string linuxIdentity;
        private readonly List<SafeFileHandle> directories=new();
        private bool closed;
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
        private static extern SafeFileHandle CreateFileW(string name,uint access,uint share,IntPtr security,uint disposition,uint flags,IntPtr template);
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool QueryFullProcessImageNameW(SafeProcessHandle process,int flags,System.Text.StringBuilder name,ref int size);
        private static string WindowsImage(Process process) {
            var name=new System.Text.StringBuilder(32768);int size=name.Capacity;
            var handle=process.SafeHandle;
            Require(!handle.IsInvalid && QueryFullProcessImageNameW(handle,0,name,ref size) && size>0 && size<name.Capacity);
            return name.ToString();
        }

        private static string LinuxImage(Process process) {
            // Read the live executable link directly. A module list can disappear while it is enumerated.
            long started=Stopwatch.GetTimestamp();
            Require(!process.HasExited);
            string actual=new FileInfo("/proc/"+process.Id+"/exe").LinkTarget;
            Require(!String.IsNullOrEmpty(actual) && Path.IsPathFullyQualified(actual) &&
                Stopwatch.GetElapsedTime(started)<TimeSpan.FromSeconds(1));
            return actual;
        }

        [StructLayout(LayoutKind.Explicit,Size=256)]
        private struct LinuxStatx {
            [FieldOffset(0)] internal uint Mask;
            [FieldOffset(16)] internal uint Links;
            [FieldOffset(28)] internal ushort Mode;
            [FieldOffset(32)] internal ulong Inode;
            [FieldOffset(40)] internal ulong Size;
            [FieldOffset(96)] internal long ChangeSeconds;
            [FieldOffset(104)] internal uint ChangeNanos;
            [FieldOffset(136)] internal uint DeviceMajor;
            [FieldOffset(140)] internal uint DeviceMinor;
        }
        [DllImport("libc",EntryPoint="statx",SetLastError=true)]
        private static extern int Statx(int directory,string name,int flags,uint mask,out LinuxStatx value);
        private static LinuxStatx ReadLinuxStat(int directory,string name,int flags) {
            const uint required=0x385; // type, link count, ctime, inode, size
            Require(Statx(directory,name,flags,0x7ff,out var value)==0 && (value.Mask&required)==required);
            Require(value.Links==1 && (value.Mode&0xf000)==0x8000);
            return value;
        }
        private static string Identity(LinuxStatx value) => value.DeviceMajor+":"+value.DeviceMinor+":"+value.Inode;
        private static string LinuxIdentity(int directory,string name,int flags) => Identity(ReadLinuxStat(directory,name,flags));
        private static LinuxStatx LinuxHandle(FileStream stream) =>
            ReadLinuxStat(stream.SafeFileHandle.DangerousGetHandle().ToInt32(),"",0x1000);
        private void RequireSameFile(LinuxStatx expected,LinuxStatx actual) {
            Require(Identity(actual)==linuxIdentity && actual.Size==expected.Size &&
                actual.ChangeSeconds==expected.ChangeSeconds && actual.ChangeNanos==expected.ChangeNanos);
        }
        private static void Require(bool value) {if(!value) throw new InvalidOperationException("Native executable lease refused.");}
        private static StringComparison Comparison => OperatingSystem.IsWindows()?StringComparison.OrdinalIgnoreCase:StringComparison.Ordinal;
        public NativeExecutableLease(string trustedPath,string expectedSha256) {
            Require(OperatingSystem.IsWindows() || OperatingSystem.IsLinux());
            Require(Path.IsPathFullyQualified(trustedPath) && expectedSha256!=null && expectedSha256.Length==64);
            foreach(char c in expectedSha256) Require(c>='0' && c<='9' || c>='a' && c<='f');
            path=Path.GetFullPath(trustedPath);digest=expectedSha256;
            try {
                Require((File.GetAttributes(path)&(FileAttributes.Directory|FileAttributes.ReparsePoint))==0);
                for(var parent=Directory.GetParent(path);parent!=null;parent=parent.Parent) {
                    Require((parent.Attributes&FileAttributes.ReparsePoint)==0);
                    if(OperatingSystem.IsWindows()) {
                        // Share normal directory I/O, but deny deletion/rename while launching by path.
                        var handle=CreateFileW(parent.FullName,0x80,3,IntPtr.Zero,3,0x02200000,IntPtr.Zero);
                        Require(!handle.IsInvalid);directories.Add(handle);
                        Require((parent.Attributes&FileAttributes.ReparsePoint)==0);
                    }
                }
                file=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read);
                Require(file.Length>0 && file.Length<=67108864);
                if(OperatingSystem.IsLinux()) linuxIdentity=LinuxIdentity(file.SafeFileHandle.DangerousGetHandle().ToInt32(),"",0x1000);
                Check();
            } catch {Dispose();throw;}
        }
        public void RequireOpen() {
            Require(!closed && owner==Environment.ProcessId && thread==Environment.CurrentManagedThreadId && file!=null);
        }
        public void Check() {
            RequireOpen();
            Require((File.GetAttributes(path)&(FileAttributes.Directory|FileAttributes.ReparsePoint))==0);
            if(OperatingSystem.IsLinux()) {
                CheckLinux();
                return;
            }
            file.Position=0;
            Require(Digest(file)==digest);
            file.Position=0;
            using(var current=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read))
                Require(current.Length==file.Length && Digest(current)==digest);
        }
        private static string Digest(FileStream stream) => Convert.ToHexString(SHA256.HashData(stream)).ToLowerInvariant();
        private void CheckLinux() {
            var before=LinuxHandle(file);
            Require(Identity(before)==linuxIdentity && before.Size>0 && before.Size<=67108864);
            RequireSameFile(before,ReadLinuxStat(-100,path,0x100));
            using var current=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read);
            RequireSameFile(before,LinuxHandle(current));
            file.Position=0;
            // Only the new stream goes to a worker. Join even on read failure, before disposing it.
            var reading=System.Threading.Tasks.Task.Run(()=>Digest(current));
            string heldDigest,currentDigest;
            try { heldDigest=Digest(file); }
            finally { currentDigest=reading.GetAwaiter().GetResult(); }
            file.Position=0;
            Require(heldDigest==digest && currentDigest==digest);
            RequireSameFile(before,LinuxHandle(file));
            RequireSameFile(before,LinuxHandle(current));
            RequireSameFile(before,ReadLinuxStat(-100,path,0x100));
        }
        public string GetLaunchPath() => GetLaunchPath(path);
        public string GetLaunchPath(string requested) {
            ValidateRequest(requested);
            return OperatingSystem.IsLinux()?"/proc/"+owner+"/fd/"+file.SafeFileHandle.DangerousGetHandle().ToInt64():path;
        }
        public Tuple<string,string,long> Describe() { Check();return Tuple.Create(path,digest,file.Length); }
        public void ValidateRequest(string requested) {
            Check();
            Require(Path.IsPathFullyQualified(requested) && String.Equals(Path.GetFullPath(requested),path,Comparison));
        }
        private static bool Associated(Process process) {
            try { _=process.Id;return true; }
            catch(InvalidOperationException) { return false; }
        }
        public void Start(Process process) {
            Require(process!=null && !Associated(process) && !process.StartInfo.UseShellExecute && String.Equals(process.StartInfo.FileName,GetLaunchPath(),Comparison));
            bool launched=false;string stage="start";
            try {
                Require(process.Start());launched=true;
                stage="image-query";
                string actual=OperatingSystem.IsWindows()?WindowsImage(process):LinuxImage(process);
                stage="image-path-match";
                Require(String.Equals(Path.GetFullPath(actual),path,Comparison));
                stage="image-file-identity";
                if(OperatingSystem.IsLinux()) Require(linuxIdentity==LinuxIdentity(-100,"/proc/"+process.Id+"/exe",0));
                stage="live-handle";
                var handle=process.Handle;
                Require(handle!=IntPtr.Zero && !process.HasExited);
                Started.Add(process,this);
            } catch(Exception failure) {
                failure.Data["NativeExecutableLeaseStage"]=stage;
                // Start can fail while initializing redirected streams after associating the child.
                if(launched || Associated(process)) CleanupFailedStart(process,failure);
                throw;
            }
        }

        private static void CleanupFailedStart(Process process,Exception failure) {
            var failures=new List<Exception> { failure };
            Exception killFailure=null;
            try {
                if(!process.HasExited) process.Kill(true);
            } catch(Exception error) {
                // A concurrent exit can race the kill. Confirm it on the original Process.
                killFailure=error;
            }
            try {
                if(!process.WaitForExit(2000))
                    throw new TimeoutException("Native executable lease child exit unconfirmed.");
            } catch(Exception error) {
                if(killFailure!=null) failures.Add(killFailure);
                failures.Add(error);
            }

            var start=process.StartInfo;
            if(start.RedirectStandardInput) {
                try { process.StandardInput.Dispose(); }
                catch(Exception error) { failures.Add(error); }
            }
            if(start.RedirectStandardOutput) {
                try { process.StandardOutput.Dispose(); }
                catch(Exception error) { failures.Add(error); }
            }
            if(start.RedirectStandardError) {
                try { process.StandardError.Dispose(); }
                catch(Exception error) { failures.Add(error); }
            }
            if(failures.Count>1) {
                var aggregate=new AggregateException("Native executable lease start and cleanup failed.",failures);
                aggregate.Data["NativeExecutableLeaseStage"]=failure.Data["NativeExecutableLeaseStage"];
                throw aggregate;
            }
        }
        public static void AssertStarted(Process process) {
            Require(process!=null);
            Require(Started.TryGetValue(process,out var lease));
            lease.Check();
            Require(!process.HasExited);
        }
        public void Dispose() {
            if(closed) return;
            closed=true;
            try { file?.Dispose(); }
            finally {
                foreach(var handle in directories) handle.Dispose();
                directories.Clear();
            }
        }
    }
}
'@
}

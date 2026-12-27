using System;
using System.Buffers.Binary;
using System.Diagnostics;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;

// Bounded transport only. The source child owns no native resources.
// This class confers no Docker, SDK or original-input admission authority.
namespace Fleetory.Pilot;

public sealed class PublicBuildSourceTransport : IDisposable
{
    private readonly Process child;
    private readonly Stopwatch age;
    private const int LifetimeMilliseconds = 420000;
    private const int SdkReserveMilliseconds = 305000;
    private readonly int deadline;
    private readonly long earliestStart, latestStart;
    private Launch launch;
    private Microsoft.Win32.SafeHandles.SafeProcessHandle originalHandle;
    private Stopwatch readiness;
    private bool taken, frameVerified, attempted, started, revoked, disposed;
    public int? SourceExitCode { get; private set; }
    private Task<int> unexpectedOutput;
    private readonly byte[] monitorByte=new byte[1];
    public PublicBuildSourceTransport(Process sourceOnlyChild, Stopwatch originalAge, int deadlineMilliseconds)
    {
        if (sourceOnlyChild == null || originalAge == null || !originalAge.IsRunning ||
            deadlineMilliseconds <= 0 || deadlineMilliseconds > LifetimeMilliseconds)
            throw new ArgumentException("Invalid source-only transport");
        child = sourceOnlyChild; age = originalAge; deadline = deadlineMilliseconds;
        // Bracket the original start. The child's creation time never renews it.
        long before = Stopwatch.GetTimestamp();
        long elapsed = age.ElapsedTicks;
        earliestStart = before - elapsed;
        latestStart = Stopwatch.GetTimestamp() - elapsed;
    }
    // Only the parent's trusted worker can supply the held executable callbacks.
    // No process lookup or deserialization path participates in this launch.
    private sealed class Launch
    {
        private readonly int owner = Environment.ProcessId, thread = Environment.CurrentManagedThreadId;
        private readonly string[] words;
        private readonly string program, systemRoot, directory;
        private readonly Action<Process> validate;
        private readonly Func<bool> controller;
        internal readonly byte[] Context, Plan;

        private static void Require(bool value)
        {
            if (!value) throw new IOException("Pinned source launch refused");
        }
        private static byte[] Digest(string hex)
        {
            Require(hex != null && hex.Length == 64);
            var raw = Convert.FromHexString(hex);
            Require(Convert.ToHexString(raw).ToLowerInvariant() == hex);
            return raw;
        }
        internal static byte[] Freeze(byte[] input, int maximum, string pin)
        {
            Require(input != null && input.Length > 0 && input.Length <= maximum);
            byte[] snapshot = (byte[])input.Clone();
            Require(CryptographicOperations.FixedTimeEquals(SHA256.HashData(snapshot), Digest(pin)));
            return snapshot;
        }
        internal Launch(string executable, byte[] script, string framePin, string selectionPin, string contextPin,
            string root, byte[] plan, Action<Process> check, Func<bool> alive)
        {
            Require(Path.IsPathFullyQualified(executable) && Path.IsPathFullyQualified(root) &&
                Path.GetFullPath(root) == root && Path.GetFileName(root).StartsWith("fleetory-public-intake-model-", StringComparison.Ordinal));
            Require(check != null && alive != null && plan != null && plan.Length > 0 && plan.Length <= 262144);
            Digest(selectionPin);
            Context = Digest(contextPin); Plan = (byte[])plan.Clone();
            program = executable; validate = check; controller = alive; directory = root;
            systemRoot = OperatingSystem.IsWindows() ? Environment.GetEnvironmentVariable("SystemRoot") : null;
            Require(!OperatingSystem.IsWindows() || !String.IsNullOrEmpty(systemRoot));
            string code = new UTF8Encoding(false, true).GetString(script);
            Require(!code.Contains('\0'));
            // Load only declarations from the reviewed bootstrap. Neither wire
            // data nor argv selects between the source and publication entries.
            string entry = "__name__ = 'fleetory_source'\n" + code + "\nsource_main()\n";
            words = new[] { "-I", "-S", "-B", "-c", entry, framePin, selectionPin, root, Guid.NewGuid().ToString("N") };
        }
        internal ProcessStartInfo Request()
        {
            var info = new ProcessStartInfo(program) {
                UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = directory,
                RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true };
            info.Environment.Clear();
            if (OperatingSystem.IsWindows()) info.Environment["SystemRoot"] = systemRoot;
            foreach (string word in words) info.ArgumentList.Add(word);
            return info;
        }
        internal void CheckController()
        {
            Require(owner == Environment.ProcessId && thread == Environment.CurrentManagedThreadId && controller());
        }
        internal void Check(Process child)
        {
            CheckController();
            validate(child);
            var info = child.StartInfo;
            Require(info.FileName == program && info.WorkingDirectory == directory && !info.UseShellExecute &&
                info.CreateNoWindow && info.RedirectStandardInput && info.RedirectStandardOutput &&
                info.RedirectStandardError && info.Arguments.Length == 0 && info.ArgumentList.Count == words.Length);
            for (int i = 0; i < words.Length; i++) Require(info.ArgumentList[i] == words[i]);
            Require(info.Environment.Count == (OperatingSystem.IsWindows() ? 1 : 0));
            if (OperatingSystem.IsWindows()) Require(info.Environment["SystemRoot"] == systemRoot);
        }
        internal void Confirm(byte[] response)
        {
            byte[] expected = SHA256.HashData(Encoding.UTF8.GetBytes(String.Join("\0", words)));
            if (response.Length != 40 || Encoding.ASCII.GetString(response, 0, 8) != "FLTSRC01" ||
                !CryptographicOperations.FixedTimeEquals(response.AsSpan(8), expected))
                throw new IOException("Source readiness proof refused");
        }
    }
    public static PublicBuildSourceTransport StartPinned(string program, byte[] bootstrap, string bootstrapPin,
        byte[] frame, string framePin, string selectionPin, string contextPin, string root, byte[] plan,
        Stopwatch originalAge, int deadlineMilliseconds, Func<bool> controller, Action<Process> start, Action<Process> validate)
    {
        if (start == null) throw new ArgumentNullException(nameof(start));
        var process = new Process();
        var transport = new PublicBuildSourceTransport(process, originalAge, deadlineMilliseconds);
        bool launched = false;
        try
        {
            transport.readiness = Stopwatch.StartNew();
            var script = Launch.Freeze(bootstrap, 65536, bootstrapPin);
            var modules = Launch.Freeze(frame, 12582912, framePin);
            var binding = new Launch(program, script, framePin, selectionPin, contextPin, root, plan, validate, controller);
            transport.launch = binding;
            process.StartInfo = binding.Request();
            binding.CheckController();
            transport.Budget();
            start(process);
            launched = true;
            transport.originalHandle = process.SafeHandle;
            transport.CheckPeer();
            transport.Send(modules);
            binding.Confirm(transport.Read(40));
            transport.CheckPeer();
            transport.readiness = null;
            return transport;
        }
        catch (Exception failure)
        {
            if (launched)
            {
                transport.Dispose();
                failure.Data["PublicSourceExitCode"] = transport.SourceExitCode;
            }
            else process.Dispose();
            throw;
        }
    }
    private void CheckPeer()
    {
        Remaining();
        try { launch?.Check(child); }
        catch (Exception error)
        {
            revoked = true;
            throw new IOException("Source identity or controller lost", error);
        }
        Remaining();
    }
    private int Remaining()
    {
        if (disposed || revoked || child.HasExited || !SameHandle())
            throw new IOException("Source-only peer unavailable");
        return Budget();
    }
    private bool SameHandle() => launch == null ||
        (originalHandle != null && !originalHandle.IsClosed && ReferenceEquals(originalHandle, child.SafeHandle));
    private int Budget()
    {
        long now = Stopwatch.GetTimestamp();
        long elapsed = Stopwatch.GetElapsedTime(earliestStart, now).Ticks / TimeSpan.TicksPerMillisecond;
        long remaining = deadline - elapsed - (started ? 0 : SdkReserveMilliseconds);
        if (readiness != null) remaining = Math.Min(remaining, 5000 - readiness.ElapsedMilliseconds);
        if (!age.IsRunning || age.ElapsedTicks < now - latestStart || remaining <= 0)
        {
            revoked = true;
            throw new IOException("Original public build window unavailable");
        }
        return (int)remaining;
    }
    private void Send(byte[] payload)
    {
        byte[] size = new byte[4];
        BinaryPrimitives.WriteInt32BigEndian(size, payload.Length);
        Remaining();
        var stream = child.StandardInput.BaseStream;
        Await(stream.WriteAsync(size, 0, size.Length));
        Await(stream.WriteAsync(payload, 0, payload.Length));
        Await(stream.FlushAsync());
    }
    private void Await(Task task)
    {
        if (!task.Wait(Remaining())) throw new TimeoutException("Source-only transport deadline");
        task.GetAwaiter().GetResult();
        Remaining();
    }
    private byte[] Read(int count)
    {
        byte[] result = new byte[count]; int offset = 0;
        while (offset < count)
        {
            Remaining();
            Task<int> task = child.StandardOutput.BaseStream.ReadAsync(result, offset, count-offset);
            Await(task); int actual = task.GetAwaiter().GetResult();
            if (actual <= 0) throw new IOException("Truncated source frame");
            offset += actual;
        }
        return result;
    }
    public byte[] Take(byte[] expectedDigest)
    {
        if (taken || expectedDigest == null || expectedDigest.Length != 32)
            throw new InvalidOperationException("Source frame attempt refused");
        taken = true; // Consume before the first blocking read, including failed attempts.
        if (launch != null)
        {
            CheckPeer();
            if (!CryptographicOperations.FixedTimeEquals(expectedDigest, launch.Context))
                throw new IOException("Source context request changed");
            expectedDigest = launch.Context;
            Send(launch.Plan);
        }
        byte[] header = Read(60);
        if (Encoding.ASCII.GetString(header, 0, 8) != "FLTPUB01") throw new IOException("Source magic refused");
        uint size = ((uint)header[8]<<24)|((uint)header[9]<<16)|((uint)header[10]<<8)|header[11];
        if (size == 0 || size > 64*1024*1024) throw new IOException("Source length refused");
        byte[] declared = new byte[32]; Buffer.BlockCopy(header,12,declared,0,32);
        if (!CryptographicOperations.FixedTimeEquals(declared,expectedDigest)) throw new IOException("Source pin refused");
        bool nonzero = false; for (int i=44;i<60;i++) nonzero |= header[i]!=0;
        if (!nonzero) throw new IOException("Source nonce refused");
        byte[] body = Read((int)size);
        if (!CryptographicOperations.FixedTimeEquals(SHA256.HashData(body),expectedDigest)) throw new IOException("Source bytes refused");
        CheckPeer(); frameVerified=true; return body;
    }
    public void RequestBeforeSdk()
    {
        if (!frameVerified || attempted) throw new InvalidOperationException("Source permit attempt refused");
        attempted=true; CheckPeer();
        Await(child.StandardInput.BaseStream.WriteAsync(new byte[]{83},0,1));
        Await(child.StandardInput.BaseStream.FlushAsync());
        if (Read(1)[0] != 1) throw new IOException("Source permit refused");
        Remaining();
        unexpectedOutput=child.StandardOutput.BaseStream.ReadAsync(monitorByte,0,1);
    }
    // A permit is only a child response. Check the parent's remaining time
    // again after its final controller callback and before entering SDK use.
    public void BeginSdkUse()
    {
        if (started || !attempted || !IsAlive())
            throw new InvalidOperationException("SDK handoff refused");
        started = true;
    }
    // Entering the image callback is not the container start. Binding,
    // creation and inspection must leave the same reserve at dispatch.
    public void RequirePinnedSdkWindow(Stopwatch originalAge)
    {
        if (launch == null || !ReferenceEquals(age, originalAge))
            throw new InvalidOperationException("Original pinned source scope required");
        CheckPeer();
        if (started && Remaining() <= SdkReserveMilliseconds)
        {
            revoked = true;
            throw new IOException("Insufficient original SDK start window");
        }
    }
    public bool IsAlive()
    {
        try
        {
            CheckPeer();
            return frameVerified && (!attempted || (unexpectedOutput != null && !unexpectedOutput.IsCompleted));
        }
        catch (IOException) { return false; }
    }
    public void Dispose()
    {
        if (disposed) return; disposed=true;
        // This Process is only the source child; never the resource-owning worker.
        if (!SameHandle()) throw new IOException("Source process handle changed");
        try { child.StandardInput.Close(); } catch (IOException) { }
        if (!child.WaitForExit(1000)) { child.Kill(); if (!child.WaitForExit(5000)) throw new IOException("Source child exit unconfirmed"); }
        SourceExitCode = child.ExitCode;
        child.Dispose();
    }
}

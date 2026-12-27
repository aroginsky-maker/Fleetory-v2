using System.Text;
using System.Text.Json;
using Npgsql;

namespace ServerBackendProbe;

internal static partial class HistoricalProbeProcess
{
    // The pair profile uses /tmp, independently of the historical restart profile.
    private const string ExpiryPidFile = "/tmp/immudb.pid";

    internal static async Task<int> ObserveExpiryAsync()
    {
        try
        {
            RequireProbeRuntime();
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            var cancellation = timeout.Token;
            // A pipe read can remain blocked even after cancellation.
            await ObserveExpiryPairAsync(cancellation).WaitAsync(cancellation);
            return 0;
        }
        catch (Exception)
        {
            return 1;
        }
    }

    private static async Task ObserveExpiryPairAsync(CancellationToken cancellation)
    {
        var input = Console.OpenStandardInput();
        var output = Console.OpenStandardOutput();
        var before = await ReadExpiryNonceAsync(input, "before ", cancellation);
        using var packet = await ReadExpiryPacketAsync(cancellation);
        await using var connection = FreshPairControl.OpenRuntimeConnection(packet.RootElement);
        await connection.OpenAsync(cancellation);
        var pid = ReadPidFile(ExpiryPidFile);
        using var held = HoldDaemon(pid, out var birth, out var descriptor);

        var first = await ObserveExpiryServicesAsync(connection, pid, birth, descriptor, cancellation);
        await WriteExpiryReplyAsync(output, "before", before, first, pid, birth, cancellation);

        var after = await ReadExpiryNonceAsync(input, "after ", cancellation);
        if (after == before || await input.ReadAsync(new byte[1], cancellation) != 0)
            throw Refused();
        var second = await ObserveExpiryServicesAsync(connection, pid, birth, descriptor, cancellation);
        if (second != first)
            throw Refused();
        await WriteExpiryReplyAsync(output, "after", after, second, pid, birth, cancellation);
    }

    private static async Task<JsonDocument> ReadExpiryPacketAsync(CancellationToken cancellation)
    {
        const string directory = "/run/fleetory-native";
        const string path = directory + "/expiry.json";
        RequirePrivatePath(directory, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute, FileAttributes.Directory);
        RequirePrivatePath(path, UnixFileMode.UserRead | UnixFileMode.UserWrite, 0);
        await using var file = File.OpenRead(path);
        var bytes = new byte[257];
        var count = await file.ReadAtLeastAsync(bytes, bytes.Length, false, cancellation);
        if (count == bytes.Length)
            throw Refused();

        var packet = JsonDocument.Parse(bytes.AsMemory(0, count));
        if (packet.RootElement.ValueKind != JsonValueKind.Object ||
            packet.RootElement.EnumerateObject().Count() != 1 || !packet.RootElement.TryGetProperty("database", out _))
        {
            packet.Dispose();
            throw Refused();
        }
        return packet;
    }

    private static async Task<string> ReadExpiryNonceAsync(Stream input, string prefix, CancellationToken cancellation)
    {
        var line = new byte[prefix.Length + 32 + 1];
        await input.ReadExactlyAsync(line, cancellation);
        if (line[^1] != '\n' || !line.AsSpan(0, prefix.Length).SequenceEqual(Encoding.ASCII.GetBytes(prefix)))
            throw Refused();
        var nonce = Encoding.ASCII.GetString(line, prefix.Length, 32);
        if (nonce.Any(character => !char.IsAsciiHexDigitLower(character)))
            throw Refused();
        return nonce;
    }

    private static async Task<(int BackendPid, long PostmasterUs)> ObserveExpiryServicesAsync(
        NpgsqlConnection connection, int pid, ulong birth, int descriptor, CancellationToken cancellation)
    {
        await using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT pg_backend_pid(), (extract(epoch from pg_postmaster_start_time()) * 1000000)::bigint,
                   current_database(), current_user, session_user, ssl, version
            FROM pg_stat_ssl WHERE pid = pg_backend_pid()
            """;
        await using var rows = await command.ExecuteReaderAsync(cancellation);
        if (!await rows.ReadAsync(cancellation) || rows.GetString(2) != "fleetory" ||
            rows.GetString(3) != "fleetory_server" || rows.GetString(4) != "fleetory_server" ||
            !rows.GetBoolean(5) || rows.GetString(6) is not ("TLSv1.2" or "TLSv1.3"))
            throw Refused();
        var backend = rows.GetInt32(0);
        var started = rows.GetInt64(1);
        if (backend <= 1 || started <= 0 || await rows.ReadAsync(cancellation))
            throw Refused();

        RequireExpiryDaemon(pid, birth, descriptor);
        await AuditFixtureControl.ExecuteAsync("audit-health", cancellation);
        RequireExpiryDaemon(pid, birth, descriptor);
        return (backend, started);
    }

    private static void RequireExpiryDaemon(int pid, ulong birth, int descriptor)
    {
        if (ReadPidFile(ExpiryPidFile) != pid || ObserveBirth(pid, DaemonPath) != birth || HasExited(descriptor, 0))
            throw Refused();
    }

    private static async Task WriteExpiryReplyAsync(Stream output, string phase, string nonce,
        (int BackendPid, long PostmasterUs) database, int pid, ulong birth, CancellationToken cancellation)
    {
        var reply = FormattableString.Invariant($"live {phase} {nonce} {database.BackendPid} {database.PostmasterUs} {pid} {birth}\n");
        await output.WriteAsync(Encoding.ASCII.GetBytes(reply), cancellation);
        await output.FlushAsync(cancellation);
    }
}

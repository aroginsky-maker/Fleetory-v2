using Fleetory.Core.Contracts;
using Microsoft.Data.Sqlite;

namespace Fleetory.Agent.Security;

/// <summary>Agent-local, durable, atomic command and nonce consumption.</summary>
public sealed class SqliteCommandReplayStore : ICommandReplayStore
{
    private readonly string _databasePath;
    private readonly string _directory;
    private readonly string _connectionString;

    public SqliteCommandReplayStore(string databasePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(databasePath);
        if (!Path.IsPathFullyQualified(databasePath) || !Directory.Exists(Path.GetDirectoryName(databasePath)))
        {
            throw new ArgumentException("Replay database requires an absolute path in an existing directory.", nameof(databasePath));
        }

        _databasePath = Path.GetFullPath(databasePath);
        _directory = Path.GetDirectoryName(_databasePath)!;
        ValidateDirectory();
        ValidateExistingFiles(_databasePath, ValidatePermissions, initializing: true);

        var settings = new SqliteConnectionStringBuilder
        {
            DataSource = _databasePath,
            Mode = SqliteOpenMode.ReadWrite,
            Pooling = false,
            DefaultTimeout = 10
        };
        // Consumption must never recreate a database lost after admission.
        _connectionString = settings.ToString();
        settings.Mode = SqliteOpenMode.ReadWriteCreate;
        using var connection = OpenConnection(settings.ToString());
        using var command = connection.CreateCommand();
        command.CommandText = """
            CREATE TABLE IF NOT EXISTS consumed_commands (
                device_id TEXT NOT NULL,
                command_id TEXT NOT NULL,
                nonce TEXT NOT NULL,
                expires_at_utc_ticks INTEGER NOT NULL,
                PRIMARY KEY (device_id, command_id),
                UNIQUE (device_id, nonce)
            );
            """;
        command.ExecuteNonQuery();
        ValidateExistingFiles(_databasePath, ValidatePermissions);
    }

    public async ValueTask<bool> TryConsumeAsync(
        DeviceId targetDeviceId,
        Guid commandId,
        string nonce,
        DateTimeOffset expiresAt,
        CancellationToken cancellationToken = default)
    {
        if (targetDeviceId.Value == Guid.Empty || commandId == Guid.Empty ||
            string.IsNullOrWhiteSpace(nonce) || nonce.Length > 128)
        {
            throw new ArgumentException("Replay identity is invalid.");
        }

        ValidateDirectory();
        ValidateExistingFiles(_databasePath, ValidatePermissions);

        await using var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync(cancellationToken);
        ConfigureDurability(connection);

        await using var transaction = await connection.BeginTransactionAsync(cancellationToken);
        // Keep schema checks and insertion under the same non-deferred writer transaction.
        await EnsureReplayTableHasNoTriggersAsync(connection, (SqliteTransaction)transaction, cancellationToken);
        await using var command = connection.CreateCommand();
        command.Transaction = (SqliteTransaction)transaction;
        command.CommandText = """
            INSERT OR ABORT INTO main.consumed_commands
                (device_id, command_id, nonce, expires_at_utc_ticks)
            VALUES ($deviceId, $commandId, $nonce, $expiresAt)
            ON CONFLICT(device_id, command_id) DO NOTHING
            ON CONFLICT(device_id, nonce) DO NOTHING;
            """;
        command.Parameters.AddWithValue("$deviceId", targetDeviceId.Value.ToString("N"));
        command.Parameters.AddWithValue("$commandId", commandId.ToString("N"));
        command.Parameters.AddWithValue("$nonce", nonce);
        command.Parameters.AddWithValue("$expiresAt", expiresAt.UtcTicks);
        var inserted = await command.ExecuteNonQueryAsync(cancellationToken);
        await transaction.CommitAsync(cancellationToken);
        return inserted == 1;
    }

    private static async Task EnsureReplayTableHasNoTriggersAsync(
        SqliteConnection connection, SqliteTransaction transaction, CancellationToken cancellationToken)
    {
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = """
            SELECT EXISTS (
                SELECT 1 FROM main.sqlite_schema
                WHERE type = 'trigger' AND tbl_name = 'consumed_commands' COLLATE NOCASE
            );
            """;
        if (await command.ExecuteScalarAsync(cancellationToken) is not 0L)
        {
            throw new InvalidOperationException("Replay storage does not support triggers on consumed_commands.");
        }
    }

    private void ValidateDirectory()
    {
        if ((File.GetAttributes(_directory) & FileAttributes.ReparsePoint) != 0)
        {
            throw new InvalidOperationException("Replay storage must not use a symbolic link.");
        }

        if (OperatingSystem.IsWindows())
        {
            WindowsAgentStorageAcl.ValidateDirectory(_directory, "Replay storage directory");
        }
        else
        {
            const UnixFileMode unsafeBits = UnixFileMode.GroupRead | UnixFileMode.GroupWrite |
                UnixFileMode.GroupExecute | UnixFileMode.OtherRead | UnixFileMode.OtherWrite |
                UnixFileMode.OtherExecute;
            if ((File.GetUnixFileMode(_directory) & unsafeBits) != 0)
            {
                throw new InvalidOperationException("Replay storage directory permissions are too broad.");
            }
        }
    }

    private static SqliteConnection OpenConnection(string connectionString)
    {
        var connection = new SqliteConnection(connectionString);
        try
        {
            connection.Open();
            ConfigureDurability(connection);
            return connection;
        }
        catch
        {
            connection.Dispose();
            throw;
        }
    }

    internal static void ValidateExistingFiles(
        string databasePath, Action<string> validatePermissions, bool initializing = false)
    {
        if (CheckFileType(databasePath, allowMissing: initializing))
        {
            validatePermissions(databasePath);
        }

        ValidateSidecar(databasePath + "-wal", validatePermissions);
        ValidateSidecar(databasePath + "-shm", validatePermissions);
    }

    private static bool CheckFileType(string path, bool allowMissing)
    {
        FileAttributes attributes;
        try
        {
            // File.Exists also returns false for access errors.
            attributes = File.GetAttributes(path);
        }
        catch (FileNotFoundException) when (allowMissing)
        {
            return false;
        }

        if ((attributes & (FileAttributes.ReparsePoint | FileAttributes.Directory)) != 0)
        {
            throw new InvalidOperationException("Replay storage requires a regular file without symbolic links.");
        }

        return true;
    }

    private static void ValidateSidecar(string path, Action<string> validatePermissions)
    {
        const int maxRetries = 3;
        for (var attempt = 0; ; attempt++)
        {
            try
            {
                if (CheckFileType(path, allowMissing: true))
                {
                    validatePermissions(path);
                }

                return;
            }
            catch (Exception error) when (attempt < maxRetries &&
                (error is FileNotFoundException ||
                 (OperatingSystem.IsWindows() && error is UnauthorizedAccessException)))
            {
                // SQLite can close its last connection between the two checks.
                // Recheck the whole path. A denied ACL never establishes absence.
                Thread.Sleep(1 << attempt);
            }
        }
    }

    private static void ValidatePermissions(string path)
    {
        if (OperatingSystem.IsWindows())
        {
            WindowsAgentStorageAcl.ValidateFile(path, "Replay storage file");
        }
        else if ((File.GetUnixFileMode(path) & (UnixFileMode.GroupWrite | UnixFileMode.OtherWrite)) != 0)
        {
            throw new InvalidOperationException("Replay storage file permissions are too broad.");
        }
    }

    private static void ConfigureDurability(SqliteConnection connection)
    {
        using var command = connection.CreateCommand();
        command.CommandText = "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;";
        command.ExecuteNonQuery();
    }
}

using Fleetory.Agent.Security;
using Fleetory.AgentTestSupport;
using Fleetory.Core.Contracts;
using Microsoft.Data.Sqlite;
using System.Runtime.Versioning;

namespace Fleetory.Core.Tests;

public sealed class AgentReplayFilePermissionTests
{
    [Theory]
    [InlineData("-wal", false)]
    [InlineData("-wal", true)]
    [InlineData("-shm", false)]
    [InlineData("-shm", true)]
    public void Windows_sidecar_retries_only_three_times(string suffix, bool persistent)
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        WithSidecar(suffix, (database, sidecar) =>
        {
            var calls = 0;
            void Validate(string path)
            {
                if (path == sidecar && (++calls <= 3 || persistent))
                {
                    throw new UnauthorizedAccessException();
                }
            }

            if (persistent)
            {
                Assert.Throws<UnauthorizedAccessException>(() =>
                    SqliteCommandReplayStore.ValidateExistingFiles(database, Validate));
            }
            else
            {
                SqliteCommandReplayStore.ValidateExistingFiles(database, Validate);
            }
            Assert.Equal(4, calls);
        });
    }

    [Theory]
    [InlineData("-wal")]
    [InlineData("-shm")]
    public void Windows_sidecar_disappearing_during_acl_read_is_skipped(string suffix)
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        WithSidecar(suffix, (database, sidecar) =>
        {
            var calls = 0;
            SqliteCommandReplayStore.ValidateExistingFiles(database, path =>
            {
                if (path == sidecar)
                {
                    calls++;
                    File.Delete(path);
                    throw new UnauthorizedAccessException();
                }
            });
            Assert.Equal(1, calls);
            Assert.False(File.Exists(sidecar));
        });
    }

    [Theory]
    [InlineData("-wal")]
    [InlineData("-shm")]
    public void Windows_replacement_sidecar_must_pass_acl_validation(string suffix)
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        WithSidecar(suffix, ValidateReplacement);
    }

    [Theory]
    [InlineData("-wal")]
    [InlineData("-shm")]
    public void Recheck_sidecar_type_after_file_disappears_during_permission_check(string suffix)
    {
        WithSidecar(suffix, (database, sidecar) =>
        {
            var calls = 0;
            Assert.Throws<InvalidOperationException>(() =>
                SqliteCommandReplayStore.ValidateExistingFiles(database, path =>
                {
                    if (path == sidecar)
                    {
                        calls++;
                        File.Delete(path);
                        Directory.CreateDirectory(path);
                        throw new FileNotFoundException();
                    }
                }));
            Assert.Equal(1, calls);
        });
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Main_database_failure_is_never_retried(bool disappears)
    {
        var directory = AgentStorageTestDirectory.Create();
        try
        {
            var database = Path.Combine(directory, "replay.db");
            File.WriteAllBytes(database, []);
            var calls = 0;
            void Validate(string path)
            {
                Assert.Equal(database, path);
                calls++;
                if (disappears)
                {
                    File.Delete(path);
                    throw new FileNotFoundException();
                }
                throw new UnauthorizedAccessException();
            }

            if (disappears)
            {
                Assert.Throws<FileNotFoundException>(() =>
                    SqliteCommandReplayStore.ValidateExistingFiles(database, Validate));
            }
            else
            {
                Assert.Throws<UnauthorizedAccessException>(() =>
                    SqliteCommandReplayStore.ValidateExistingFiles(database, Validate));
            }
            Assert.Equal(1, calls);
            Assert.Equal(!disappears, File.Exists(database));
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    [Fact]
    public async Task Missing_main_database_blocks_consumption_without_recreating_history()
    {
        var directory = AgentStorageTestDirectory.Create();
        try
        {
            var database = Path.Combine(directory, "replay.db");
            var backup = Path.Combine(directory, "backup.db");
            var store = new SqliteCommandReplayStore(database);
            var device = new DeviceId(Guid.NewGuid());
            var command = Guid.NewGuid();
            var expiry = DateTimeOffset.UtcNow.AddMinutes(1);
            const string nonce = "retained-nonce-123";
            Assert.True(await store.TryConsumeAsync(device, command, nonce, expiry));
            File.Copy(database, backup);
            File.Delete(database);

            await Assert.ThrowsAsync<FileNotFoundException>(async () =>
                await store.TryConsumeAsync(device, command, nonce, expiry));
            Assert.False(File.Exists(database));
            var retained = new SqliteCommandReplayStore(backup);
            Assert.False(await retained.TryConsumeAsync(device, command, nonce, expiry));
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    private static void WithSidecar(string suffix, Action<string, string> inspect)
    {
        var directory = AgentStorageTestDirectory.Create();
        try
        {
            var database = Path.Combine(directory, "replay.db");
            File.WriteAllBytes(database, []);
            File.WriteAllBytes(database + suffix, []);
            inspect(database, database + suffix);
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    [SupportedOSPlatform("windows")]
    private static void ValidateReplacement(string database, string sidecar)
    {
        var replacement = sidecar + ".new";
        File.WriteAllBytes(replacement, []);
        WindowsAgentAclTestHelper.GrantEveryoneWrite(replacement, directory: false);
        var calls = 0;
        Assert.Throws<InvalidOperationException>(() =>
            SqliteCommandReplayStore.ValidateExistingFiles(database, path =>
            {
                if (path == sidecar && ++calls == 1)
                {
                    File.Move(replacement, sidecar, overwrite: true);
                    throw new UnauthorizedAccessException();
                }
                WindowsAgentStorageAcl.ValidateFile(path, "Replay storage file");
            }));
        Assert.Equal(2, calls);
    }

    [Theory]
    [InlineData("", UnixFileMode.GroupWrite)]
    [InlineData("", UnixFileMode.OtherWrite)]
    [InlineData("-wal", UnixFileMode.GroupWrite)]
    [InlineData("-wal", UnixFileMode.OtherWrite)]
    [InlineData("-shm", UnixFileMode.GroupWrite)]
    [InlineData("-shm", UnixFileMode.OtherWrite)]
    public async Task Unix_writable_replay_files_are_refused_without_changing_history(
        string suffix, UnixFileMode exposedWrite)
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        var directory = AgentStorageTestDirectory.Create();
        try
        {
            var path = Path.Combine(directory, "replay.db");
            var device = new DeviceId(Guid.NewGuid());
            var retainedId = Guid.NewGuid();
            var attemptedId = Guid.NewGuid();
            var expires = DateTimeOffset.UtcNow.AddMinutes(1);
            var store = new SqliteCommandReplayStore(path);

            // A real open connection retains SQLite's WAL and shared-memory files.
            await using var keeper = new SqliteConnection(
                new SqliteConnectionStringBuilder { DataSource = path, Pooling = false }.ToString());
            await keeper.OpenAsync();
            await using var read = keeper.CreateCommand();
            read.CommandText = "SELECT count(*) FROM consumed_commands;";
            Assert.Equal(0L, await read.ExecuteScalarAsync());
            Assert.True(await store.TryConsumeAsync(device, retainedId, "retained-nonce-123", expires));

            var file = path + suffix;
            Assert.True(File.Exists(file));
            var originalMode = File.GetUnixFileMode(file);
            var unsafeMode = originalMode | exposedWrite;
            File.SetUnixFileMode(file, unsafeMode);
            var before = new[] { path, path + "-wal", path + "-shm" }
                .Select(File.ReadAllBytes).ToArray();

            Assert.Throws<InvalidOperationException>(() => new SqliteCommandReplayStore(path));
            await Assert.ThrowsAsync<InvalidOperationException>(async () =>
                await store.TryConsumeAsync(device, attemptedId, "attempted-nonce-123", expires));
            Assert.Equal(unsafeMode, File.GetUnixFileMode(file));
            var after = new[] { path, path + "-wal", path + "-shm" }
                .Select(File.ReadAllBytes).ToArray();
            for (var i = 0; i < before.Length; i++)
            {
                Assert.Equal(before[i], after[i]);
            }

            File.SetUnixFileMode(file, originalMode);
            var restarted = new SqliteCommandReplayStore(path);
            Assert.False(await restarted.TryConsumeAsync(device, retainedId, "other-nonce-123456", expires));
            Assert.False(await restarted.TryConsumeAsync(device, Guid.NewGuid(), "retained-nonce-123", expires));
            Assert.True(await restarted.TryConsumeAsync(device, attemptedId, "attempted-nonce-123", expires));
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }
}

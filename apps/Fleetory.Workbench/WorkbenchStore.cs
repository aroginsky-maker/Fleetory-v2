using System.Globalization;
using System.Text;
using Microsoft.Data.Sqlite;

namespace Fleetory.Workbench;

internal sealed record DeviceInput(string Name, string Site, string Status, string Notes, long Version);
internal sealed record MachineSnapshot(string Os, string Architecture, int Processors, long MemoryMb);
internal sealed record Device(Guid Id, string Name, string Site, string Status, string Notes,
    long Version, bool IsLocal, MachineSnapshot? Inventory, DateTimeOffset? CollectedAt, DateTimeOffset UpdatedAt);
internal sealed record Activity(Guid DeviceId, string Name, string Action, DateTimeOffset At);
internal sealed record Snapshot(Device[] Devices, Activity[] Events);

internal sealed record Registration(Device[] Devices, Activity[] Events, bool RegisteredNow);

internal sealed partial class WorkbenchStore
{
    // Versions are read and returned by JavaScript numbers.
    private const long MaxVersion = (1L << 53) - 1;
    private const string Created = "Устройство добавлено";
    private const string Registered = "Компьютер зарегистрирован";
    private const string Collected = "Данные компьютера обновлены";
    private const string Edited = "Карточка обновлена";
    private readonly string connectionString;

    public WorkbenchStore(string dbPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(dbPath);
        var path = Path.GetFullPath(dbPath);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = path,
            Pooling = false
        }.ToString();
        using var connection = Open();
        using var transaction = connection.BeginTransaction();
        using var command = Command(transaction, """
            CREATE TABLE IF NOT EXISTS devices (
                id TEXT PRIMARY KEY NOT NULL,
                name TEXT NOT NULL,
                site TEXT NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('active','maintenance','retired')),
                notes TEXT NOT NULL,
                version INTEGER NOT NULL,
                local INTEGER NOT NULL CHECK(local IN (0,1)),
                os TEXT,
                architecture TEXT,
                processors INTEGER,
                memory_mb INTEGER,
                collected_at TEXT,
                updated_at TEXT NOT NULL
            );
            CREATE UNIQUE INDEX IF NOT EXISTS singleton_local ON devices(local) WHERE local = 1;
            CREATE TABLE IF NOT EXISTS events (
                sequence INTEGER PRIMARY KEY,
                device_id TEXT NOT NULL,
                name TEXT NOT NULL,
                action TEXT NOT NULL,
                happened_at TEXT NOT NULL
            );
            """);
        command.ExecuteNonQuery();
        transaction.Commit();
    }

    public Snapshot Read()
    {
        using var connection = Open();
        using var transaction = connection.BeginTransaction(deferred: true);
        var snapshot = Load(transaction);
        transaction.Commit();
        return snapshot;
    }

    public Snapshot Create(DeviceInput input)
    {
        input = Validate(input);
        if (input.Version != 0)
            throw new ArgumentException("У новой карточки версия должна быть равна нулю.");
        return Write((_, now) =>
            (new Device(Guid.NewGuid(), input.Name, input.Site, input.Status, input.Notes,
                1, false, null, null, now), Created));
    }

    public Snapshot Update(Guid id, DeviceInput input)
    {
        input = Validate(input);
        return Write((devices, now) =>
        {
            var current = Find(devices, id, input.Version);
            return (current with
            {
                Name = input.Name,
                Site = input.Site,
                Status = input.Status,
                Notes = input.Notes,
                UpdatedAt = now,
                Version = checked(current.Version + 1)
            }, Change(current.Status, input.Status));
        });
    }

    private static string Change(string previous, string current) =>
        previous == current ? Edited : $"{Title(previous)} → {Title(current)}";

    private static string Title(string status) => status switch
    {
        "active" => "В работе",
        "maintenance" => "На обслуживании",
        "retired" => "Списано",
        _ => throw new InvalidDataException()
    };

    public Snapshot Collect(Guid id, long version, MachineSnapshot machine)
    {
        machine = Validate(machine);
        return Write((devices, now) =>
        {
            var current = Find(devices, id, version);
            if (!current.IsLocal)
                throw new InvalidOperationException("Сбор данных доступен только для этого компьютера.");
            return (WithInventory(current, machine, now), Collected);
        });
    }

    public Registration RegisterLocal(MachineSnapshot machine)
    {
        machine = Validate(machine);
        var added = false;
        var snapshot = Write((devices, now) =>
        {
            var local = devices.SingleOrDefault(device => device.IsLocal);
            if (local is not null)
                return null;
            added = true;
            var localName = "Этот компьютер";
            var names = devices.Select(device => device.Name).ToHashSet(StringComparer.OrdinalIgnoreCase);
            for (var index = 2; names.Contains(localName); index++)
                localName = $"Этот компьютер ({index})";
            return (new Device(Guid.NewGuid(), localName, "Локально", "active", "",
                1, true, machine, now, now), Registered);
        });
        return new Registration(snapshot.Devices, snapshot.Events, added);
    }

    private static Device WithInventory(Device current, MachineSnapshot machine, DateTimeOffset now) =>
        current with
        {
            Inventory = machine,
            CollectedAt = now,
            UpdatedAt = now,
            Version = checked(current.Version + 1)
        };

    private static Device Find(Device[] devices, Guid id, long version)
    {
        var current = devices.SingleOrDefault(device => device.Id == id)
            ?? throw new KeyNotFoundException("Устройство не найдено.");
        if (version != current.Version)
            throw new InvalidOperationException("Карточка уже изменилась. Обновите страницу и повторите действие.");
        if (current.Version >= MaxVersion)
            throw new InvalidOperationException("Достигнут предел версий карточки.");
        return current;
    }

    private static DeviceInput Validate(DeviceInput input)
    {
        ArgumentNullException.ThrowIfNull(input);
        var status = Clean(input.Status, 11, "Статус");
        if (!Statuses.Contains(status))
            throw new ArgumentException("Выберите допустимый статус устройства.");
        return input with
        {
            Name = Clean(input.Name, 80, "Название"),
            Site = Clean(input.Site, 80, "Площадка"),
            Status = status,
            Notes = Clean(input.Notes, 1000, "Заметки", notes: true)
        };
    }

    private static MachineSnapshot Validate(MachineSnapshot machine)
    {
        ArgumentNullException.ThrowIfNull(machine);
        if (machine.Processors < 1 || machine.MemoryMb < 0)
            throw new ArgumentException("Проверьте число процессоров и объём памяти.");
        return machine with
        {
            Os = Clean(machine.Os, 512, "Операционная система"),
            Architecture = Clean(machine.Architecture, 80, "Архитектура")
        };
    }

    private static string Clean(string value, int limit, string field, bool notes = false)
    {
        if (value is null || value.Any(character => char.IsControl(character)
            && !(notes && character is '\r' or '\n')))
            throw new ArgumentException($"Проверьте поле «{field}». Удалите управляющие символы.");
        try
        {
            value = value.Trim().Normalize(NormalizationForm.FormC);
        }
        catch (ArgumentException)
        {
            throw new ArgumentException($"Проверьте символы в поле «{field}».");
        }
        if (!notes && value.Length == 0)
            throw new ArgumentException($"Заполните поле «{field}».");
        if (value.Length > limit)
            throw new ArgumentException($"Поле «{field}» допускает до {limit} символов.");
        return value;
    }

    private Snapshot Write(Func<Device[], DateTimeOffset, (Device Device, string Action)?> change)
    {
        using var connection = Open();
        // Acquire the write lock before checking versions, names and local registration.
        using var transaction = connection.BeginTransaction(deferred: false);
        var devices = ReadDevices(transaction);
        var now = DateTimeOffset.UtcNow;
        if (change(devices, now) is not { } changed)
        {
            var unchanged = Load(transaction);
            transaction.Commit();
            return unchanged;
        }
        var (device, action) = changed;
        if (devices.Any(other => other.Id != device.Id &&
            StringComparer.OrdinalIgnoreCase.Equals(other.Name, device.Name)))
            throw new InvalidOperationException("Устройство с таким названием уже существует.");

        StoreDevice(transaction, device);
        StoreEvent(transaction, new Activity(device.Id, device.Name, action, now));
        using var prune = Command(transaction, """
            DELETE FROM events WHERE sequence IN (
                SELECT sequence FROM events ORDER BY sequence DESC LIMIT -1 OFFSET 200
            );
            """);
        prune.ExecuteNonQuery();
        var snapshot = Load(transaction);
        transaction.Commit();
        return snapshot;
    }

    private static void StoreDevice(SqliteTransaction transaction, Device device)
    {
        using var command = Command(transaction, """
            INSERT INTO devices(id,name,site,status,notes,version,local,os,architecture,
                processors,memory_mb,collected_at,updated_at)
            VALUES ($id,$name,$site,$status,$notes,$version,$local,$os,$architecture,
                $processors,$memory,$collected,$now)
            ON CONFLICT(id) DO UPDATE SET name=excluded.name, site=excluded.site,
                status=excluded.status, notes=excluded.notes, version=excluded.version,
                os=excluded.os, architecture=excluded.architecture, processors=excluded.processors,
                memory_mb=excluded.memory_mb, collected_at=excluded.collected_at, updated_at=excluded.updated_at;
            """);
        var parameters = command.Parameters;
        parameters.AddWithValue("$id", device.Id.ToString("D"));
        parameters.AddWithValue("$name", device.Name);
        parameters.AddWithValue("$site", device.Site);
        parameters.AddWithValue("$status", device.Status);
        parameters.AddWithValue("$notes", device.Notes);
        parameters.AddWithValue("$version", device.Version);
        parameters.AddWithValue("$local", device.IsLocal);
        parameters.AddWithValue("$os", (object?)device.Inventory?.Os ?? DBNull.Value);
        parameters.AddWithValue("$architecture", (object?)device.Inventory?.Architecture ?? DBNull.Value);
        parameters.AddWithValue("$processors", (object?)device.Inventory?.Processors ?? DBNull.Value);
        parameters.AddWithValue("$memory", (object?)device.Inventory?.MemoryMb ?? DBNull.Value);
        parameters.AddWithValue("$collected", (object?)device.CollectedAt?.ToString("O") ?? DBNull.Value);
        parameters.AddWithValue("$now", device.UpdatedAt.ToString("O"));
        command.ExecuteNonQuery();
    }

    private static void StoreEvent(SqliteTransaction transaction, Activity activity)
    {
        using var command = Command(transaction, """
            INSERT INTO events(device_id,name,action,happened_at) VALUES ($id,$name,$action,$now);
            """);
        command.Parameters.AddWithValue("$id", activity.DeviceId.ToString("D"));
        command.Parameters.AddWithValue("$name", activity.Name);
        command.Parameters.AddWithValue("$action", activity.Action);
        command.Parameters.AddWithValue("$now", activity.At.ToString("O"));
        command.ExecuteNonQuery();
    }

    private static Device[] ReadDevices(SqliteTransaction transaction)
    {
        using var command = Command(transaction, """
            SELECT id,name,site,status,notes,version,local,os,architecture,processors,
                memory_mb,collected_at,updated_at FROM devices ORDER BY updated_at DESC,id
            """);
        using var reader = command.ExecuteReader();
        var devices = new List<Device>();
        while (reader.Read())
        {
            var inventory = reader.IsDBNull(7) ? null : new MachineSnapshot(
                reader.GetString(7), reader.GetString(8), reader.GetInt32(9), reader.GetInt64(10));
            devices.Add(new Device(Guid.Parse(reader.GetString(0)), reader.GetString(1),
                reader.GetString(2), reader.GetString(3), reader.GetString(4), reader.GetInt64(5),
                reader.GetBoolean(6), inventory, reader.IsDBNull(11) ? null : Timestamp(reader, 11),
                Timestamp(reader, 12)));
        }
        return devices.ToArray();
    }

    private static Snapshot Load(SqliteTransaction transaction)
    {
        var devices = ReadDevices(transaction);
        using var command = Command(transaction, """
            SELECT device_id,name,action,happened_at FROM events ORDER BY sequence DESC LIMIT 200
            """);
        using var reader = command.ExecuteReader();
        var events = new List<Activity>();
        while (reader.Read())
            events.Add(new Activity(Guid.Parse(reader.GetString(0)), reader.GetString(1),
                reader.GetString(2), Timestamp(reader, 3)));
        return new Snapshot(devices, events.ToArray());
    }

    private static DateTimeOffset Timestamp(SqliteDataReader reader, int index) =>
        DateTimeOffset.ParseExact(reader.GetString(index), "O", CultureInfo.InvariantCulture);

    private SqliteConnection Open()
    {
        var connection = new SqliteConnection(connectionString);
        connection.Open();
        return connection;
    }

    private static SqliteCommand Command(SqliteTransaction transaction, string sql) =>
        new(sql, transaction.Connection, transaction);
}

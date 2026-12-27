using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Http;

namespace Fleetory.Workbench;

// The digest covers the original UTF-8 payload. This local file is neither signed nor encrypted.
internal sealed record WorkbenchBackup(string Format, string Sha256, string Payload)
{
    internal const int MaxRequestSize = 6 * 1024 * 1024;
    private const int MaxPayloadSize = 4 * 1024 * 1024;
    private const string CurrentFormat = "fleetory.workbench/1";
    private static readonly JsonSerializerOptions Options = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        RespectRequiredConstructorParameters = true,
        RespectNullableAnnotations = true,
        AllowDuplicateProperties = false,
        MaxDepth = 8
    };

    internal static WorkbenchBackup From(Snapshot data)
    {
        if (data.Devices.Length == 0)
            throw new InvalidOperationException("Реестр пуст. Сначала добавьте устройство.");
        WorkbenchStore.ValidateSnapshot(data);
        var bytes = JsonSerializer.SerializeToUtf8Bytes(data, Options);
        if (bytes.Length > MaxPayloadSize)
            throw new InvalidOperationException("Реестр больше 4 МиБ. Закройте приложение и скопируйте папку базы по инструкции.");
        return new(CurrentFormat, Digest(bytes), Convert.ToBase64String(bytes));
    }

    internal static async Task<Snapshot> ReadAsync(HttpContext context)
    {
        try
        {
            var file = await JsonSerializer.DeserializeAsync<WorkbenchBackup>(
                context.Request.Body, Options, context.RequestAborted);
            if (file is null || file.Format != CurrentFormat || file.Sha256.Length != 64)
                throw InvalidCopy();
            var bytes = Convert.FromBase64String(file.Payload);
            if (bytes.Length > MaxPayloadSize || file.Sha256 != Digest(bytes) ||
                Convert.ToBase64String(bytes) != file.Payload)
                throw InvalidCopy();
            var data = JsonSerializer.Deserialize<Snapshot>(bytes, Options) ?? throw InvalidCopy();
            WorkbenchStore.ValidateSnapshot(data);
            return data;
        }
        catch (Exception error) when (error is JsonException or FormatException)
        {
            throw InvalidCopy();
        }
    }

    private static string Digest(byte[] data) => Convert.ToHexStringLower(SHA256.HashData(data));

    internal static ArgumentException InvalidCopy() =>
        new("Проверьте файл. Формат, контрольная сумма или данные резервной копии некорректны.");
}

internal sealed partial class WorkbenchStore
{
    public Snapshot Restore(Snapshot copy)
    {
        using var connection = Open();
        // Reserve the writer before checking the target so two tabs cannot both restore.
        using var transaction = connection.BeginTransaction(deferred: false);
        using var count = Command(transaction, "SELECT EXISTS(SELECT 1 FROM devices) OR EXISTS(SELECT 1 FROM events)");
        if (count.ExecuteScalar() is not 0L)
            throw new InvalidOperationException("В реестре уже есть данные. Восстановление возможно только в пустой реестр.");

        foreach (var device in copy.Devices)
            StoreDevice(transaction, device);
        foreach (var activity in copy.Events.Reverse())
            StoreEvent(transaction, activity);
        var restored = Load(transaction);
        if (!restored.Devices.SequenceEqual(copy.Devices) || !restored.Events.SequenceEqual(copy.Events))
            throw WorkbenchBackup.InvalidCopy();
        transaction.Commit();
        return restored;
    }

    internal static void ValidateSnapshot(Snapshot copy)
    {
        if (copy.Devices.Length == 0 || copy.Events.Length is < 1 or > 200)
            throw WorkbenchBackup.InvalidCopy();
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var devices = new Dictionary<Guid, Device>();
        var total = 0L;
        var local = false;
        foreach (var item in copy.Devices)
        {
            if (item is null || item.Id == Guid.Empty || !devices.TryAdd(item.Id, item) ||
                !names.Add(item.Name) || (local && item.IsLocal))
                throw WorkbenchBackup.InvalidCopy();
            ValidateDevice(item);
            local |= item.IsLocal;
            total = Math.Min(200, total + item.Version);
        }
        if (copy.Events.Length != total)
            throw WorkbenchBackup.InvalidCopy();

        var ordered = copy.Devices.OrderByDescending(device => device.UpdatedAt)
            .ThenBy(device => device.Id.ToString("D"), StringComparer.Ordinal);
        if (!copy.Devices.SequenceEqual(ordered))
            throw WorkbenchBackup.InvalidCopy();
        ValidateHistory(copy.Events, devices);
    }

    private static void ValidateDevice(Device item)
    {
        var input = new DeviceInput(item.Name, item.Site, item.Status, item.Notes, item.Version);
        if (input != Validate(input) || item.Version is < 1 or > MaxVersion ||
            item.UpdatedAt == default || item.UpdatedAt.Offset != TimeSpan.Zero ||
            (item.Inventory is not null) != item.IsLocal || item.CollectedAt.HasValue != item.IsLocal)
            throw WorkbenchBackup.InvalidCopy();
        if (item.Inventory is { } machine && (Validate(machine) != machine ||
            item.CollectedAt == DateTimeOffset.MinValue || item.CollectedAt?.Offset != TimeSpan.Zero))
            throw WorkbenchBackup.InvalidCopy();
    }

    private static readonly string[] Statuses = ["active", "maintenance", "retired"];
    private static readonly HashSet<string> Changes =
        (from before in Statuses from after in Statuses select Change(before, after)).ToHashSet();

    private static bool ValidAction(Device device, int index, string action)
    {
        if (index == device.Version - 1)
            return action == (device.IsLocal ? Registered : Created);
        return Changes.Contains(action) || (device.IsLocal && action == Collected);
    }

    private static void ValidateHistory(Activity[] events, Dictionary<Guid, Device> devices)
    {
        var counts = new Dictionary<Guid, int>();
        foreach (var activity in events)
        {
            if (activity is null || !devices.TryGetValue(activity.DeviceId, out var item) ||
                activity.At == default || activity.At.Offset != TimeSpan.Zero ||
                Clean(activity.Name, 80, "Имя в истории") != activity.Name)
                throw WorkbenchBackup.InvalidCopy();
            var index = counts.GetValueOrDefault(item.Id);
            if (index >= item.Version || !ValidAction(item, index, activity.Action) || (index == 0 &&
                (activity.Name != item.Name || activity.At != item.UpdatedAt)))
                throw WorkbenchBackup.InvalidCopy();
            counts[item.Id] = index + 1;
        }
    }
}

using System.Diagnostics;
using System.Net;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Fleetory.Server;
using Fleetory.Workbench;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.Hosting;

var check = args is ["--check", _];
if (args.Length != 0 && !check)
    return 64;

// No host, URL, credentials, gateway or deployment settings are inherited by this process.
foreach (string key in Environment.GetEnvironmentVariables().Keys)
{
    if (key.Contains("__", StringComparison.Ordinal) || key.Contains(':') ||
        new[] { "DOTNET_", "ASPNETCORE_", "FLEETORY_", "CUSTOMCONNSTR_", "POSTGRESQLCONNSTR_" }
            .Any(prefix => key.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)))
        Environment.SetEnvironmentVariable(key, null);
}
var root = check ? Path.GetFullPath(args[1]) :
    Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Fleetory", "Workbench");
if (check && (!Directory.Exists(root) ||
    !Path.GetRelativePath(Path.GetTempPath(), root).Split(Path.DirectorySeparatorChar)
        .All(component => component is not ("." or "..") && !Path.IsPathRooted(component))))
    return 64;

var content = Directory.CreateTempSubdirectory("Fleetory-Workbench-");
var initial = Environment.CurrentDirectory;
try
{
    Environment.CurrentDirectory = content.FullName;
    var store = new WorkbenchStore(Path.Combine(root, check ? "fixture.db" : "fleetory.db"));
    await using var app = FleetoryApplication.Build(
    [
        "--environment=Development", "--urls=http://127.0.0.1:0",
        "--contentRoot=" + content.FullName, "--Logging:LogLevel:Default=None"
    ]);
    var nonce = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));
    app.Use((context, next) => LocalSession.Filter(context, nonce, next));
    LocalSession.Page(app, "/", "Desk.html", "text/html");
    LocalSession.Page(app, "/session.js", "Session.js", "text/javascript");
    LocalSession.Page(app, "/desk.js", "Desk.js", "text/javascript");
    app.MapGet("/api/desk", store.Read);
    app.MapPost("/api/devices", (DeviceInput device) => store.Create(device));
    app.MapPost("/api/devices/{id:guid}", (Guid id, DeviceInput device) => store.Update(id, device));
    app.MapPost("/api/local", () => store.RegisterLocal(Machine(check)));
    app.MapGet("/api/backup", () => WorkbenchBackup.From(store.Read()));
    app.MapPost("/api/backup/check", async (HttpContext context) =>
    {
        var copy = await WorkbenchBackup.ReadAsync(context);
        return Results.Ok(new
        {
            Devices = copy.Devices.Length,
            Events = copy.Events.Length,
            Local = copy.Devices.Any(item => item.IsLocal)
        });
    });
    app.MapPost("/api/restore", async (HttpContext context) =>
    {
        var copy = await WorkbenchBackup.ReadAsync(context);
        return Results.Ok(store.Restore(copy));
    });
    app.MapPost("/api/local/{id:guid}", (Guid id, CollectionRequest input) =>
        store.Collect(id, input.Version, Machine(check)));
    app.MapPost("/api/stop", (HttpContext context) =>
    {
        context.Response.OnCompleted(() =>
        {
            app.Lifetime.StopApplication();
            return Task.CompletedTask;
        });
        return Results.Ok(new { stopped = true });
    });

    await app.StartAsync();
    var address = new Uri(app.Urls.Single());
    if (address.Scheme != "http" || address.Host != "127.0.0.1" || address.Port <= 0)
        throw new InvalidOperationException();
    string uri = address.AbsoluteUri + "#" + nonce;
    if (check)
        Console.WriteLine("FLEETORY_CHECK " + uri);
    else
    {
        Console.WriteLine("Fleetory запущен. Оставьте окно открытым на время работы.");
        Console.WriteLine("Завершить работу можно в интерфейсе или нажатием Ctrl+C.");
        Console.WriteLine("База данных — " + Path.Combine(root, "fleetory.db"));
        try
        {
            Process.Start(new ProcessStartInfo(uri) { UseShellExecute = true })?.Dispose();
        }
        catch (System.ComponentModel.Win32Exception)
        {
            if (Console.IsOutputRedirected)
                throw;
            Console.WriteLine("Откройте эту локальную ссылку вручную. Не пересылайте её другим людям.");
            Console.WriteLine(uri);
        }
    }
    await app.WaitForShutdownAsync();
    return 0;
}
catch (Exception exception)
{
    Console.Error.WriteLine($"Fleetory не удалось запустить ({exception.GetType().Name}). Проверьте доступ к каталогу данных.");
    return 1;
}
finally
{
    Environment.CurrentDirectory = initial;
    content.Delete();
}

static MachineSnapshot Machine(bool check) => check
    ? new("Test OS", "X64", 4, 4096)
    : new(RuntimeInformation.OSDescription, RuntimeInformation.OSArchitecture.ToString(),
        Environment.ProcessorCount, GC.GetGCMemoryInfo().TotalAvailableMemoryBytes / (1024 * 1024));

internal sealed record CollectionRequest(long Version);

internal static class LocalSession
{
    internal static void Page(WebApplication app, string route, string name, string type)
    {
        using var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream("Fleetory.Workbench." + name)
            ?? throw new InvalidOperationException("Missing application resource.");
        using var buffer = new MemoryStream();
        stream.CopyTo(buffer);
        var bytes = buffer.ToArray();
        app.MapGet(route, () => Results.Bytes(bytes, type + "; charset=utf-8"));
    }

    internal static async Task Filter(HttpContext context, string nonce, RequestDelegate next)
    {
        var request = context.Request;
        var response = context.Response;
        response.Headers.CacheControl = "no-store";
        response.Headers.ContentSecurityPolicy = "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; " +
            "connect-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'";
        response.Headers.XContentTypeOptions = "nosniff";
        response.Headers["Referrer-Policy"] = "no-referrer";
        response.Headers["Cross-Origin-Resource-Policy"] = "same-origin";
        var host = new HostString("127.0.0.1", context.Connection.LocalPort);
        if (!IPAddress.Loopback.Equals(context.Connection.RemoteIpAddress) || request.Host != host)
        {
            response.StatusCode = StatusCodes.Status403Forbidden;
            return;
        }

        if (request.Path.Value is "/" or "/session.js" or "/desk.js")
        {
            await next(context);
            return;
        }
        if (!request.Path.StartsWithSegments("/api"))
        {
            response.StatusCode = StatusCodes.Status404NotFound;
            return;
        }

        var session = request.Headers["X-Fleetory-Session"].ToString();
        var post = HttpMethods.IsPost(request.Method);
        var origin = request.Headers.Origin.ToString();
        if (session.Length != nonce.Length ||
            !CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(session), Encoding.UTF8.GetBytes(nonce)) ||
            (!post && !HttpMethods.IsGet(request.Method)) ||
            ((post || origin.Length > 0) && origin != "http://" + host.Value) ||
            (post && !request.HasJsonContentType()))
        {
            response.StatusCode = StatusCodes.Status403Forbidden;
            return;
        }
        if (context.Features.Get<IHttpMaxRequestBodySizeFeature>() is { IsReadOnly: false } limit)
            limit.MaxRequestBodySize = post && (request.Path == "/api/restore" ||
                request.Path == "/api/backup/check") ? WorkbenchBackup.MaxRequestSize : 16384;
        try
        {
            await next(context);
        }
        catch (Exception error) when (!response.HasStarted && error is not OperationCanceledException)
        {
            var (status, message) = error switch
            {
                BadHttpRequestException bad => (bad.StatusCode, "Проверьте формат запроса."),
                ArgumentException argument => (400, argument.Message),
                KeyNotFoundException missing => (404, missing.Message),
                InvalidOperationException conflict => (409, conflict.Message),
                _ => (500, "Запрос не выполнен. Проверьте доступ к локальной базе.")
            };
            response.StatusCode = status;
            await response.WriteAsJsonAsync(new { message });
        }
    }
}

using DotNetEnv;
using Serilog;
using SignatureIDS.Worker.StartupExtensions;
using System.CommandLine;

Env.Load();

var listInterfacesOption = new Option<bool>(name: "--list-interfaces") { Description = "List available network interfaces and exit" };
var interfaceOption = new Option<string?>(name: "--interface") { Description = "Network interface to capture on" };
var whitelistOption = new Option<string?>(name: "--whitelist") { Description = "Comma-separated IPs or CIDR subnets to exclude from detection (e.g. \"192.168.1.1,10.0.0.0/8\")" };
var suppressOption = new Option<string?>(name: "--suppress") { Description = "Comma-separated Snort SIDs to suppress (e.g. \"2019322,2022914\")" };
var dashboardUrlOption = new Option<string?>(name: "--dashboard-url") { Description = "Dashboard API base URL to send alerts to (e.g. http://192.168.1.10:7000)" };
var mlApiUrlOption = new Option<string?>(name: "--ml-api-url") { Description = "ML inference API endpoint URL (e.g. http://192.168.1.10:5000/predict)" };
var severityOption = new Option<int?>(name: "--alert-severity-threshold") { Description = "Only dispatch alerts at this priority or higher. 1 = P1 only, 2 = P1+P2, etc. (default: all)" };
var ruleFilesOption = new Option<string?>(name: "--rule-files") { Description = "Comma-separated rule filenames to import (e.g. \"emerging-dos.rules,emerging-scan.rules\"). Default: 11 high-value categories" };

var rootCommand = new RootCommand("SignatureIDS - Network Intrusion Detection System")
{
    listInterfacesOption,
    interfaceOption,
    whitelistOption,
    suppressOption,
    dashboardUrlOption,
    mlApiUrlOption,
    severityOption,
    ruleFilesOption
};

rootCommand.SetAction((parseResult) =>
{
    var listInterfaces = parseResult.GetValue(listInterfacesOption);
    var iface = parseResult.GetValue(interfaceOption);
    var whitelist = parseResult.GetValue(whitelistOption);
    var suppress = parseResult.GetValue(suppressOption);
    var dashboardUrl = parseResult.GetValue(dashboardUrlOption);
    var mlApiUrl = parseResult.GetValue(mlApiUrlOption);
    var severity = parseResult.GetValue(severityOption);
    var ruleFiles = parseResult.GetValue(ruleFilesOption);

    if (listInterfaces)
    {
        Console.WriteLine("Available interfaces:");
        foreach (var device in SharpPcap.CaptureDeviceList.Instance)
            Console.WriteLine($"  {device.Name} | {device.Description}");
        return;
    }

    if (!string.IsNullOrEmpty(iface))
        Environment.SetEnvironmentVariable("Capture__Interface", iface);

    if (!string.IsNullOrEmpty(dashboardUrl))
        Environment.SetEnvironmentVariable("DashboardApi__BaseUrl", dashboardUrl);

    if (!string.IsNullOrEmpty(mlApiUrl))
        Environment.SetEnvironmentVariable("ML__Endpoint", mlApiUrl);

    if (severity.HasValue)
        Environment.SetEnvironmentVariable("Detection__AlertSeverityThreshold", severity.Value.ToString());

    if (!string.IsNullOrEmpty(whitelist))
    {
        var ips = whitelist.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        for (int i = 0; i < ips.Length; i++)
            Environment.SetEnvironmentVariable($"Detection__WhitelistedIps__{i}", ips[i]);
    }

    if (!string.IsNullOrEmpty(suppress))
    {
        var sids = suppress.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        for (int i = 0; i < sids.Length; i++)
            Environment.SetEnvironmentVariable($"Detection__SuppressedSids__{i}", sids[i]);
    }

    if (!string.IsNullOrEmpty(ruleFiles))
    {
        var files = ruleFiles.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        for (int i = 0; i < files.Length; i++)
            Environment.SetEnvironmentVariable($"Detection__EnabledRuleFiles__{i}", files[i]);
    }

    RunHost(args);
});

await rootCommand.Parse(args).InvokeAsync();

static void RunHost(string[] args)
{
    Log.Logger = new LoggerConfiguration()
        .WriteTo.Console()
        .WriteTo.File("logs/signatureids-.log", rollingInterval: RollingInterval.Day)
        .CreateBootstrapLogger();

    try
    {
        Log.Information("Starting SignatureIDS Worker...");

        var builder = Host.CreateApplicationBuilder(args);

        builder.Services.AddSerilog((services, config) => config
            .ReadFrom.Services(services)
            .WriteTo.Console()
            .WriteTo.File("logs/signatureids-.log", rollingInterval: RollingInterval.Day));

        builder.Services.ConfigureServices(builder.Configuration);

        var host = builder.Build();
        host.Run();
    }
    catch (Exception ex)
    {
        Log.Fatal(ex, "Worker terminated unexpectedly.");
    }
    finally
    {
        Log.CloseAndFlush();
    }
}
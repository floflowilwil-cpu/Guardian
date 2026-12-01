using Guardian.AI.Correlation;
using Guardian.Contracts.AI;
using Guardian.Contracts.Network;
using Guardian.Network;
using Guardian.Service.Hosting;
using Guardian.Service.Storage;
using Guardian.Updater;

var builder = Host.CreateApplicationBuilder(args);
builder.UseGuardianWindowsService();
builder.Services.AddGuardianServiceCore(builder.Configuration);
builder.Services.AddGuardianDataStorage();
builder.Services.AddSingleton<ISignalCorrelator, ThreatCorrelator>();
builder.Services.AddSingleton<INetworkMonitor, TcpNetworkMonitor>();
builder.Services.AddSingleton<UpdateManifestVerifier>(_ =>
    new UpdateManifestVerifier(GuardianUpdateTrustAnchors.CreateDevelopmentKeys()));

var updateManifestUri = builder.Configuration["Updates:ManifestUri"];
if (Uri.TryCreate(updateManifestUri, UriKind.Absolute, out var parsedManifestUri) &&
    parsedManifestUri.Scheme == Uri.UriSchemeHttps &&
    parsedManifestUri.AbsolutePath.EndsWith("manifest.json", StringComparison.OrdinalIgnoreCase))
{
    var programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
    var updateRoot = Path.Combine(programData, "Guardian", "updates");
    var updateOptions = new UpdateStagingOptions
    {
        ManifestUri = parsedManifestUri.AbsoluteUri,
        StagingDirectory = Path.Combine(updateRoot, "staging"),
        SequenceStatePath = Path.Combine(updateRoot, "sequence-state.json"),
        MaximumPackageBytes = long.TryParse(builder.Configuration["Updates:MaximumPackageBytes"], out var maxPackageBytes)
            ? maxPackageBytes
            : 2L * 1024 * 1024 * 1024
    };

    builder.Services.AddSingleton(updateOptions);
    builder.Services.AddSingleton(new HttpClient { Timeout = TimeSpan.FromMinutes(10) });
    builder.Services.AddSingleton<IUpdateStagingService, SignedUpdateStagingService>();
    builder.Services.AddSingleton<Guardian.Service.Ipc.UpdateDownloadJobCoordinator>();
}

var modelPath = builder.Configuration["AI:EmberV2ModelPath"];
if (!string.IsNullOrWhiteSpace(modelPath) && File.Exists(modelPath))
{
    var model = new Guardian.AI.Classification.OnnxEmberV2MalwareModel(modelPath);
    builder.Services.AddSingleton(model);
    builder.Services.AddSingleton<Guardian.AI.Classification.IEmberV2MalwareModel>(services =>
        services.GetRequiredService<Guardian.AI.Classification.OnnxEmberV2MalwareModel>());
    builder.Services.AddSingleton<Guardian.AI.Classification.IEmberV2DetectionService,
        Guardian.AI.Classification.EmberV2ScanService>();
}

using var host = builder.Build();
await host.RunAsync();

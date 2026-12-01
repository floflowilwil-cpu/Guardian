using Guardian.AI.Correlation;
using Guardian.Contracts.AI;
using Guardian.Service.Hosting;
using Guardian.Service.Storage;

var builder = Host.CreateApplicationBuilder(args);
builder.UseGuardianWindowsService();
builder.Services.AddGuardianServiceCore(builder.Configuration);
builder.Services.AddGuardianDataStorage();
builder.Services.AddSingleton<ISignalCorrelator, ThreatCorrelator>();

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

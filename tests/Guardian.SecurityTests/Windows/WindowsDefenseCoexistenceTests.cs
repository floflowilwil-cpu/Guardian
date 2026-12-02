using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Guardian.AI.Assistant;
using Guardian.Contracts.AI;
using Guardian.Contracts.AI.Models;
using Guardian.Contracts.Common;
using Guardian.Contracts.Ipc;
using Guardian.Contracts.Quarantine;
using Guardian.Contracts.Scanning;
using Guardian.Contracts.Signatures;
using Guardian.Contracts.System;
using Guardian.Quarantine;
using Guardian.Service.Configuration;
using Guardian.Service.Hosting;
using Guardian.Service.Ipc;
using Guardian.Service.Storage;
using Guardian.Signatures;
using Guardian.SystemMonitor;
using Guardian.Windows.Environment;
using Guardian.Windows.Registry;
using Guardian.Windows.Security;
using Guardian.Windows.Services;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;

namespace Guardian.SecurityTests.Windows;

public class WindowsDefenseCoexistenceTests
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);

    private static readonly string[] ForbiddenInputCaptureApis =
    [
        "SetWindowsHookEx",
        "SetWindowsHookExA",
        "SetWindowsHookExW",
        "GetAsyncKeyState",
        "GetKeyState",
        "RegisterRawInputDevices"
    ];

    [Fact]
    public async Task FullServiceExecution_ShouldPreserveNativeWindowsDefensesAndEnforceQuarantineAcl()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var privilegeInspector = new WindowsPrivilegeInspector();
        var postureReader = new WindowsSecurityPostureReader(
            privilegeInspector,
            new WindowsRegistryAdapter(),
            new WindowsServiceAdapter(),
            TimeProvider.System);
        var aclInspector = new WindowsAclInspector();

        var baselinePosture = await postureReader.ReadPostureAsync();

        var pipeName = $"Guardian.Sec.Coexist.{Guid.NewGuid():N}";
        var tempRoot = Path.Combine(Path.GetTempPath(), $"guardian-coexist-{Guid.NewGuid():N}");
        var dataDir = Path.Combine(tempRoot, "data");
        var scanDir = Path.Combine(tempRoot, "scan");
        Directory.CreateDirectory(scanDir);

        try
        {
            const string canaryPayload = "guardian-coexistence-security-canary";
            var sampleFile = Path.Combine(scanDir, "coexist.bin");
            var canaryBytes = Encoding.UTF8.GetBytes(canaryPayload);
            await File.WriteAllBytesAsync(sampleFile, canaryBytes);
            var canarySha = Convert.ToHexStringLower(SHA256.HashData(canaryBytes));

            var builder = Host.CreateApplicationBuilder();
            builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["GuardianService:IpcPipeName"] = pipeName,
                ["GuardianService:HeartbeatIntervalSeconds"] = "1",
                ["GuardianService:HeartbeatStaleThresholdSeconds"] = "15",
                ["GuardianService:ShutdownTimeoutSeconds"] = "5",
                ["GuardianService:DataDirectoryOverride"] = dataDir
            });
            builder.Services.AddSingleton<ISignatureProvider>(new InMemorySignatureProvider(
            [
                new SignatureMatch
                {
                    SignatureId = "COEXIST-01",
                    Sha256 = canarySha,
                    ThreatName = "Coexistence.Test.Canary",
                    ThreatFamily = "Test",
                    Severity = SignalSeverity.Medium
                }
            ]));
            builder.Services.AddGuardianServiceCore(builder.Configuration);
            // Exercise the IPC security path without requiring a real OpenAI key in CI.
            builder.Services.Replace(ServiceDescriptor.Singleton<ILocalAiAssistant>(new LocalAssistantService()));
            builder.Services.AddGuardianDataStorage();

            using var host = builder.Build();
            await host.StartAsync();

            try
            {
                var client = new NamedPipeIpcClient(pipeName, timeout: TimeSpan.FromSeconds(5));

                var quarantineDir = Path.Combine(dataDir, "quarantine");
                var aclAudit = aclInspector.AuditPathAcl(quarantineDir);
                Assert.True(aclAudit.Exists);
                Assert.True(aclAudit.IsRestrictive);

                var (qResp, qItem) = await client.QuarantineFileAsync(sampleFile, "Coexistence check", "Guardian.SecurityTests");
                Assert.True(qResp.Success);
                Assert.NotNull(qItem);

                var env = privilegeInspector.GetEnvironmentInfo();
                if (!env.IsElevated)
                {
                    var (restResp, _) = await client.RestoreQuarantineItemAsync(qItem.Id);
                    Assert.False(restResp.Success);
                    Assert.Equal(IpcErrorCode.Unauthorized, restResp.ErrorCode);

                    var (delResp, _) = await client.DeleteQuarantineItemAsync(qItem.Id);
                    Assert.False(delResp.Success);
                    Assert.Equal(IpcErrorCode.Unauthorized, delResp.ErrorCode);
                }

                var (aiResp, answer) = await client.AskAssistantAsync("Vérifie la coexistence Defender");
                Assert.True(aiResp.Success);
                Assert.NotNull(answer);
            }
            finally
            {
                await host.StopAsync();
            }

            var postPosture = await postureReader.ReadPostureAsync();
            Assert.Equal(baselinePosture.Defender.IsEnabled, postPosture.Defender.IsEnabled);
            Assert.Equal(baselinePosture.Defender.Availability, postPosture.Defender.Availability);
            Assert.Equal(baselinePosture.Firewall.IsEnabled, postPosture.Firewall.IsEnabled);
            Assert.Equal(baselinePosture.Firewall.Availability, postPosture.Firewall.Availability);
            Assert.Equal(baselinePosture.Uac.IsEnabled, postPosture.Uac.IsEnabled);
            Assert.Equal(baselinePosture.LsassProtection.IsEnabled, postPosture.LsassProtection.IsEnabled);
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            if (Directory.Exists(tempRoot))
            {
                Directory.Delete(tempRoot, recursive: true);
            }
        }
    }

    [Fact]
    public async Task IpcDispatcher_ShouldRefuseProtectedWindowsPathsForQuarantine()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var pipeName = $"Guardian.Sec.Paths.{Guid.NewGuid():N}";
        var tempRoot = Path.Combine(Path.GetTempPath(), $"guardian-paths-{Guid.NewGuid():N}");
        var dataDir = Path.Combine(tempRoot, "data");

        try
        {
            var builder = Host.CreateApplicationBuilder();
            builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["GuardianService:IpcPipeName"] = pipeName,
                ["GuardianService:ShutdownTimeoutSeconds"] = "5",
                ["GuardianService:DataDirectoryOverride"] = dataDir
            });
            builder.Services.AddGuardianServiceCore(builder.Configuration);

            using var host = builder.Build();
            await host.StartAsync();

            try
            {
                var client = new NamedPipeIpcClient(pipeName, timeout: TimeSpan.FromSeconds(5));
                var protectedTargets = new[]
                {
                    Path.Combine(Environment.SystemDirectory, "cmd.exe"),
                    Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "win.ini"),
                    Path.Combine(AppContext.BaseDirectory, "Guardian.Service.dll")
                };

                foreach (var target in protectedTargets)
                {
                    var (resp, item) = await client.QuarantineFileAsync(target, "Should reject protected system target");
                    Assert.False(resp.Success);
                    Assert.Null(item);
                    Assert.Equal(IpcErrorCode.InvalidRequest, resp.ErrorCode);
                }
            }
            finally
            {
                await host.StopAsync();
            }
        }
        finally
        {
            if (Directory.Exists(tempRoot))
            {
                Directory.Delete(tempRoot, recursive: true);
            }
        }
    }

    [Fact]
    public void ServiceSystemMonitorWindowsAndQuarantine_ShouldNeverImportInputCaptureApis()
    {
        var assemblies = new[]
        {
            typeof(GuardianCoreHostWorker).Assembly,
            typeof(SystemMonitorService).Assembly,
            typeof(GuardianPaths).Assembly,
            typeof(FileQuarantineService).Assembly
        };

        foreach (var assembly in assemblies)
        {
            foreach (var type in assembly.GetTypes())
            {
                const BindingFlags flags = BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Static | BindingFlags.Instance | BindingFlags.DeclaredOnly;
                foreach (var method in type.GetMethods(flags))
                {
                    var dllImport = method.GetCustomAttribute<DllImportAttribute>();
                    var entryPoint = dllImport?.EntryPoint ?? method.Name;

                    foreach (var forbidden in ForbiddenInputCaptureApis)
                    {
                        Assert.False(
                            method.Name.Contains(forbidden, StringComparison.OrdinalIgnoreCase) ||
                            entryPoint.Contains(forbidden, StringComparison.OrdinalIgnoreCase),
                            $"Forbidden API '{forbidden}' found on {type.FullName}.{method.Name}.");
                    }
                }
            }
        }
    }
}

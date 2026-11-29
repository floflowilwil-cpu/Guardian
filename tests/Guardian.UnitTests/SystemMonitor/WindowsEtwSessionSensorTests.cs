using System.Runtime.InteropServices;
using Guardian.Contracts.Common;
using Guardian.Contracts.System;
using Guardian.SystemMonitor.Configuration;
using Guardian.SystemMonitor.Events;
using Guardian.SystemMonitor.Sensors;
using Guardian.UnitTests.Service;
using Guardian.Windows.Environment;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace Guardian.UnitTests.SystemMonitor;

public class WindowsEtwSessionSensorTests
{
    [Fact]
    public void Start_WhenNonWindows_ReturnsUnavailableAndNeverActivatesSession()
    {
        var inspector = new StubPrivilegeInspector(isWindows: false, isElevated: true);
        var sensor = CreateSensor(inspector, enableEtw: true);

        var status = sensor.Start();

        Assert.Equal(FeatureAvailabilityStatus.Unavailable, status.Availability);
        Assert.Equal(FeatureAvailabilityStatus.Unavailable, sensor.Availability);
        Assert.False(sensor.IsSessionActive);
        Assert.False(status.CanSubscribeUserModeProviders);
    }

    [Fact]
    public void Start_WhenNonElevatedWindows_FallsBackToRequiresElevation()
    {
        var inspector = new StubPrivilegeInspector(isWindows: true, isElevated: false);
        var sensor = CreateSensor(inspector, enableEtw: true);

        var status = sensor.Start();

        Assert.Equal(FeatureAvailabilityStatus.RequiresElevation, status.Availability);
        Assert.Equal(FeatureAvailabilityStatus.RequiresElevation, sensor.Availability);
        Assert.True(status.RequiresElevationForFullEtw);
        Assert.False(sensor.IsSessionActive);
    }

    [Fact]
    public void Start_WhenDisabledByConfiguration_ReturnsUnavailable()
    {
        var inspector = new StubPrivilegeInspector(isWindows: true, isElevated: true);
        var sensor = CreateSensor(inspector, enableEtw: false);

        var status = sensor.Start();

        Assert.Equal(FeatureAvailabilityStatus.Unavailable, status.Availability);
        Assert.False(sensor.IsSessionActive);
    }

    [Fact]
    public void StopAndDispose_ShouldBeIdempotent()
    {
        var inspector = new StubPrivilegeInspector(isWindows: true, isElevated: false);
        var sensor = CreateSensor(inspector, enableEtw: true);

        sensor.Start();
        sensor.Stop();
        sensor.Stop();
        sensor.Dispose();
        sensor.Dispose();

        Assert.False(sensor.IsSessionActive);
    }

    [Fact]
    public void GetNativeStructLayoutSizes_ShouldMatchExpectedWin32MinimumSizes()
    {
        var (propsSize, logfileSize, eventRecordSize) = WindowsEtwSessionSensor.GetNativeStructLayoutSizes();

        Assert.True(propsSize >= 116);
        Assert.True(logfileSize >= 300);
        Assert.True(eventRecordSize >= 96);
        if (IntPtr.Size == 8)
        {
            Assert.Equal(0, propsSize % 8);
            Assert.Equal(0, eventRecordSize % 8);
        }
    }

    [Fact]
    public void BuildProcessStartEvent_ShouldClassifyNormalTempAndSuspiciousParentChild()
    {
        var now = new DateTimeOffset(2026, 11, 28, 12, 0, 0, TimeSpan.Zero);

        var benign = WindowsEtwSessionSensor.BuildProcessStartEvent(
            processId: 1200,
            parentProcessId: 800,
            imagePath: @"C:\Windows\System32\notepad.exe",
            parentProcessName: "explorer",
            timestampUtc: now);
        Assert.Equal(EventSeverity.Info, benign.Severity);
        Assert.Equal(SystemEventCategory.ProcessLifecycle, benign.Category);
        Assert.Equal("Guardian.SystemMonitor.ETW", benign.Source);

        var tempBinary = WindowsEtwSessionSensor.BuildProcessStartEvent(
            processId: 1201,
            parentProcessId: 800,
            imagePath: @"C:\Users\alice\AppData\Local\Temp\drop\updater.exe",
            parentProcessName: "explorer",
            timestampUtc: now);
        Assert.Equal(EventSeverity.Medium, tempBinary.Severity);

        var suspiciousSpawn = WindowsEtwSessionSensor.BuildProcessStartEvent(
            processId: 1202,
            parentProcessId: 900,
            imagePath: @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            parentProcessName: "winword",
            timestampUtc: now);
        Assert.Equal(EventSeverity.High, suspiciousSpawn.Severity);
        Assert.Equal("True", suspiciousSpawn.Metadata["suspiciousParentChild"]);
    }

    private static WindowsEtwSessionSensor CreateSensor(IWindowsPrivilegeInspector inspector, bool enableEtw)
    {
        var opts = Options.Create(new SystemMonitorOptions
        {
            EnableEtwSession = enableEtw,
            MaxRetainedEvents = 100
        });
        return new WindowsEtwSessionSensor(
            new WindowsEtwCapabilityProbe(inspector),
            new BoundedSystemEventStore(opts),
            opts,
            new TestTimeProvider(),
            NullLogger<WindowsEtwSessionSensor>.Instance);
    }

    private sealed class StubPrivilegeInspector(bool isWindows, bool isElevated) : IWindowsPrivilegeInspector
    {
        public WindowsEnvironmentInfo GetEnvironmentInfo() => new(
            IsWindows: isWindows,
            OsVersion: isWindows ? "10.0.26300" : "6.8.0",
            WindowsEdition: isWindows ? "Windows 11 Pro" : "Linux",
            BuildNumber: isWindows ? "26300" : "0",
            Is64BitOperatingSystem: Environment.Is64BitOperatingSystem,
            CurrentPrivilege: isElevated ? PrivilegeLevel.Administrator : PrivilegeLevel.StandardUser,
            IsElevated: isElevated,
            CurrentIdentityName: @"TEST\User");

        public GuardianPaths GetStandardPaths(
            string? programDataRootOverride = null,
            string? programFilesRootOverride = null,
            string? localAppDataRootOverride = null) => new(
            BinariesDirectory: Path.GetTempPath(),
            ConfigDirectory: Path.Combine(Path.GetTempPath(), "config"),
            DataDirectory: Path.Combine(Path.GetTempPath(), "data"),
            DatabaseFilePath: Path.Combine(Path.GetTempPath(), "data", "guardian.db"),
            QuarantineDirectory: Path.Combine(Path.GetTempPath(), "quarantine"),
            SignaturesDirectory: Path.Combine(Path.GetTempPath(), "signatures"),
            ModelsDirectory: Path.Combine(Path.GetTempPath(), "models"),
            LogsDirectory: Path.Combine(Path.GetTempPath(), "logs"),
            BackupDirectory: Path.Combine(Path.GetTempPath(), "backup"),
            UiPreferencesDirectory: Path.Combine(Path.GetTempPath(), "ui"));
    }
}

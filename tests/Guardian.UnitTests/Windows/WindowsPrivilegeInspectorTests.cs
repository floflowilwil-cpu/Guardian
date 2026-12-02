using Guardian.Windows.Environment;

namespace Guardian.UnitTests.Windows;

public class WindowsPrivilegeInspectorTests
{
    [Fact]
    public void GetStandardPaths_WithCustomRoots_ShouldMatchSpecificationSection13_1Layout()
    {
        var inspector = new WindowsPrivilegeInspector();
        var root = Path.Combine(Path.GetTempPath(), $"guardian-paths-test-{Guid.NewGuid():N}");
        var programData = Path.Combine(root, "ProgramData");
        var programFiles = Path.Combine(root, "ProgramFiles");
        var localAppData = Path.Combine(root, "LocalAppData");

        var paths = inspector.GetStandardPaths(programData, programFiles, localAppData);

        Assert.Equal(Path.Combine(programFiles, "Guardian"), paths.BinariesDirectory);
        Assert.Equal(Path.Combine(programData, "Guardian", "config"), paths.ConfigDirectory);
        Assert.Equal(Path.Combine(programData, "Guardian", "data"), paths.DataDirectory);
        Assert.Equal(Path.Combine(programData, "Guardian", "data", "guardian.db"), paths.DatabaseFilePath);
        Assert.Equal(Path.Combine(programData, "Guardian", "quarantine"), paths.QuarantineDirectory);
        Assert.Equal(Path.Combine(programData, "Guardian", "signatures"), paths.SignaturesDirectory);
        Assert.Equal(Path.Combine(programData, "Guardian", "models"), paths.ModelsDirectory);
        Assert.Equal(Path.Combine(programData, "Guardian", "logs"), paths.LogsDirectory);
        Assert.Equal(Path.Combine(programData, "Guardian", "backup"), paths.BackupDirectory);
        Assert.Equal(Path.Combine(localAppData, "Guardian"), paths.UiPreferencesDirectory);
    }

    [Fact]
    public void FormatWindowsEdition_ShouldDetectWindows11ForClientBuilds22000AndAbove()
    {
        var win11Pro = WindowsPrivilegeInspector.FormatWindowsEdition(
            productName: "Windows 10 Pro",
            editionId: "Professional",
            buildNumber: "26300",
            displayVersion: "26H2",
            installationType: "Client");
        Assert.Equal("Windows 11 Pro 26H2", win11Pro);

        var win11Home = WindowsPrivilegeInspector.FormatWindowsEdition(
            productName: "Windows 10 Home",
            editionId: "Core",
            buildNumber: "22631",
            displayVersion: "23H2",
            installationType: "Client");
        Assert.Equal("Windows 11 Home 23H2", win11Home);

        var win10Pro = WindowsPrivilegeInspector.FormatWindowsEdition(
            productName: "Windows 10 Pro",
            editionId: "Professional",
            buildNumber: "19045",
            displayVersion: "22H2",
            installationType: "Client");
        Assert.Equal("Windows 10 Pro 22H2", win10Pro);

        var winServer = WindowsPrivilegeInspector.FormatWindowsEdition(
            productName: "Windows Server 2025 Standard",
            editionId: "ServerStandard",
            buildNumber: "26100",
            displayVersion: "24H2",
            installationType: "Server");
        Assert.Equal("Windows Server 2025 Standard (ServerStandard) 24H2", winServer);
    }

    [Fact]
    public void FormatOsVersion_ShouldIncludeBuildAndUbr()
    {
        var formatted = WindowsPrivilegeInspector.FormatOsVersion(
            new Version(10, 0, 26300, 0),
            buildNumber: "26300",
            ubr: 9974);

        Assert.Equal("Microsoft Windows NT 10.0.26300.9974", formatted);
    }

    [Fact]
    public void GetEnvironmentInfo_OnWindows11Host_ShouldReportWindows11()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var inspector = new WindowsPrivilegeInspector();
        var info = inspector.GetEnvironmentInfo();
        if (info.WindowsEdition.Contains("Server", StringComparison.OrdinalIgnoreCase) ||
            Environment.OSVersion.Version.Build < 22000)
        {
            return;
        }

        Assert.True(info.IsWindows);
        Assert.Contains("Windows 11", info.WindowsEdition, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("Windows 10", info.WindowsEdition, StringComparison.OrdinalIgnoreCase);
    }
}

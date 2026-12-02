[CmdletBinding()]
param(
    [ValidatePattern('^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$')]
    [string]$Version = '0.1.0',
    [ValidateSet('win-x64')]
    [string]$RuntimeIdentifier = 'win-x64',
    [string]$EmberModelPath,
    [string]$InnoSetupCompiler
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$artifactsRoot = [System.IO.Path]::GetFullPath((Join-Path $repoRoot 'artifacts'))
$payloadRoot = [System.IO.Path]::GetFullPath((Join-Path $artifactsRoot 'installer\payload'))
$outputRoot = [System.IO.Path]::GetFullPath((Join-Path $artifactsRoot 'setup'))
$desktopOutput = Join-Path $payloadRoot 'Desktop'
$serviceOutput = Join-Path $payloadRoot 'Service'
$modelsOutput = Join-Path $payloadRoot 'Models'

if (-not $payloadRoot.StartsWith($artifactsRoot + [System.IO.Path]::DirectorySeparatorChar,
        [System.StringComparison]::OrdinalIgnoreCase)) {
    throw "Refusing to clean a publish path outside the artifacts directory: $payloadRoot"
}

if ([string]::IsNullOrWhiteSpace($InnoSetupCompiler)) {
    $programFilesX86 = [System.Environment]::GetEnvironmentVariable('ProgramFiles(x86)')
    $compilerCandidates = @(
        (Join-Path $env:LOCALAPPDATA 'Programs\Inno Setup 6\ISCC.exe'),
        (Join-Path $programFilesX86 'Inno Setup 6\ISCC.exe'),
        (Join-Path $env:ProgramFiles 'Inno Setup 6\ISCC.exe')
    )
    $InnoSetupCompiler = $compilerCandidates |
        Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } |
        Select-Object -First 1
}

if ([string]::IsNullOrWhiteSpace($InnoSetupCompiler) -or
    -not (Test-Path -LiteralPath $InnoSetupCompiler -PathType Leaf)) {
    throw 'Inno Setup Compiler (ISCC.exe) was not found. Pass -InnoSetupCompiler with its full path.'
}

if (Test-Path -LiteralPath $payloadRoot) {
    Remove-Item -LiteralPath $payloadRoot -Recurse -Force
}
New-Item -ItemType Directory -Path $desktopOutput -Force | Out-Null
New-Item -ItemType Directory -Path $serviceOutput -Force | Out-Null
New-Item -ItemType Directory -Path $modelsOutput -Force | Out-Null
New-Item -ItemType Directory -Path $outputRoot -Force | Out-Null

$modelsReadme = @'
Optional Guardian EMBER v2 model package.

Pass -EmberModelPath when building the installer to include the validated ONNX file.
The installer copies this folder to %ProgramData%\Guardian\models.
'@
[System.IO.File]::WriteAllText(
    (Join-Path $modelsOutput 'README.txt'),
    $modelsReadme,
    [System.Text.UTF8Encoding]::new($false))

if (-not [string]::IsNullOrWhiteSpace($EmberModelPath)) {
    $resolvedModelPath = (Resolve-Path -LiteralPath $EmberModelPath -ErrorAction Stop).Path
    if ([System.IO.Path]::GetExtension($resolvedModelPath) -ine '.onnx') {
        throw "The EMBER model must be an ONNX file: $resolvedModelPath"
    }
    Copy-Item -LiteralPath $resolvedModelPath -Destination (Join-Path $modelsOutput 'guardian-ember-v2.onnx')
}

function Invoke-DotNetPublish {
    param(
        [Parameter(Mandatory = $true)][string]$Project,
        [Parameter(Mandatory = $true)][string]$Destination
    )

    $publishArguments = @(
        'publish', $Project,
        '--configuration', 'Release',
        '--runtime', $RuntimeIdentifier,
        '--self-contained', 'true',
        '--output', $Destination,
        '-p:PublishSingleFile=true',
        '-p:IncludeNativeLibrariesForSelfExtract=true',
        '-p:EnableCompressionInSingleFile=true',
        "-p:Version=$Version"
    )
    & dotnet @publishArguments
    if ($LASTEXITCODE -ne 0) {
        throw "dotnet publish failed for '$Project' (exit code $LASTEXITCODE)."
    }
}

Invoke-DotNetPublish -Project (Join-Path $repoRoot 'src\Guardian.Desktop\Guardian.Desktop.csproj') -Destination $desktopOutput
Invoke-DotNetPublish -Project (Join-Path $repoRoot 'src\Guardian.Service\Guardian.Service.csproj') -Destination $serviceOutput

foreach ($requiredFile in @(
    (Join-Path $desktopOutput 'Guardian.Desktop.exe'),
    (Join-Path $serviceOutput 'Guardian.Service.exe'),
    (Join-Path $serviceOutput 'appsettings.json'),
    (Join-Path $repoRoot 'installer\Guardian.iss')
)) {
    if (-not (Test-Path -LiteralPath $requiredFile -PathType Leaf)) {
        throw "Installer input missing: $requiredFile"
    }
}

$previousRepoRoot = $env:GUARDIAN_REPO_ROOT
$previousPayloadRoot = $env:GUARDIAN_SETUP_PAYLOAD
$previousOutputRoot = $env:GUARDIAN_SETUP_OUTPUT
try {
    $env:GUARDIAN_REPO_ROOT = $repoRoot
    $env:GUARDIAN_SETUP_PAYLOAD = $payloadRoot
    $env:GUARDIAN_SETUP_OUTPUT = $outputRoot
    & $InnoSetupCompiler "/DAppVersion=$Version" (Join-Path $repoRoot 'installer\Guardian.iss')
    if ($LASTEXITCODE -ne 0) {
        throw "Inno Setup compilation failed (exit code $LASTEXITCODE)."
    }
}
finally {
    $env:GUARDIAN_REPO_ROOT = $previousRepoRoot
    $env:GUARDIAN_SETUP_PAYLOAD = $previousPayloadRoot
    $env:GUARDIAN_SETUP_OUTPUT = $previousOutputRoot
}

$installerPath = Join-Path $outputRoot "Guardian-Setup-$Version.exe"
if (-not (Test-Path -LiteralPath $installerPath -PathType Leaf)) {
    throw "Inno Setup completed without producing the expected installer: $installerPath"
}
Write-Output "Guardian setup built successfully: $installerPath"

# Windows setup

This repository builds a 64-bit Windows installer containing the Guardian Desktop app and Guardian Windows Service. Both applications are published self-contained. The installer registers the service with the existing hardened data-directory script and preserves %ProgramData%\Guardian when uninstalled.

## Build

Requirements: the .NET SDK version in global.json, Inno Setup 6, and a Windows x64 build host.

From the repository root in PowerShell, run:

    .\scripts\build-installer.ps1 -Version 0.1.0

The generated installer is artifacts\setup\Guardian-Setup-0.1.0.exe. To select another Inno Setup compiler, add:

    -InnoSetupCompiler 'C:\path\to\ISCC.exe'

To include the validated EMBER ONNX model in the installer, pass its local path:

    .\scripts\build-installer.ps1 -Version 0.1.0 -EmberModelPath 'C:\GuardianData\EMBER\experiments\guardian-ember-v2-full-train-dynamic.onnx'

## Install and remove

Run setup as an administrator. It installs the desktop app under Program Files, registers GuardianService as a delayed automatic Windows service, creates %ProgramData%\Guardian with restrictive ACLs, and starts the service. It creates a Start menu shortcut and offers an optional desktop shortcut.

Uninstalling removes the Windows service and application files but deliberately retains Guardian data under %ProgramData%\Guardian.

## Optional AI configuration

The setup never embeds an OpenAI API key. The conversational assistant requires Assistant__OpenAI__ApiKey to be provided to the service through a protected deployment secret. Do not put the key in the installer, repository, or appsettings.json.

EMBER v2 is independent of the chat assistant. The installer accepts the ONNX model as an optional local build input and copies it into %ProgramData%\Guardian\models. The service installer writes appsettings.Production.json pointing to that standard model path. If no model is bundled, the service starts without EMBER v2 enabled. The installer never embeds an OpenAI key.

# ==============================================================================
# MalVim: Windows In-Guest SOC Tooling & Sysmon Staging Script
# ==============================================================================
# Stages forensic triage binaries, installs Microsoft Sysmon with
# SwiftOnSecurity configuration, and registers the MalVim in-guest agent.
# ==============================================================================

[CmdletBinding()]
param(
    [string]$TargetDir = "C:\MalVim",
    [string]$ToolsDir = "C:\MalVim\tools"
)

$ErrorActionPreference = "SilentlyContinue"

Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host " MalVim Windows SOC Tools & Sysmon Auto-Provisioning" -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan

# 1. Create Target Directory Tree
New-Item -ItemType Directory -Force -Path $TargetDir | Out-Null
New-Item -ItemType Directory -Force -Path $ToolsDir | Out-Null
New-Item -ItemType Directory -Force -Path "$TargetDir\logs" | Out-Null
Write-Host "[+] Staged directory structure at $TargetDir" -ForegroundColor Green

# Helper function to find a file from installation media or download as fallback
function Get-ToolFile {
    param(
        [string]$FileName,
        [string]$DownloadUrl,
        [string]$DestinationPath
    )

    if (Test-Path $DestinationPath) {
        Write-Host "[✓] $FileName already present at $DestinationPath" -ForegroundColor Green
        return
    }

    # Search CD/ISO drives for bundled offline files
    $found = Get-ChildItem -Path D:\,E:\,B:\,C:\ -Recurse -Filter $FileName -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($found) {
        Copy-Item -Path $found.FullName -Destination $DestinationPath -Force
        Write-Host "[✓] Copied $FileName from local media: $($found.FullName)" -ForegroundColor Green
        return
    }

    # Fallback to online download if network is active
    if ($DownloadUrl) {
        Write-Host "[*] Fetching $FileName from $DownloadUrl..." -ForegroundColor Yellow
        try {
            [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
            Invoke-WebRequest -Uri $DownloadUrl -OutFile $DestinationPath -UseBasicParsing -TimeoutSec 30
            Write-Host "[✓] Downloaded $FileName" -ForegroundColor Green
        } catch {
            Write-Warning "[-] Failed downloading $FileName (offline or air-gapped): $_"
        }
    }
}

# 2. Stage SwiftOnSecurity Sysmon Configuration
$sysmonConfigPath = "$ToolsDir\sysmonconfig-export.xml"
Get-ToolFile -FileName "sysmonconfig-export.xml" `
             -DownloadUrl "https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/master/sysmonconfig-export.xml" `
             -DestinationPath $sysmonConfigPath

# 3. Stage & Install Microsoft Sysmon (sysmon64.exe)
$sysmonExePath = "$ToolsDir\sysmon64.exe"
Get-ToolFile -FileName "sysmon64.exe" `
             -DownloadUrl "https://live.sysinternals.com/Sysmon64.exe" `
             -DestinationPath $sysmonExePath

if (Test-Path $sysmonExePath) {
    Write-Host "[*] Installing Microsoft Sysmon service..." -ForegroundColor Yellow
    if (Test-Path $sysmonConfigPath) {
        Start-Process -FilePath $sysmonExePath -ArgumentList "-accepteula -i `"$sysmonConfigPath`"" -Wait -NoNewWindow
    } else {
        Start-Process -FilePath $sysmonExePath -ArgumentList "-accepteula -i" -Wait -NoNewWindow
    }
    Write-Host "[+] Microsoft Sysmon installed and running." -ForegroundColor Green
} else {
    Write-Warning "[-] Sysmon binary not found. Place sysmon64.exe in $ToolsDir to enable kernel telemetry."
}

# 4. Stage In-Memory & Persistence Forensics Binaries
# PE-sieve 64-bit (Process Hollowing, Shellcode, Hook Scanner)
Get-ToolFile -FileName "pe-sieve64.exe" `
             -DownloadUrl "https://github.com/hasherezade/pe-sieve/releases/latest/download/pe-sieve64.exe" `
             -DestinationPath "$ToolsDir\pe-sieve64.exe"

# Sysinternals Autorunsc (Command-line Autoruns persistence scanner)
Get-ToolFile -FileName "autorunsc.exe" `
             -DownloadUrl "https://live.sysinternals.com/autorunsc.exe" `
             -DestinationPath "$ToolsDir\autorunsc.exe"

# 5. Stage Windows Agent Python Script, PowerShell Daemon & Launcher
$agentScriptPath = "$TargetDir\win_agent.py"
Get-ToolFile -FileName "win_agent.py" -DestinationPath $agentScriptPath

$agentPs1Path = "$TargetDir\win_agent.ps1"
Get-ToolFile -FileName "win_agent.ps1" -DestinationPath $agentPs1Path

$agentBatPath = "$TargetDir\win_agent.bat"
$batContent = @"
@echo off
rem MalVim Windows In-Guest Agent Launcher
title MalVim Guest Agent
cd /d C:\MalVim
set SCRIPT_NAME=win_agent.py
if not exist win_agent.py (
    if exist agent.py ( set SCRIPT_NAME=agent.py )
)
if exist "C:\Python312\python.exe" (
    C:\Python312\python.exe %SCRIPT_NAME%
) else if exist "C:\Program Files\Python312\python.exe" (
    "C:\Program Files\Python312\python.exe" %SCRIPT_NAME%
) else if exist "python.exe" (
    python.exe %SCRIPT_NAME%
) else (
    echo [!] Python runtime not found. Falling back to native PowerShell Sysmon agent...
    powershell.exe -ExecutionPolicy Bypass -NoProfile -WindowStyle Hidden -File C:\MalVim\win_agent.ps1
)
"@
Set-Content -Path $agentBatPath -Value $batContent -Encoding Ascii
Write-Host "[+] Staged guest agent launcher at $agentBatPath" -ForegroundColor Green

# 6. Register Agent Launcher in Run Key for Auto-Start on Desktop Logon
Write-Host "[*] Registering MalVimAgent in Windows Run key..." -ForegroundColor Yellow
$runKey = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
Set-ItemProperty -Path $runKey -Name "MalVimAgent" -Value "$agentBatPath" -Type String -Force
Write-Host "[+] Agent auto-start configured in registry." -ForegroundColor Green

# 7. Install MalVim In-Guest Root CA into Trusted Root Store
$caCertPath = "$TargetDir\ca.crt"
Get-ToolFile -FileName "ca.crt" -DestinationPath $caCertPath
if (Test-Path $caCertPath) {
    Write-Host "[*] Installing MalVim Root CA into Windows ROOT certificate store..." -ForegroundColor Yellow
    certutil -addstore -f "ROOT" "$caCertPath" | Out-Null
    Write-Host "[✓] MalVim Root CA installed." -ForegroundColor Green
}

Write-Host "==========================================================" -ForegroundColor Green
Write-Host "[✓] SOC Tools & Sysmon Provisioning Complete." -ForegroundColor Green
Write-Host "==========================================================" -ForegroundColor Green

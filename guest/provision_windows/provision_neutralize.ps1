# ==============================================================================
# MalVim: Windows Sandbox Neutralization Script
# ==============================================================================
# Neutralizes Windows Defender, SmartScreen, UAC prompts, Windows Updates,
# power-saving timeouts, and diagnostic telemetry to prevent interference
# during dynamic malware detonation.
# ==============================================================================

[CmdletBinding()]
param()

$ErrorActionPreference = "SilentlyContinue"

Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host " MalVim Windows Sandbox Neutralization & Hardening" -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan

# Ensure script runs with Administrator privileges
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Warning "[-] Script requires elevated Administrator privileges."
}

# 1. Neutralize Windows Defender & Real-Time Antivirus Scanning
Write-Host "[*] Neutralizing Windows Defender and Real-Time Antivirus..." -ForegroundColor Yellow
try {
    Set-MpPreference -DisableRealtimeMonitoring $true -Force
    Set-MpPreference -DisableBehaviorMonitoring $true -Force
    Set-MpPreference -DisableIOAVProtection $true -Force
    Set-MpPreference -DisableScriptScanning $true -Force
    Set-MpPreference -DisableArchiveScanning $true -Force
    Set-MpPreference -DisableIntrusionPreventionSystem $true -Force
    Set-MpPreference -DisableBlockAtFirstSeen $true -Force
    Set-MpPreference -MAPSReporting 0 -Force
    Set-MpPreference -SubmitSamplesConsent 2 -Force
    Set-MpPreference -ExclusionPath "C:\", "C:\MalVim" -Force
    Set-MpPreference -ExclusionExtension ".exe", ".dll", ".ps1", ".bat", ".vbs", ".bin", ".elf", ".sh" -Force
    Write-Host "[+] Windows Defender preferences disabled successfully." -ForegroundColor Green
} catch {
    Write-Warning "[-] MpPreference error (likely expected on Server or restricted editions): $_"
}

# Registry Policies for Windows Defender
$defPaths = @(
    "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender",
    "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection",
    "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Spynet"
)
foreach ($p in $defPaths) {
    if (-not (Test-Path $p)) { New-Item -Path $p -Force | Out-Null }
}

Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender" -Name "DisableAntiSpyware" -Value 1 -Type DWord -Force
Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender" -Name "DisableRoutinelyTakingAction" -Value 1 -Type DWord -Force
Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection" -Name "DisableRealtimeMonitoring" -Value 1 -Type DWord -Force
Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection" -Name "DisableBehaviorMonitoring" -Value 1 -Type DWord -Force
Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection" -Name "DisableOnAccessProtection" -Value 1 -Type DWord -Force
Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection" -Name "DisableScanOnRealtimeEnable" -Value 1 -Type DWord -Force
Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection" -Name "DisableIOAVProtection" -Value 1 -Type DWord -Force

# 2. Disable User Account Control (UAC) to prevent interactive credential freezes
Write-Host "[*] Neutralizing User Account Control (UAC) prompts..." -ForegroundColor Yellow
$uacPath = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
Set-ItemProperty -Path $uacPath -Name "EnableLUA" -Value 0 -Type DWord -Force
Set-ItemProperty -Path $uacPath -Name "ConsentPromptBehaviorAdmin" -Value 0 -Type DWord -Force
Set-ItemProperty -Path $uacPath -Name "PromptOnSecureDesktop" -Value 0 -Type DWord -Force
Set-ItemProperty -Path $uacPath -Name "ValidateAdminCodeSignatures" -Value 0 -Type DWord -Force
Write-Host "[+] UAC prompts disabled." -ForegroundColor Green

# 3. Disable Windows SmartScreen Protection
Write-Host "[*] Neutralizing Windows SmartScreen..." -ForegroundColor Yellow
$explorerPath = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer"
Set-ItemProperty -Path $explorerPath -Name "SmartScreenEnabled" -Value "Off" -Type String -Force

$smartPolPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\System"
if (-not (Test-Path $smartPolPath)) { New-Item -Path $smartPolPath -Force | Out-Null }
Set-ItemProperty -Path $smartPolPath -Name "EnableSmartScreen" -Value 0 -Type DWord -Force
Write-Host "[+] SmartScreen disabled." -ForegroundColor Green

# 4. Disable Windows Updates, Error Reporting, and Diagnostic Telemetry
Write-Host "[*] Disabling Windows Update and diagnostic background services..." -ForegroundColor Yellow
$services = @("wuauserv", "WerSvc", "DiagTrack", "dmwappushservice", "WaaSMedicSvc")
foreach ($svc in $services) {
    Stop-Service -Name $svc -Force -ErrorAction SilentlyContinue
    Set-Service -Name $svc -StartupType Disabled -ErrorAction SilentlyContinue
}

# 5. Disable Sleep, Screen Timeout, and Hibernation
Write-Host "[*] Configuring power settings (infinite awake)..." -ForegroundColor Yellow
powercfg /change standby-timeout-ac 0
powercfg /change monitor-timeout-ac 0
powercfg /change disk-timeout-ac 0
powercfg /hibernate off

# 6. Disable Host Windows Firewall for Transparent SLIRP Sink Ingestion
Write-Host "[*] Disabling guest firewall to permit transparent SLIRP sink captures..." -ForegroundColor Yellow
Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled False

# 7. Configure Automated Desktop Logon for malvim user
Write-Host "[*] Configuring registry auto-logon for 'malvim' user..." -ForegroundColor Yellow
$logonPath = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
Set-ItemProperty -Path $logonPath -Name "AutoAdminLogon" -Value "1" -Type String -Force
Set-ItemProperty -Path $logonPath -Name "DefaultUserName" -Value "malvim" -Type String -Force
Set-ItemProperty -Path $logonPath -Name "DefaultPassword" -Value "malvim" -Type String -Force

Write-Host "==========================================================" -ForegroundColor Green
Write-Host "[✓] Windows Sandbox Neutralization Completed Successfully." -ForegroundColor Green
Write-Host "==========================================================" -ForegroundColor Green

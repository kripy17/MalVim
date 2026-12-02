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

# 6. Disable Host Windows Firewall & Enable Remote Desktop (RDP Bridge)
Write-Host "[*] Disabling guest firewall and enabling Remote Desktop (3389)..." -ForegroundColor Yellow
Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled False
Set-ItemProperty -Path 'HKLM:\System\CurrentControlSet\Control\Terminal Server' -Name "fDenyTSConnections" -Value 0 -Type DWord -Force
Set-ItemProperty -Path 'HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -Name "UserAuthentication" -Value 0 -Type DWord -Force
Enable-NetFirewallRule -DisplayGroup "Remote Desktop" -ErrorAction SilentlyContinue

# 7. Configure Automated Desktop Logon for malvim user
Write-Host "[*] Configuring registry auto-logon for 'malvim' user..." -ForegroundColor Yellow
$logonPath = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
Set-ItemProperty -Path $logonPath -Name "AutoAdminLogon" -Value "1" -Type String -Force
Set-ItemProperty -Path $logonPath -Name "DefaultUserName" -Value "malvim" -Type String -Force
Set-ItemProperty -Path $logonPath -Name "DefaultPassword" -Value "malvim" -Type String -Force

# 8. Suppress Network Discovery Prompt & Set Private Network Category
Write-Host "[*] Suppressing Network Discovery prompt and setting Private profile..." -ForegroundColor Yellow
$netWinPath = "HKLM:\SYSTEM\CurrentControlSet\Control\Network\NewNetworkWindowOff"
if (-not (Test-Path $netWinPath)) { New-Item -Path $netWinPath -Force | Out-Null }
Set-NetConnectionProfile -NetworkCategory Private -ErrorAction SilentlyContinue

# 9. Suppress Open File Security Warnings for Staged Payloads
Write-Host "[*] Suppressing Open File Security warnings for executable and script types..." -ForegroundColor Yellow
$assocUser = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\Associations"
if (-not (Test-Path $assocUser)) { New-Item -Path $assocUser -Force | Out-Null }
Set-ItemProperty -Path $assocUser -Name "LowRiskFileTypes" -Value ".exe;.bat;.cmd;.ps1;.vbs;.js;.zip" -Type String -Force

$assocLM = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Associations"
if (-not (Test-Path $assocLM)) { New-Item -Path $assocLM -Force | Out-Null }
Set-ItemProperty -Path $assocLM -Name "LowRiskFileTypes" -Value ".exe;.bat;.cmd;.ps1;.vbs;.js;.zip" -Type String -Force

# 10. Deploy Decoy Honeytokens & Ransomware Canaries
Write-Host "[*] Deploying decoy honeytokens and ransomware canaries..." -ForegroundColor Yellow
$userProfile = $env:USERPROFILE
if (-not $userProfile) { $userProfile = "C:\Users\malvim" }

# AWS Credentials
$awsDir = "$userProfile\.aws"
if (-not (Test-Path $awsDir)) { New-Item -ItemType Directory -Path $awsDir -Force | Out-Null }
@'
[default]
aws_access_key_id = AKIAIOSFODNN7CANARY
aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYCANARYKEY
'@ | Set-Content -Path "$awsDir\credentials" -Encoding ASCII -Force

# Decoy SSH Key
$sshDir = "$userProfile\.ssh"
if (-not (Test-Path $sshDir)) { New-Item -ItemType Directory -Path $sshDir -Force | Out-Null }
@'
-----BEGIN RSA PRIVATE KEY-----
MIIEowIBAAKCAQEA0CanaryKeyOpenWareDummyKeyForMalwareAnalysisTriage
AKIAIOSFODNN7CANARYfakekeyformalwareanalysistestingopenwaresandbox
wJalrXUtnFEMIK7MDENGbPxRfiCYCANARYKEYfakekeyforhoneytokendetection
-----END RSA PRIVATE KEY-----
# malvim-canary-key@openware.internal
'@ | Set-Content -Path "$sshDir\id_rsa" -Encoding ASCII -Force

# Decoy Crypto Wallet
$walletDir = "$env:APPDATA\Electrum\wallets"
if (-not (Test-Path $walletDir)) { New-Item -ItemType Directory -Path $walletDir -Force | Out-Null }
'{"wallet_type": "standard", "seed_version": 17, "addresses": ["bc1qcanarytokenopenwaretestaddress999"]}' | Set-Content -Path "$walletDir\default_wallet" -Encoding ASCII -Force

# Decoy Corporate VPN Logins
$docsDir = "$userProfile\Documents"
if (-not (Test-Path $docsDir)) { New-Item -ItemType Directory -Path $docsDir -Force | Out-Null }
'URL: https://vpn.corp.internal | User: sec_admin@corp.internal | Pass: Hunter2!CanaryToken' | Set-Content -Path "$docsDir\corporate_logins.txt" -Encoding ASCII -Force

# Ransomware Canaries
$deskDir = "$userProfile\Desktop"
if (-not (Test-Path $deskDir)) { New-Item -ItemType Directory -Path $deskDir -Force | Out-Null }
'CONFIDENTIAL 2026 CORPORATE PAYROLL RECORD - OPENWARE CANARY' | Set-Content -Path "$deskDir\payroll_2026.docx" -Encoding ASCII -Force
'CONFIDENTIAL AUDITED FINANCIAL STATEMENT 2026 - OPENWARE CANARY' | Set-Content -Path "$docsDir\financials.xlsx" -Encoding ASCII -Force

Write-Host "==========================================================" -ForegroundColor Green
Write-Host "[✓] Windows Sandbox Neutralization Completed Successfully." -ForegroundColor Green
Write-Host "==========================================================" -ForegroundColor Green

#Requires -Version 5.1
<#
.SYNOPSIS
    MalVim Windows In-Guest PowerShell Sensor & Sysmon Telemetry Daemon.
.DESCRIPTION
    Zero-dependency PowerShell daemon designed for Windows 10/11 environments without Python.
    Communicates with MalVim host over VirtIO serial (\\.\Global\malvim.agent) or TCP fallback (192.168.100.2:8888),
    subscribes to Microsoft-Windows-Sysmon/Operational kernel event logs,
    normalizes Sysmon events to MalVim JSON schema,
    dispatches samples and RPC commands, and auto-dismisses blocking dialogs.
#>

param(
    [string]$Port = $null,
    [string]$Socket = $null,
    [switch]$Stdout = $false
)

$ErrorActionPreference = "SilentlyContinue"

# ==============================================================================
# 1. Anti-Stall Engine: Native Win32 Dialog Closer (C# P/Invoke via Add-Type)
# ==============================================================================

try {
    Add-Type -TypeDefinition @"
using System;
using System.Text;
using System.Runtime.InteropServices;

public class WinDialogCloser {
    [DllImport("user32.dll", CharSet = CharSet.Auto)]
    public static extern bool EnumWindows(EnumWindowsProc lpEnumFunc, IntPtr lParam);

    [DllImport("user32.dll", CharSet = CharSet.Auto)]
    public static extern int GetClassName(IntPtr hWnd, StringBuilder lpClassName, int nMaxCount);

    [DllImport("user32.dll", CharSet = CharSet.Auto)]
    public static extern int GetWindowText(IntPtr hWnd, StringBuilder lpString, int nMaxCount);

    [DllImport("user32.dll")]
    public static extern bool IsWindowVisible(IntPtr hWnd);

    [DllImport("user32.dll")]
    public static extern IntPtr PostMessage(IntPtr hWnd, uint Msg, IntPtr wParam, IntPtr lParam);

    public delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);

    public const uint WM_COMMAND = 0x0111;
    public const uint WM_CLOSE = 0x0010;
    public const int IDOK = 1;

    public static int CloseKnownDialogs() {
        int closed = 0;
        try {
            EnumWindows(new EnumWindowsProc((hWnd, lParam) => {
                if (!IsWindowVisible(hWnd)) return true;
                StringBuilder cls = new StringBuilder(256);
                GetClassName(hWnd, cls, 256);
                if (cls.ToString() == "#32770") {
                    StringBuilder title = new StringBuilder(512);
                    GetWindowText(hWnd, title, 512);
                    string t = title.ToString().ToLower();
                    if (t.Contains("open file") || t.Contains("security warning") || t.Contains("network") ||
                        t.Contains("do you want to") || t.Contains("smartscreen") || t.Contains("allow access") ||
                        t.Contains("run")) {
                        PostMessage(hWnd, WM_COMMAND, new IntPtr(IDOK), IntPtr.Zero);
                        PostMessage(hWnd, WM_CLOSE, IntPtr.Zero, IntPtr.Zero);
                        closed++;
                    }
                }
                return true;
            }), IntPtr.Zero);
        } catch {}
        return closed;
    }
}
"@ -ErrorAction SilentlyContinue
} catch {}

# ==============================================================================
# 2. VirtIO and Dual-Mode Transport Channel
# ==============================================================================

function Connect-Transport {
    param([string]$explicitPort, [string]$socketTarget, [switch]$useStdout)

    $transport = [PSCustomObject]@{
        Type = "none"
        Writer = $null
        Reader = $null
        Stream = $null
        Socket = $null
        SerialPort = $null
        ActivePath = "none"
    }

    if ($useStdout) {
        $transport.Type = "stdout"
        $transport.ActivePath = "stdout"
        return $transport
    }

    # 1. Explicit socket
    if ($socketTarget) {
        try {
            $parts = $socketTarget.Split(":")
            $tcp = New-Object System.Net.Sockets.TcpClient
            $tcp.SendTimeout = 2000
            $tcp.ReceiveTimeout = 2000
            $tcp.Connect($parts[0], [int]$parts[1])
            $stream = $tcp.GetStream()
            $transport.Type = "tcp"
            $transport.Stream = $stream
            $transport.Socket = $tcp
            $transport.Writer = New-Object System.IO.StreamWriter($stream, [System.Text.Encoding]::UTF8)
            $transport.Reader = New-Object System.IO.StreamReader($stream, [System.Text.Encoding]::UTF8)
            $transport.ActivePath = "socket:$socketTarget"
            Write-Host "[+] Connected to explicit socket: $socketTarget"
            return $transport
        } catch {
            Write-Warning "[-] Failed connecting to socket $socketTarget: $_"
        }
    }

    # 2. Candidate VirtIO ports
    $candidates = @()
    if ($explicitPort) { $candidates += $explicitPort }
    $candidates += @(
        "\\.\Global\malvim.agent",
        "\\.\malvim.agent",
        "\\.\Global\org.qemu.guest_agent.0",
        "COM1"
    )

    foreach ($p in $candidates) {
        try {
            if ($p -match "^COM\d+$") {
                $sp = New-Object System.IO.Ports.SerialPort($p, 115200, [System.IO.Ports.Parity]::None, 8, [System.IO.Ports.StopBits]::One)
                $sp.ReadTimeout = 500
                $sp.WriteTimeout = 2000
                $sp.Open()
                $transport.Type = "serial"
                $transport.SerialPort = $sp
                $transport.ActivePath = $p
                Write-Host "[+] Connected to Serial Port: $p"
                return $transport
            } else {
                $fs = [System.IO.File]::Open($p, [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::ReadWrite)
                $transport.Type = "filestream"
                $transport.Stream = $fs
                $transport.Writer = New-Object System.IO.StreamWriter($fs, [System.Text.Encoding]::UTF8)
                $transport.Reader = New-Object System.IO.StreamReader($fs, [System.Text.Encoding]::UTF8)
                $transport.ActivePath = $p
                Write-Host "[+] Connected to VirtIO Device: $p"
                return $transport
            }
        } catch {}
    }

    # 3. TCP Fallback (QEMU guestfwd)
    $fallbackHosts = @("192.168.100.2", "192.168.100.1")
    foreach ($fh in $fallbackHosts) {
        try {
            $tcp = New-Object System.Net.Sockets.TcpClient
            $tcp.SendTimeout = 2000
            $tcp.ReceiveTimeout = 2000
            $tcp.Connect($fh, 8888)
            $stream = $tcp.GetStream()
            $transport.Type = "tcp"
            $transport.Stream = $stream
            $transport.Socket = $tcp
            $transport.Writer = New-Object System.IO.StreamWriter($stream, [System.Text.Encoding]::UTF8)
            $transport.Reader = New-Object System.IO.StreamReader($stream, [System.Text.Encoding]::UTF8)
            $transport.ActivePath = "tcp:$fh:8888"
            Write-Host "[+] Connected to host via TCP fallback $fh:8888"
            return $transport
        } catch {}
    }

    # 4. Stdout fallback
    Write-Warning "[-] All VirtIO serial and TCP channels failed; falling back to stdout"
    $transport.Type = "stdout"
    $transport.ActivePath = "stdout"
    return $transport
}

function Send-EventLine {
    param($transport, [string]$line)
    try {
        if ($transport.Type -eq "tcp" -or $transport.Type -eq "filestream") {
            $transport.Writer.WriteLine($line)
            $transport.Writer.Flush()
        } elseif ($transport.Type -eq "serial") {
            $transport.SerialPort.WriteLine($line)
        } else {
            Write-Host $line
        }
    } catch {}
}

function Read-CommandLine {
    param($transport)
    try {
        if ($transport.Type -eq "tcp") {
            if ($transport.Stream.DataAvailable) {
                return $transport.Reader.ReadLine()
            }
        } elseif ($transport.Type -eq "filestream") {
            return $transport.Reader.ReadLine()
        } elseif ($transport.Type -eq "serial") {
            if ($transport.SerialPort.BytesToRead -gt 0) {
                return $transport.SerialPort.ReadLine()
            }
        }
    } catch {}
    return $null
}

# ==============================================================================
# 3. Sysmon Normalization
# ==============================================================================

function Convert-SysmonEvent {
    param([System.Diagnostics.Eventing.Reader.EventRecord]$record)

    try {
        [xml]$xml = $record.ToXml()
        $eventData = @{}
        foreach ($d in $xml.Event.EventData.Data) {
            if ($d.Name) {
                $eventData[$d.Name] = "$($d.'#text')"
            }
        }

        $eventId = [int]$xml.Event.System.EventID
        $recordId = [long]$xml.Event.System.EventRecordID
        $timeCreated = "$($xml.Event.System.TimeCreated.SystemTime)"
        $tsNs = [long]([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() * 1000000)

        $res = $null

        if ($eventId -eq 1) {
            # Process Create
            $res = @{
                type = "process:execve"
                category = "process"
                action = "execve"
                timestamp_ns = $tsNs
                actor = @{
                    pid = [int]($eventData["ProcessId"] -as [int])
                    ppid = [int]($eventData["ParentProcessId"] -as [int])
                    exe = "$($eventData['Image'])"
                    cmdline = "$($eventData['CommandLine'])"
                    uid = 0
                    gid = 0
                }
                target = @{
                    type = "file"
                    path = "$($eventData['Image'])"
                    details = @{
                        parent_image = "$($eventData['ParentImage'])"
                        user = "$($eventData['User'])"
                        hashes = "$($eventData['Hashes'])"
                    }
                }
                severity = "info"
                source = "sysmon"
                tags = @("process:execve")
            }
        } elseif ($eventId -eq 3) {
            # Network Connect
            $res = @{
                type = "network:connect"
                category = "network"
                action = "connect"
                timestamp_ns = $tsNs
                actor = @{
                    pid = [int]($eventData["ProcessId"] -as [int])
                    exe = "$($eventData['Image'])"
                    cmdline = ""
                }
                target = @{
                    type = "socket"
                    addr = "$($eventData['DestinationIp'])"
                    port = [int]($eventData["DestinationPort"] -as [int])
                    protocol = "$($eventData['Protocol'])"
                    details = @{
                        source_ip = "$($eventData['SourceIp'])"
                        source_port = [int]($eventData["SourcePort"] -as [int])
                    }
                }
                severity = "info"
                source = "sysmon"
                tags = @("network:connect")
            }
        } elseif ($eventId -eq 8) {
            # CreateRemoteThread
            $res = @{
                type = "process:injection"
                category = "process"
                action = "injection"
                timestamp_ns = $tsNs
                actor = @{
                    pid = [int]($eventData["SourceProcessId"] -as [int])
                    exe = "$($eventData['SourceImage'])"
                }
                target = @{
                    type = "process"
                    details = @{
                        target_pid = [int]($eventData["TargetProcessId"] -as [int])
                        target_image = "$($eventData['TargetImage'])"
                        start_address = "$($eventData['StartAddress'])"
                    }
                }
                severity = "suspicious"
                source = "sysmon"
                tags = @("T1055", "process:injection")
            }
        } elseif ($eventId -eq 11) {
            # File Create
            $res = @{
                type = "file:create"
                category = "file"
                action = "create"
                timestamp_ns = $tsNs
                actor = @{
                    pid = [int]($eventData["ProcessId"] -as [int])
                    exe = "$($eventData['Image'])"
                }
                target = @{
                    type = "file"
                    path = "$($eventData['TargetFilename'])"
                }
                severity = "info"
                source = "sysmon"
                tags = @("file:create")
            }
        } elseif ($eventId -eq 12 -or $eventId -eq 13) {
            # Registry Create/Set
            $res = @{
                type = "registry:write"
                category = "registry"
                action = "write"
                timestamp_ns = $tsNs
                actor = @{
                    pid = [int]($eventData["ProcessId"] -as [int])
                    exe = "$($eventData['Image'])"
                }
                target = @{
                    type = "registry"
                    path = "$($eventData['TargetObject'])"
                    details = @{
                        details = "$($eventData['Details'])"
                    }
                }
                severity = "info"
                source = "sysmon"
                tags = @("registry:write")
            }
        } elseif ($eventId -eq 22) {
            # DNS Query
            $res = @{
                type = "dns:query"
                category = "dns"
                action = "query"
                timestamp_ns = $tsNs
                actor = @{
                    pid = [int]($eventData["ProcessId"] -as [int])
                    exe = "$($eventData['Image'])"
                }
                target = @{
                    type = "dns"
                    domain = "$($eventData['QueryName'])"
                    details = @{
                        results = "$($eventData['QueryResults'])"
                    }
                }
                severity = "info"
                source = "sysmon"
                tags = @("dns:query")
            }
        }

        return @{
            RecordId = $recordId
            Event = $res
        }
    } catch {
        return $null
    }
}

# ==============================================================================
# 4. Main Daemon Execution Loop
# ==============================================================================

Write-Host "=== MalVim Windows PowerShell Telemetry Agent ==="
$transport = Connect-Transport -explicitPort $Port -socketTarget $Socket -useStdout:$Stdout

# Emit Ready Handshake
$handshake = @{
    status = "ready"
    os = "windows"
    hostname = $env:COMPUTERNAME
    agent_version = "1.0.0"
    agent_type = "powershell"
    tools = @{
        sysmon = $true
        pe_sieve = (Test-Path "C:\MalVim\tools\pe-sieve64.exe")
        autorunsc = (Test-Path "C:\MalVim\tools\autorunsc.exe")
    }
}
Send-EventLine $transport (ConvertTo-Json -InputObject $handshake -Compress)
Write-Host "[+] Ready handshake emitted."

$lastRecordId = 0
$running = $true

while ($running) {
    # 1. Anti-stall dialog check
    try {
        if ([WinDialogCloser]::CloseKnownDialogs) {
            [WinDialogCloser]::CloseKnownDialogs() | Out-Null
        }
    } catch {}

    # 2. Poll Sysmon events
    try {
        $xpath = "*[System[(EventRecordID > $lastRecordId) and (EventID=1 or EventID=3 or EventID=8 or EventID=11 or EventID=12 or EventID=13 or EventID=22)]]"
        $records = Get-WinEvent -FilterXPath $xpath -LogName "Microsoft-Windows-Sysmon/Operational" -ErrorAction SilentlyContinue
        if ($records) {
            foreach ($rec in $records) {
                $parsed = Convert-SysmonEvent -record $rec
                if ($parsed) {
                    if ($parsed.RecordId -gt $lastRecordId) {
                        $lastRecordId = $parsed.RecordId
                    }
                    if ($parsed.Event) {
                        Send-EventLine $transport (ConvertTo-Json -InputObject $parsed.Event -Compress)
                    }
                }
            }
        }
    } catch {}

    # 3. Read host commands
    $line = Read-CommandLine $transport
    if ($line) {
        try {
            $cmd = ConvertFrom-Json $line -ErrorAction SilentlyContinue
            if ($cmd -and $cmd.action) {
                $action = $cmd.action
                Write-Host "[+] Executing command: $action"

                if ($action -eq "detonate") {
                    $name = if ($cmd.name) { $cmd.name } else { "sample.exe" }
                    $tempDir = if ($env:TEMP) { $env:TEMP } else { "C:\Users\malvim\AppData\Local\Temp" }
                    if (!(Test-Path $tempDir)) { New-Item -ItemType Directory -Path $tempDir -Force | Out-Null }
                    $targetPath = Join-Path $tempDir $name

                    if ($cmd.content_b64) {
                        $bytes = [Convert]::FromBase64String($cmd.content_b64)
                        [System.IO.File]::WriteAllBytes($targetPath, $bytes)
                        $fileEv = @{
                            type = "file:create"
                            category = "file"
                            action = "create"
                            actor = @{ pid = $PID; exe = "powershell.exe" }
                            target = @{ type = "file"; path = $targetPath }
                            severity = "info"
                            timestamp_ns = [long]([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() * 1000000)
                            tags = @("payload:dropped")
                        }
                        Send-EventLine $transport (ConvertTo-Json -InputObject $fileEv -Compress)
                    }

                    $ext = [System.IO.Path]::GetExtension($targetPath).ToLower()
                    $proc = $null
                    if ($ext -in @(".bat", ".cmd")) {
                        $proc = Start-Process -FilePath "cmd.exe" -ArgumentList "/c `"$targetPath`"" -PassThru
                    } elseif ($ext -in @(".ps1")) {
                        $proc = Start-Process -FilePath "powershell.exe" -ArgumentList "-ExecutionPolicy Bypass -NoProfile -WindowStyle Normal -File `"$targetPath`"" -PassThru
                    } elseif ($ext -in @(".vbs", ".js", ".wsf")) {
                        $proc = Start-Process -FilePath "wscript.exe" -ArgumentList "`"$targetPath`"" -PassThru
                    } elseif ($ext -in @(".docm", ".xlsm", ".doc", ".xls")) {
                        $proc = Start-Process -FilePath "cmd.exe" -ArgumentList "/c start `"`" `"$targetPath`"" -PassThru
                    } else {
                        $proc = Start-Process -FilePath $targetPath -PassThru
                    }

                    $banner = "`e[1;36m===================================================================`e[0m`n" +
                              "`e[1;32m>>> [OPENWARE] DETONATING: $name (PID: $(if ($proc) { $proc.Id } else { 0 })) <<<`e[0m`n" +
                              "`e[1;33m>>> Windows Sysmon & Telemetry Active. Interactive command ready. <<<`e[0m`n" +
                              "`e[1;36m===================================================================`e[0m`n`n"
                    $termEv = @{
                        type = "terminal:output"
                        category = "terminal"
                        action = "output"
                        actor = @{
                            pid = if ($proc) { $proc.Id } else { 0 }
                            exe = $targetPath
                        }
                        target = @{ type = "stream"; path = $targetPath }
                        details = @{
                            stdout = $banner
                            stderr = ""
                            exit_code = $null
                            command = $name
                        }
                        severity = "info"
                        source = "win_agent_ps1"
                        timestamp_ns = [long]([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() * 1000000)
                    }
                    Send-EventLine $transport (ConvertTo-Json -InputObject $termEv -Compress)

                    $execEv = @{
                        type = "process:execve"
                        category = "process"
                        action = "execve"
                        actor = @{
                            pid = if ($proc) { $proc.Id } else { 0 }
                            exe = $targetPath
                            cmdline = "$targetPath"
                        }
                        target = @{ type = "file"; path = $targetPath }
                        severity = "info"
                        timestamp_ns = [long]([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() * 1000000)
                        tags = @("sample_root", "sample:detonated")
                    }
                    Send-EventLine $transport (ConvertTo-Json -InputObject $execEv -Compress)

                } elseif ($action -eq "kill") {
                    $targetPid = [int]$cmd.pid
                    if ($targetPid -gt 0) {
                        Stop-Process -Id $targetPid -Force -ErrorAction SilentlyContinue
                        $killEv = @{
                            type = "process:kill"
                            category = "process"
                            action = "kill"
                            actor = @{ pid = $PID; exe = "win_agent.ps1" }
                            target = @{ type = "process"; details = @{ pid = $targetPid } }
                            severity = "info"
                            timestamp_ns = [long]([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() * 1000000)
                        }
                        Send-EventLine $transport (ConvertTo-Json -InputObject $killEv -Compress)
                    }

                } elseif ($action -eq "fast_forward") {
                    $sec = if ($cmd.seconds) { [int]$cmd.seconds } else { 60 }
                    Stop-Process -Name "timeout" -Force -ErrorAction SilentlyContinue
                    Stop-Process -Name "sleep" -Force -ErrorAction SilentlyContinue
                    $ffEv = @{
                        type = "system:fast_forward"
                        category = "system"
                        action = "fast_forward"
                        actor = @{ pid = $PID; exe = "win_agent.ps1" }
                        target = @{ type = "system"; details = @{ offset_seconds = $sec } }
                        severity = "info"
                        timestamp_ns = [long]([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() * 1000000)
                    }
                    Send-EventLine $transport (ConvertTo-Json -InputObject $ffEv -Compress)

                } elseif ($action -eq "drop_file") {
                    $dest = if ($cmd.path) { $cmd.path } else { "C:\Users\malvim\AppData\Local\Temp\injected.bin" }
                    $destDir = [System.IO.Path]::GetDirectoryName($dest)
                    if (!(Test-Path $destDir)) { New-Item -ItemType Directory -Path $destDir -Force | Out-Null }
                    if ($cmd.content_b64) {
                        $bytes = [Convert]::FromBase64String($cmd.content_b64)
                        [System.IO.File]::WriteAllBytes($dest, $bytes)
                        $dropEv = @{
                            type = "file:injected"
                            category = "file"
                            action = "create"
                            actor = @{ pid = $PID; exe = "win_agent.ps1" }
                            target = @{ type = "file"; path = $dest }
                            severity = "info"
                            timestamp_ns = [long]([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() * 1000000)
                            tags = @("payload:dropped")
                        }
                        Send-EventLine $transport (ConvertTo-Json -InputObject $dropEv -Compress)
                        if ($cmd.execute) {
                            Start-Process -FilePath $dest -ErrorAction SilentlyContinue | Out-Null
                        }
                    }

                } elseif ($action -eq "exec") {
                    $cmdId = "$($cmd.cmd_id)"
                    $commandStr = "$($cmd.command)"
                    $timeoutSec = if ($cmd.timeout) { [math]::Min([math]::Max([double]$cmd.timeout, 0.5), 30.0) } else { 10.0 }
                    $stdout = ""
                    $stderr = ""
                    $exitCode = 0
                    try {
                        $outPath = "$env:TEMP\exec_out_$cmdId.txt"
                        $errPath = "$env:TEMP\exec_err_$cmdId.txt"
                        $proc = Start-Process -FilePath "powershell.exe" -ArgumentList "-NoProfile -NonInteractive -Command `"$commandStr`"" -RedirectStandardOutput $outPath -RedirectStandardError $errPath -PassThru
                        $proc.WaitForExit([int]($timeoutSec * 1000)) | Out-Null
                        if (!$proc.HasExited) {
                            $proc.Kill()
                            $exitCode = 124
                            $stderr = "Command timed out after $timeoutSec s"
                        } else {
                            $exitCode = $proc.ExitCode
                            if (Test-Path $outPath) { $stdout = [System.IO.File]::ReadAllText($outPath); Remove-Item $outPath -Force }
                            if (Test-Path $errPath) { $stderr = [System.IO.File]::ReadAllText($errPath); Remove-Item $errPath -Force }
                        }
                    } catch {
                        $exitCode = 1
                        $stderr = "$_"
                    }
                    $cmdEv = @{
                        type = "system:command_output"
                        category = "system"
                        action = "command_output"
                        actor = @{ pid = $PID; exe = "powershell.exe"; cmdline = $commandStr }
                        target = @{
                            type = "system"
                            details = @{
                                cmd_id = $cmdId
                                command = $commandStr
                                exit_code = $exitCode
                                stdout = $stdout
                                stderr = $stderr
                            }
                        }
                        severity = "info"
                        timestamp_ns = [long]([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() * 1000000)
                    }
                    Send-EventLine $transport (ConvertTo-Json -InputObject $cmdEv -Compress)

                    $termOutEv = @{
                        type = "terminal:output"
                        category = "terminal"
                        action = "output"
                        actor = @{ pid = $PID; exe = "powershell.exe"; cmdline = $commandStr }
                        target = @{ type = "stream"; path = $commandStr }
                        details = @{
                            cmd_id = $cmdId
                            command = $commandStr
                            exit_code = $exitCode
                            stdout = $stdout
                            stderr = $stderr
                        }
                        severity = "info"
                        source = "win_agent_ps1"
                        timestamp_ns = [long]([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() * 1000000)
                    }
                    Send-EventLine $transport (ConvertTo-Json -InputObject $termOutEv -Compress)

                } elseif ($action -eq "terminate") {
                    $termEv = @{
                        type = "system:terminated"
                        category = "system"
                        action = "terminated"
                        actor = @{ pid = $PID; exe = "win_agent.ps1" }
                        severity = "info"
                        timestamp_ns = [long]([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() * 1000000)
                    }
                    Send-EventLine $transport (ConvertTo-Json -InputObject $termEv -Compress)
                    $running = $false
                }
            }
        } catch {
            Write-Warning "[-] Error handling command: $_"
        }
    }

    Start-Sleep -Milliseconds 400
}

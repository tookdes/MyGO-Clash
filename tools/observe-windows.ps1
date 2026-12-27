# Read-only, one-shot snapshot. No file, network, process, or service changes.
# Rerun at the points of interest and compare PrivateMiB for each PID.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$when = [DateTimeOffset]::Now.ToString('o')
$all = @(Get-Process -Name 'MyGO-Clash','mygo-clash-service' -ErrorAction SilentlyContinue)
if ($all.Count -eq 0) {
    Write-Warning 'No MyGO-Clash processes found. Nothing was started.'
    return
}
$services = @{}
$cmds = @{}
try {
    Get-CimInstance -ClassName Win32_Service -Filter "Name='mygo-clash-service'" | ForEach-Object {
        if ($_.ProcessId) { $services[[int]$_.ProcessId] = $true }
    }
    Get-CimInstance -ClassName Win32_Process -Filter "Name='MyGO-Clash.exe' OR Name='mygo-clash-service.exe'" | ForEach-Object {
        if ($_.CommandLine -match '(?i)(?:^|\s)"?core"?(?:\s|$)') { $cmds[[int]$_.ProcessId] = 'core' }
        elseif ($_.CommandLine -match '(?i)\bservice\s+run\b') { $cmds[[int]$_.ProcessId] = 'service' }
        elseif ($_.CommandLine -and $_.Name -eq 'MyGO-Clash.exe') { $cmds[[int]$_.ProcessId] = 'GUI/CLI' }
    }
} catch {
    Write-Verbose 'Process roles unavailable. PIDs and memory are still shown where accessible.'
}
foreach ($p in $all) {
    try {
        $role = if ($services[$p.Id]) { 'service' } elseif ($cmds[$p.Id]) { $cmds[$p.Id] } elseif ($p.MainWindowHandle) { 'GUI' } else { 'unknown' }
        [pscustomobject]@{
            Time = $when
            Role = $role
            PID = $p.Id
            PrivateMiB = [math]::Round($p.PrivateMemorySize64 / 1MB, 2)
            WorkingMiB = [math]::Round($p.WorkingSet64 / 1MB, 2)
            Handles = $p.HandleCount
            Threads = $p.Threads.Count
        }
    } catch {
        Write-Warning ('PID {0}: counters not accessible or process exited' -f $p.Id)
    } finally {
        $p.Dispose()
    }
}

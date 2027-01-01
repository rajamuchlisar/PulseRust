# Non-destructive Windows persistence & clean-exit audit for PulseRust.exe (PORT-001, F-06, TEST-001)
param(
  [Parameter(Mandatory = $true)]
  [string]$ExePath,
  [int]$RunSeconds = 4
)
$ErrorActionPreference = "Stop"

function Snapshot-Persistence {
  $services = (Get-Service | Where-Object { $_.Name -like "*PulseRust*" -or $_.DisplayName -like "*PulseRust*" }).Name
  $tasks = (Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskName -like "*PulseRust*" }).TaskName
  $hkcuRun = (Get-ItemProperty "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" -ErrorAction SilentlyContinue).PSObject.Properties |
    Where-Object { $_.Name -like "*PulseRust*" -or "$($_.Value)" -like "*PulseRust*" } | Select-Object -ExpandProperty Name
  $startupDir = [Environment]::GetFolderPath("Startup")
  $startupFiles = (Get-ChildItem $startupDir -ErrorAction SilentlyContinue | Where-Object { $_.Name -like "*PulseRust*" }).Name
  $procs = (Get-Process -Name "PulseRust" -ErrorAction SilentlyContinue).Id
  return @{
    Services     = @($services | Where-Object { $_ })
    Tasks        = @($tasks | Where-Object { $_ })
    HkcuRun      = @($hkcuRun | Where-Object { $_ })
    StartupFiles = @($startupFiles | Where-Object { $_ })
    Processes    = @($procs | Where-Object { $_ })
  }
}

$before = Snapshot-Persistence
Write-Host "BEFORE launch: Services=$($before.Services.Count) Tasks=$($before.Tasks.Count) RunKeys=$($before.HkcuRun.Count) Startup=$($before.StartupFiles.Count) Procs=$($before.Processes.Count)"

$proc = Start-Process -FilePath $ExePath -PassThru
Start-Sleep -Seconds $RunSeconds

$running = Get-Process -Id $proc.Id -ErrorAction SilentlyContinue
if (-not $running) {
  throw "PulseRust.exe exited unexpectedly within $RunSeconds seconds (exit code: $($proc.ExitCode))"
}
Write-Host "RUNNING verified: PID=$($proc.Id) MainWindowTitle='$($running.MainWindowTitle)' WorkingSetMB=$([math]::Round($running.WorkingSet64 / 1MB, 2))"

# Request graceful native window close (WM_CLOSE)
$closed = $proc.CloseMainWindow()
if (-not $proc.WaitForExit(6000)) {
  Stop-Process -Id $proc.Id -Force
  throw "PulseRust.exe did not exit within 6s after CloseMainWindow"
}
Start-Sleep -Milliseconds 500

$after = Snapshot-Persistence
Write-Host "AFTER exit: Services=$($after.Services.Count) Tasks=$($after.Tasks.Count) RunKeys=$($after.HkcuRun.Count) Startup=$($after.StartupFiles.Count) Procs=$($after.Processes.Count)"

if ($after.Services.Count -ne 0 -or $after.Tasks.Count -ne 0 -or $after.HkcuRun.Count -ne 0 -or $after.StartupFiles.Count -ne 0 -or $after.Processes.Count -ne 0) {
  throw "FAIL PORT-001/F-06: unexpected persistence or leftover process detected after exit!"
}
Write-Host "PASS PORT-001 / F-06: Zero persistence entries created and zero app-owned processes after exit."

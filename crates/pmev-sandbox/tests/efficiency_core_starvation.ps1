# Shows how long a program waits at BELOW_NORMAL when the efficiency cores are busy.
# See docs/SANDBOX_WINDOWS.md. Usage (PowerShell, no administrator rights):
#   efficiency_core_starvation.ps1 -EfficiencyMask 0xFF0000 [-Program <exe>] [-Seconds 5]
# EfficiencyMask is the affinity mask of the slowest processors, here CPU 16-23 of an i7-14650HX.
param(
  [Parameter(Mandatory)][long]$EfficiencyMask,
  [string]$Program = "$env:SystemRoot\System32\where.exe",
  [string]$Arguments = 'cmd.exe',
  [int]$Seconds = 5,
  [int]$Rounds = 3
)
$ErrorActionPreference = 'Stop'
$shell = (Get-Process -Id $PID).Path
$count = 0; for ($m = $EfficiencyMask; $m; $m = $m -band ($m - 1)) { $count++ }
$busy = @()
try {
  # One NORMAL busy loop per efficiency core. They stop by themselves if this script is killed.
  foreach ($i in 1..$count) {
    $loop = '$s = [Diagnostics.Stopwatch]::StartNew(); while ($s.Elapsed.TotalSeconds -lt 180) {}'
    $p = Start-Process $shell "-NoProfile -Command $loop" -WindowStyle Hidden -PassThru
    $p.ProcessorAffinity = [IntPtr]$EfficiencyMask
    $busy += $p
  }
  Start-Sleep 3
  foreach ($round in 1..$Rounds) {
    foreach ($class in 'Normal', 'BelowNormal') {
      $info = New-Object Diagnostics.ProcessStartInfo $Program, $Arguments
      $info.UseShellExecute = $false
      $info.CreateNoWindow = $true
      $info.RedirectStandardOutput = $true
      $watch = [Diagnostics.Stopwatch]::StartNew()
      $p = [Diagnostics.Process]::Start($info)
      try { $p.PriorityClass = $class } catch { "$round $class ended before the priority was set" }
      if ($p.WaitForExit($Seconds * 1000)) {
        "$round $class finished in $($watch.ElapsedMilliseconds) ms"
      } else {
        $p.Refresh()
        $threads = ($p.Threads | ForEach-Object { "$($_.ThreadState)/$($_.CurrentPriority)" }) -join ' '
        "$round $class still running, CPU $([int]$p.TotalProcessorTime.TotalMilliseconds) ms, threads $threads"
        $p.Kill()
      }
    }
  }
} finally {
  $busy | Where-Object { -not $_.HasExited } | ForEach-Object { $_.Kill() }
}

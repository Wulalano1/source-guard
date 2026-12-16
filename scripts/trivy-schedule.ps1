[CmdletBinding()]
param([ValidateSet('Enable','Status','Disable')][string]$Action = 'Status')

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath (Split-Path -Parent $PSScriptRoot)).ProviderPath
$cli = Join-Path $root 'bin\guard.mjs'
$node = (Get-Command node.exe -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
if ($root -notmatch '^[a-zA-Z]:\\' -or $node -notmatch '^[a-zA-Z]:\\' -or
    -not (Test-Path -LiteralPath $cli -PathType Leaf)) { throw 'A local Source Guard installation is required.' }
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$bytes = [Text.Encoding]::UTF8.GetBytes($identity.User.Value + '|' + $root.ToLowerInvariant())
$algorithm = [Security.Cryptography.SHA256]::Create()
try { $key = [BitConverter]::ToString($algorithm.ComputeHash($bytes)).Replace('-','').Substring(0,12) }
finally { $algorithm.Dispose() }
$name = "SourceGuard-Trivy-$key"
$arguments = '"' + $cli + '" update --trivy-only'
$prior = Get-ScheduledTask -TaskPath '\' -TaskName $name -ErrorAction SilentlyContinue
if ($prior -and ($prior.Actions.Count -ne 1 -or $prior.Actions[0].Arguments -ne $arguments -or
    $prior.Actions[0].Execute -ne $node -or $prior.Actions[0].WorkingDirectory -ne $root)) {
    throw 'Task has a different action. No change made.'
}

if ($Action -eq 'Enable' -and -not $prior) {
    $taskAction = New-ScheduledTaskAction -Execute $node -Argument $arguments -WorkingDirectory $root
    $trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddHours(6) -RepetitionInterval (New-TimeSpan -Hours 6)
    $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 30) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    $user = New-ScheduledTaskPrincipal -UserId $identity.Name -LogonType Interactive -RunLevel Limited
    Register-ScheduledTask -TaskPath '\' -TaskName $name -Action $taskAction -Trigger $trigger -Settings $settings -Principal $user -Description 'Refresh public Trivy data every 6 hours. No business repository input.' | Out-Null
} elseif ($Action -eq 'Enable' -and $prior.State -eq 'Disabled') {
    Enable-ScheduledTask -TaskName $name -TaskPath '\' | Out-Null
} elseif ($Action -eq 'Disable' -and $prior) {
    Unregister-ScheduledTask -TaskName $name -TaskPath '\' -Confirm:$false
}
$task = Get-ScheduledTask -TaskPath '\' -TaskName $name -ErrorAction SilentlyContinue
if (-not $task) {
    if ($Action -eq 'Enable') { throw 'Task registration could not be verified.' }
    [PSCustomObject]@{Name=$name; Installed=$false}
    return
}
if ($task.Triggers.Count -ne 1 -or $task.Triggers[0].Repetition.Interval -ne 'PT6H' -or
    $task.Principal.RunLevel -ne 'Limited' -or $task.Principal.LogonType -ne 'Interactive' -or
    $task.Actions[0].Arguments -ne $arguments) { throw 'Unexpected task settings.' }
[PSCustomObject]@{Name=$name; Installed=$true; State=$task.State; IntervalHours=6; Command='update --trivy-only'}

# Read-only Windows Security event export for the local SentinelAI lab.
# Run PowerShell as Administrator if your account cannot read the Security log.
# Example: .\windows_collector.ps1 -SinceHours 24 -OutputPath ..\..\datasets\windows\security-events.json

param(
    [int]$SinceHours = 24,
    [string]$OutputPath = "..\..\datasets\windows\security-events.json"
)

$start = (Get-Date).AddHours(-$SinceHours)
$ids = @(4624, 4625, 4672, 4688)

$events = Get-WinEvent -FilterHashtable @{
    LogName = 'Security'
    Id = $ids
    StartTime = $start
} -ErrorAction Stop | ForEach-Object {
    $xml = [xml]$_.ToXml()
    $data = @{}
    foreach ($item in $xml.Event.EventData.Data) {
        if ($item.Name) { $data[$item.Name] = [string]$item.'#text' }
    }

    $eventType = switch ($_.Id) {
        4624 { "windows.logon_success" }
        4625 { "windows.logon_failed" }
        4672 { "windows.special_privileges_assigned" }
        4688 { "windows.process_created" }
    }

    [PSCustomObject]@{
        timestamp = $_.TimeCreated.ToUniversalTime().ToString("o")
        source = "windows"
        event_type = $eventType
        host = $_.MachineName
        username = $data.TargetUserName
        src_ip = $(if ($data.IpAddress -and $data.IpAddress -notin @('-', '::1', '127.0.0.1')) { $data.IpAddress } else { $null })
        message = [string]$_.Message
        raw = $_.ToXml()
    }
}

$directory = Split-Path -Parent $OutputPath
if ($directory -and !(Test-Path $directory)) {
    New-Item -ItemType Directory -Force -Path $directory | Out-Null
}
$events | ConvertTo-Json -Depth 8 | Set-Content -Encoding UTF8 $OutputPath
Write-Host "Exported $($events.Count) events to $OutputPath"

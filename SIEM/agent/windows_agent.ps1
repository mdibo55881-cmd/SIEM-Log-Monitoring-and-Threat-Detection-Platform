# Windows agent: reads the Security log and sends new events to the SIEM.
# Run in PowerShell as Administrator:
#   powershell -ExecutionPolicy Bypass -File .\agent\windows_agent.ps1 -ApiKey change-me
param(
    [string]$Server = "http://127.0.0.1:8000",
    [string]$ApiKey = "change-me",
    [int]$IntervalSeconds = 5
)

$ids = 4624, 4625, 4672, 4720, 4732, 1102
$lastId = 0
$newest = Get-WinEvent -LogName Security -MaxEvents 1 -ErrorAction Stop
if ($newest) { $lastId = $newest.RecordId }
Write-Host "Agent started. Sending new Security events to $Server"

function Convert-Event($ev) {
    $xml = [xml]$ev.ToXml()
    $d = @{}
    foreach ($n in $xml.Event.EventData.Data) { if ($n.Name) { $d[$n.Name] = $n.'#text' } }

    $user = $d['TargetUserName']
    if ($ev.Id -eq 4672) { $user = $d['SubjectUserName'] }
    if ($ev.Id -eq 1102) { $user = $xml.Event.UserData.LogFileCleared.SubjectUserName }

    if ($ev.Id -eq 4732) {
        # Only the local Administrators group (SID works on any Windows language)
        if ($d['TargetSid'] -ne 'S-1-5-32-544') { return }
        try {
            $sid = New-Object System.Security.Principal.SecurityIdentifier($d['MemberSid'])
            $user = $sid.Translate([System.Security.Principal.NTAccount]).Value.Split('\')[-1]
        } catch { $user = $d['MemberSid'] }
    }

    # Drop system noise
    if ($ev.Id -in 4624, 4672) {
        if ($user -match '\$$' -or $user -in 'SYSTEM', 'LOCAL SERVICE', 'NETWORK SERVICE', 'ANONYMOUS LOGON' -or $user -match '^(DWM|UMFD)-') { return }
    }
    if ($ev.Id -eq 4624 -and $d['LogonType'] -notin '2', '3', '7', '10', '11') { return }

    @{
        event_id = $ev.Id
        time     = $ev.TimeCreated.ToUniversalTime().ToString('o')
        host     = $ev.MachineName
        user     = $user
        ip       = $d['IpAddress']
        message  = "EventID $($ev.Id) user=$user ip=$($d['IpAddress']) logonType=$($d['LogonType'])"
    }
}

while ($true) {
    try {
        $latest = (Get-WinEvent -LogName Security -MaxEvents 1).RecordId
        if ($latest -lt $lastId) { $lastId = 0 }   # log was cleared
        $filter = "*[System[(" + (($ids | ForEach-Object { "EventID=$_" }) -join ' or ') + ") and EventRecordID > $lastId]]"
        $events = @(Get-WinEvent -LogName Security -FilterXPath $filter -Oldest -MaxEvents 200 -ErrorAction SilentlyContinue)
        if ($events.Count -gt 0) {
            $batch = @($events | ForEach-Object { Convert-Event $_ })
            if ($batch.Count -gt 0) {
                $json = ConvertTo-Json -InputObject $batch -Depth 4
                Invoke-RestMethod -Uri "$Server/api/events" -Method Post -Headers @{ 'X-API-Key' = $ApiKey } `
                    -ContentType 'application/json; charset=utf-8' -Body ([Text.Encoding]::UTF8.GetBytes($json)) | Out-Null
                Write-Host "$(Get-Date -Format T) sent $($batch.Count) events"
            }
            $lastId = $events[-1].RecordId   # advance only after a successful send
        }
    } catch {
        Write-Warning $_.Exception.Message
    }
    Start-Sleep -Seconds $IntervalSeconds
}

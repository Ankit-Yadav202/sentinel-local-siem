param([string]$LogName = "Security", [int]$PollSeconds = 1)
# Named XML fields preserve IP/user/process context. Source event IDs enable dedupe.
$lastRecord = 0
$ids = "EventID=104 or EventID=1102 or EventID=4624 or EventID=4625 or EventID=4688 or EventID=4720 or EventID=4728 or EventID=4732 or EventID=4756"
while ($true) {
  try {
    $xpath = "*[System[(EventRecordID > $lastRecord) and ($ids)]]"
    $events = Get-WinEvent -LogName $LogName -FilterXPath $xpath -Oldest -MaxEvents 500 -ErrorAction Stop
    foreach ($e in $events) {
      [xml]$xml = $e.ToXml()
      $data = @{}
      foreach ($item in $xml.Event.EventData.Data) {
        if ($item.Name) { $data[[string]$item.Name] = [string]$item.'#text' }
      }
      [ordered]@{
        TimeCreated = $e.TimeCreated.ToUniversalTime().ToString("o")
        Id = [int]$e.Id
        RecordId = [int64]$e.RecordId
        MachineName = $e.MachineName
        ProviderName = $e.ProviderName
        Message = $e.Message
        EventData = $data
      } | ConvertTo-Json -Compress -Depth 8
      $lastRecord = [int64]$e.RecordId
    }
  } catch {
    if ($_.FullyQualifiedErrorId -notlike "NoMatchingEventsFound*") {
      @{ timestamp = (Get-Date).ToUniversalTime().ToString("o"); message = $_.Exception.Message; level = "error"; collector_error = $true } | ConvertTo-Json -Compress
    }
  }
  Start-Sleep -Seconds $PollSeconds
}

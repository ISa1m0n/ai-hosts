param([ipaddress]$Address)

# Anonymous web check, independent of the browser and GitHub credentials.
# By default use the active DNS route. An explicit address tests a candidate.
$origin = 'https://gemini.google.com'
$common = @('--disable', '--silent', '--noproxy', '*', '--ipv4', '--compressed',
            '--connect-timeout', '4', '--max-filesize', '8388608',
            '-H', 'Accept-Language: en-US,en;q=0.9',
            '--write-out', '\n%{http_code} %{redirect_url}')
if ($Address) { $common += @('--resolve', "gemini.google.com:443:$Address") }

function Get-RequestFailure($lines) {
  $status = $lines[-1]
  if ($status -match '^30[12378] https://(?:www\.)?google\.com/sorry(?:/|\?|$)' -or
      $lines -match '<form\b[^>]*\bid=["'']captcha-form["'']') { return 'captcha' }
  if ($status -match '^403 ') { return 'denied' }
  if ($status -notmatch '^200 ') { return 'unknown' }
}

function Get-ModelResult($lines) {
  foreach ($line in $lines) {
    if (-not $line.StartsWith('[[')) { continue }
    $frames = ConvertFrom-Json -InputObject $line -ErrorAction Stop
    foreach ($frame in $frames) {
      if ($frame[0] -ne 'wrb.fr') { continue }
      if ($frame[5]) {
        foreach ($detail in $frame[5][2]) {
          if ($detail[0] -like '*.BardErrorInfo' -and $detail[1][0] -eq 1060) {
            return 'region-blocked'
          }
        }
        if ($frame[5][0] -eq 7) { return 'denied' }
        continue
      }
      if ($frame[2] -isnot [string]) { continue }
      $payload = ConvertFrom-Json -InputObject $frame[2] -ErrorAction Stop
      foreach ($candidate in $payload[4]) {
        if ($candidate[0] -like 'rc_*' -and $candidate[1] -is [array] -and
            $candidate[1][0] -is [string] -and -not [string]::IsNullOrWhiteSpace($candidate[1][0])) {
          return 'answered'
        }
      }
    }
  }
  return 'unknown'
}

$jar = $null
try {
  $jar = [IO.Path]::GetTempFileName()
  $page = @(& curl.exe @common -m 15 --cookie-jar $jar "$origin/app")
  if ($LASTEXITCODE -ne 0) { return 'unknown' }
  $failure = Get-RequestFailure $page
  if ($failure) { return $failure }
  $html = $page -join "`n"
  $bl = [regex]::Match($html, '"cfb2h":"([^"]+)"').Groups[1].Value
  $sid = [regex]::Match($html, '"FdrFJe":"([^"]+)"').Groups[1].Value
  if (-not $bl -or -not $sid) { return 'unknown' }

  $endpoint = "$origin/_/BardChatUi/data/assistant.lamda.BardFrontendService/StreamGenerate"
  $query = 'bl={0}&f.sid={1}&hl=en&_reqid=100000&rt=c' -f [uri]::EscapeDataString($bl), [uri]::EscapeDataString($sid)
  $form = 'f.req=' + [uri]::EscapeDataString('[null,"[[\"hi\"],null,null]"]')
  $reply = @(& curl.exe @common -m 45 --cookie $jar -H "Origin: $origin" -H "Referer: $origin/" `
               -H 'X-Same-Domain: 1' --data-raw $form "${endpoint}?$query")
  if ($LASTEXITCODE -ne 0) { return 'unknown' }
  $failure = Get-RequestFailure $reply
  if ($failure) { return $failure }
  return Get-ModelResult $reply
} catch {
  return 'unknown'
} finally {
  if ($jar) { [IO.File]::Delete($jar) }
}

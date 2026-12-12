$ErrorActionPreference='SilentlyContinue'
# 1) Turn on firewall drop logging and let a normal user read the log file.
netsh advfirewall set allprofiles logging droppedconnections enable | Out-Null
netsh advfirewall set allprofiles logging maxfilesize 4096 | Out-Null
$fwDir="$env:systemroot\System32\LogFiles\Firewall"
$fwLog="$fwDir\pfirewall.log"
if(-not (Test-Path $fwDir)){ New-Item -ItemType Directory -Path $fwDir -Force | Out-Null }
if(-not (Test-Path $fwLog)){ New-Item -ItemType File -Path $fwLog -Force | Out-Null }
icacls $fwDir /grant "*S-1-1-0:(OI)(CI)R" | Out-Null
icacls $fwLog /grant "*S-1-1-0:R" | Out-Null

# 2) Turn on logon auditing and let a normal user read the Security log.
# Windows blocks the Security log from everyone except admins by default, even with
# auditing on, so without this step Harbor's checks would run but never see anything.
auditpol /set /subcategory:"Logon" /success:enable /failure:enable | Out-Null
$sid=(New-Object System.Security.Principal.NTAccount($env:USERNAME)).Translate([System.Security.Principal.SecurityIdentifier]).Value
$caLine=(wevtutil gl Security) | Select-String '^channelAccess:'
if($caLine){
  $ca=(($caLine.ToString()) -split ':',2)[1].Trim()
  if($ca -and ($ca -notmatch [regex]::Escape($sid))){
    wevtutil sl Security /ca:"$ca(A;;0x1;;;$sid)" 2>$null
  }
}
'done'

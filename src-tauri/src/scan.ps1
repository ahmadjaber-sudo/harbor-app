$o=@{}
$al=@()
$susPids=@()
$Full=if($Full){$true}else{$false}
$Quick=if($Quick){$true}else{$false}

# --- fast checks: run every cycle, including quick mode (every ~3s) ---
$o.threats=@(Get-MpThreat | Where-Object { $_.IsActive } | ForEach-Object { @{ name=[string]$_.ThreatName; sev=[int]$_.SeverityID } })
$bad='\\AppData\\Local\\Temp\\|\\Downloads\\|\\Users\\Public\\'
$sus=@()
foreach($p in (Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath })){
  $why=$null
  if($p.ExecutablePath -match $bad){
    if((Get-AuthenticodeSignature $p.ExecutablePath).Status -ne 'Valid'){ $why='Runs from a temporary or download folder and is not signed by a trusted publisher' }
  }
  if(-not $why -and $p.CommandLine -match '(?i)\s-e(nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{40,}'){ $why='Is running a hidden, encoded command' }
  if($why){ $sus+=@{ pid=[int]$p.ProcessId; name=[string]$p.Name; why=$why } }
}
$o.procs=@($sus)
$susPids=@($sus | ForEach-Object { $_.pid })
$priv='^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.|169\.254\.|::1|fe80|0\.0\.0\.0|::)'
$c=@(Get-NetTCPConnection -State Established)
$ports=4444,1337,31337,6667,5555,9001
$o.conn=@($c | Where-Object { $_.RemoteAddress -notmatch $priv -and (($ports -contains $_.RemotePort) -or ($susPids -contains $_.OwningProcess)) } |
  ForEach-Object { @{ pid=[int]$_.OwningProcess; ip=[string]$_.RemoteAddress; port=[int]$_.RemotePort; proc=[string](Get-Process -Id $_.OwningProcess).ProcessName } })
$o.inbound=@($c | Where-Object { $_.RemoteAddress -notmatch $priv -and (@(3389,445,5985,22,23) -contains $_.LocalPort) } |
  ForEach-Object { @{ ip=[string]$_.RemoteAddress; port=[int]$_.LocalPort } })
foreach($t in $o.threats){ $al+=@{ key="threat:$($t.name)"; sev='crit'; title="Virus found: $($t.name)"; why='Windows Defender says it is active on your PC.' } }
foreach($p in $o.procs){ $al+=@{ key="proc:$($p.pid)"; sev='crit'; title="Suspicious program running: $($p.name)"; why=[string]$p.why } }
foreach($x in $o.conn){ $al+=@{ key="conn:$($x.ip):$($x.port)"; sev='crit'; title='Your PC is talking to a suspicious server'; why="$($x.proc) is connected to $($x.ip) on port $($x.port)." } }
foreach($x in $o.inbound){ $al+=@{ key="in:$($x.ip):$($x.port)"; sev='crit'; title='Someone from the internet is connected to your PC'; why="$($x.ip) is connected through port $($x.port)." } }

# --- port scan detection (e.g. nmap), needs firewall drop logging enabled via the 'enablelog' fix ---
$logFile="$env:systemroot\System32\LogFiles\Firewall\pfirewall.log"
if(Test-Path $logFile){
  try{
    $cutoff=(Get-Date).AddSeconds(-12)
    $lines=Get-Content $logFile -Tail 500 -ErrorAction SilentlyContinue
    $hits=@{}
    foreach($ln in $lines){
      if($ln -notmatch '^\d{4}-\d{2}-\d{2}'){ continue }
      $p=$ln -split '\s+'
      if($p.Count -lt 8 -or $p[2] -ne 'DROP' -or $p[3] -ne 'TCP'){ continue }
      $ts=$null
      if(-not [DateTime]::TryParse("$($p[0]) $($p[1])",[ref]$ts)){ continue }
      if($ts -lt $cutoff){ continue }
      $src=$p[4]; $dport=$p[7]
      if(-not $hits.ContainsKey($src)){ $hits[$src]=New-Object System.Collections.Generic.HashSet[string] }
      [void]$hits[$src].Add($dport)
    }
    foreach($k in $hits.Keys){
      if($hits[$k].Count -ge 8){
        $al+=@{ key="net:scan:$k"; sev='crit'; title='Possible port scan from your Wi-Fi'; why="$k tried $($hits[$k].Count) different ports on your PC in the last few seconds. This usually means someone is scanning for open doors, for example with nmap." }
      }
    }
  } catch {}
}
# --- break-in / brute-force login attempts, needs Logon auditing enabled via the 'enablelog' fix ---
try{
  $cutoff2=(Get-Date).AddSeconds(-30)
  $events=Get-WinEvent -FilterHashtable @{LogName='Security';Id=4625;StartTime=$cutoff2} -MaxEvents 150 -ErrorAction SilentlyContinue
  if($events){
    $grp=$events | ForEach-Object {
      $x=[xml]$_.ToXml()
      ($x.Event.EventData.Data | Where-Object { $_.Name -eq 'IpAddress' }).'#text'
    } | Where-Object { $_ -and $_ -ne '-' -and $_ -ne '127.0.0.1' } | Group-Object
    foreach($g in $grp){
      if($g.Count -ge 5){
        $al+=@{ key="net:brute:$($g.Name)"; sev='crit'; title='Someone is trying to log in to this PC'; why="$($g.Name) failed to log in $($g.Count) times in the last 30 seconds. This looks like a break-in attempt." }
      }
    }
  }
} catch {}

if($Quick){
  $o.alerts=@($al)
  $o | ConvertTo-Json -Depth 5 -Compress
  return
}

# --- medium checks: skipped in quick mode ---
$o.firewall=@(Get-NetFirewallProfile | Where-Object { -not $_.Enabled } | ForEach-Object { [string]$_.Name })
$m=Get-MpComputerStatus
$o.defender=@{ ok=[bool]$m; rt=[bool]$m.RealTimeProtectionEnabled; sigAge=[int]$m.AntivirusSignatureAge }

if($Net){
  $o.net=$ni
  $cs=($ni.ssid -replace '[^\p{L}\p{N} _.:,\-]','')
  $isHome=if($HomeSsid){ $cs -eq $HomeSsid } else { [bool]($HomeGw -and $ni.gw -eq $HomeGw) }
  $o.away=[bool](($HomeSsid -or $HomeGw) -and (-not $isHome) -and $ni.gw)
  if($ni.gw -and $ni.mac){
    $dup=@(Get-NetNeighbor -AddressFamily IPv4 | Where-Object { (N $_.LinkLayerAddress) -eq (N $ni.mac) -and $_.IPAddress -ne $ni.gw -and $_.State -notin 'Unreachable','Incomplete' } | ForEach-Object { [string]$_.IPAddress })
    if($dup.Count){ $al+=@{ key="net:arp:$($dup -join ',')"; sev='crit'; title='Possible network attack: a device is pretending to be your router'; why="Another device ($($dup -join ', ')) is using your router's hardware address. Attackers do this to spy on traffic. Disconnect from this Wi-Fi." } }
    if($isHome -and $HomeMac -and ((N $ni.mac) -ne (N $HomeMac))){ $al+=@{ key="net:gwchg:$(N $ni.mac)"; sev='high'; title='Your router looks different than usual'; why='Its hardware address changed. If you did not replace or reset your router, treat this as a possible attack.' } }
  }
  if($isHome -and $HomeDns -and ($ni.dns -ne $HomeDns)){ $al+=@{ key="net:dns:$($ni.dns)"; sev='med'; title='Your Wi-Fi now uses different DNS servers'; why='Attackers change DNS to send you to fake websites. Normal after a router change or reset.' } }
  if(($ni.auth -match '(?i)open|wep') -and (-not $isHome)){ $al+=@{ key="net:open:$cs"; sev='high'; title="You're on an unsecured Wi-Fi"; why='Anyone nearby can see what you send on this network. Avoid logging in to important accounts, or use a VPN.' } }
  if($Full -and $isHome -and $ni.gw){
    foreach($pt in 23,2323,21){
      $t=New-Object Net.Sockets.TcpClient; $r=$t.BeginConnect($ni.gw,$pt,$null,$null)
      if($r.AsyncWaitHandle.WaitOne(300) -and $t.Connected){ $al+=@{ key="net:rtr:$pt"; sev='high'; title='Your router has an unsafe door open'; why="Port $pt (remote login) is open on your router. Turn it off in the router settings." } }
      $t.Close()
    }
  }
}
$o.alerts=@($al)

# --- slow checks: only in full mode ---
if($Full){
  $o.updates=[int](New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher().Search("IsInstalled=0 and Type='Software'").Updates.Count
  $o.wifi=[string]$ni.auth
  $o.devices=@(arp -a | Select-String '^\s+(\d+\.\d+\.\d+\.\d+)\s+([0-9a-f]{2}(-[0-9a-f]{2}){5})\s+dynamic' |
    ForEach-Object { @{ ip=$_.Matches[0].Groups[1].Value; mac=$_.Matches[0].Groups[2].Value } })
}
$o | ConvertTo-Json -Depth 5 -Compress

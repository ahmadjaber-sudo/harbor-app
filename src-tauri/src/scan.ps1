$o=@{}
$al=@()
$o.firewall=@(Get-NetFirewallProfile | Where-Object { -not $_.Enabled } | ForEach-Object { [string]$_.Name })
$m=Get-MpComputerStatus
$o.defender=@{ ok=[bool]$m; rt=[bool]$m.RealTimeProtectionEnabled; sigAge=[int]$m.AntivirusSignatureAge }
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
if($Full){
  $o.updates=[int](New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher().Search("IsInstalled=0 and Type='Software'").Updates.Count
  $o.wifi=[string]$ni.auth
  $o.devices=@(arp -a | Select-String '^\s+(\d+\.\d+\.\d+\.\d+)\s+([0-9a-f]{2}(-[0-9a-f]{2}){5})\s+dynamic' |
    ForEach-Object { @{ ip=$_.Matches[0].Groups[1].Value; mac=$_.Matches[0].Groups[2].Value } })
}
$o | ConvertTo-Json -Depth 5 -Compress

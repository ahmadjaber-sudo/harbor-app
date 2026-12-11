$ErrorActionPreference='SilentlyContinue'
$gw=[string](Get-NetRoute -DestinationPrefix 0.0.0.0/0 | Sort-Object RouteMetric | Select-Object -First 1).NextHop
if($gw){ $null=Test-Connection $gw -Count 1 -Quiet }
$mac=[string](Get-NetNeighbor -IPAddress $gw | Where-Object { $_.LinkLayerAddress } | Select-Object -First 1).LinkLayerAddress
$s=netsh wlan show interfaces | Select-String '^\s*SSID\s*:' | Select-Object -First 1
$ssid=if($s){ (($s.ToString()) -split ':',2)[1].Trim() } else { '' }
$a=netsh wlan show interfaces | Select-String '^\s*Authentication\s*:' | Select-Object -First 1
$auth=if($a){ (($a.ToString()) -split ':',2)[1].Trim() } else { '' }
$dns=((Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object { $_.ServerAddresses } | Select-Object -First 1).ServerAddresses) -join ','
$ni=@{ ssid=$ssid; gw=$gw; mac=$mac; dns=$dns; auth=$auth }
function N($x){ ([string]$x -replace '[-:]','').ToLower() }

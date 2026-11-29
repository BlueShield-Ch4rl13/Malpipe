/*
   Descargadores, cradles y frameworks C2.

   Las de familia piden al menos dos cadenas propias de la herramienta: con una
   sola, cualquier informe que la nombre saltaba como si fuera la muestra.
*/
rule C2_PowerShell_Download_Cradle { meta: description="Cradle de PowerShell: descarga y ejecuta en memoria" severity="high"
  strings: $d1="DownloadString" nocase $d2="DownloadData" nocase $d3="Net.WebClient" nocase $d4="Invoke-WebRequest" nocase
           $x1="IEX" fullword nocase $x2="Invoke-Expression" nocase
  condition: 1 of ($d*) and 1 of ($x*) }
rule C2_LOLBins_Download { meta: description="Descarga con binarios legitimos (LOLBins)" severity="medium"
  strings: $a="certutil -urlcache" nocase $b="certutil.exe -urlcache" nocase $c="bitsadmin /transfer" nocase $d="mshta http" nocase $e="regsvr32 /s /u /i:http" nocase
  condition: any of them }
rule C2_CobaltStrike_Beacon { meta: description="Cobalt Strike Beacon" severity="high" ref="public"
  strings: $a="beacon.dll" nocase $b="%s as %s\\%s: %d" $c="ReflectiveLoader" $d="MZARUH" $e="%s.4%08x%s"
  condition: 2 of ($a,$b,$d,$e) or ($c and 1 of ($b,$d,$e)) }
rule C2_Metasploit { meta: description="Payload Metasploit/Meterpreter" severity="high" ref="public"
  strings: $a="metsrv" $b="meterpreter" nocase $c="stdapi_" $d="ReflectiveLoader"
  condition: ($a and ($c or $d)) or ($b and $c) }
rule C2_Sliver { meta: description="Implante de Sliver" severity="high" ref="public"
  strings: $a="sliverpb" $b="SliverRPC" $c="bishopfox/sliver"
  condition: $a and 1 of ($b,$c) }
rule C2_Havoc { meta: description="Havoc framework (Demon)" severity="high" ref="public"
  strings: $a="Demon" fullword $b="havoc" nocase $c="KaynLib"
  condition: $c or (uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550 and $a and $b) }
rule Downloader_HTTP_UserAgent { meta: description="Descarga HTTP con WinInet y User-Agent antiguo codificado" severity="medium"
  strings: $ua="Mozilla/4.0 (compatible; MSIE" $a="InternetOpenA" $b="InternetOpenUrlA"
  condition: uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550 and $ua and 1 of ($a,$b) }

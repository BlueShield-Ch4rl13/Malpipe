/*
   Anti-debug, anti-VM y anti-sandbox.

   Todas exigen un PE (MZ y la firma PE en e_lfanew): estas cadenas salen en
   cualquier informe o documentacion que hable de evasion, y en texto no
   significan nada. Son capacidades, no familias: gravedad baja o media.
*/
rule AntiDbg_Common { meta: description="Comprobaciones anti-debugging" severity="low"
  strings: $a="IsDebuggerPresent" $b="CheckRemoteDebuggerPresent" $c="NtQueryInformationProcess" $d="OutputDebugString" $e="NtSetInformationThread"
  condition: uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550 and 3 of them }
rule AntiVM_Strings { meta: description="Deteccion de entorno virtual" severity="low"
  strings: $a="VMware" nocase wide ascii $b="VirtualBox" nocase wide ascii $c="VBOX" nocase $d="qemu" nocase $e="Xen" fullword $f="vmtoolsd" nocase
  condition: uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550 and 3 of them }
rule AntiSandbox_Artifacts { meta: description="Artefactos de sandbox conocidos" severity="medium"
  strings: $a="SbieDll.dll" nocase $b="cuckoomon" nocase $c="\\\\.\\pipe\\cuckoo" $d="sandboxie" nocase $e="wine_get_unix_file_name"
  condition: uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550 and 2 of them }
rule AntiVM_MAC_Address { meta: description="Prefijos MAC de hipervisores" severity="low"
  strings: $a="00:05:69" $b="00:0C:29" $c="00:50:56" $d="08:00:27"
  condition: uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550 and 2 of them }
rule AntiSandbox_Usernames { meta: description="Nombres de usuario tipicos de sandbox" severity="low"
  strings: $a="malware" nocase $b="sandbox" nocase $c="virus" nocase $d="maltest" $e="currentuser" nocase $f="john doe" nocase
  condition: uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550 and 3 of them }
rule Evasion_Sleep_Timing { meta: description="Evasion por tiempo: NtDelayExecution y medida de tiempos" severity="low"
  strings: $a="GetTickCount" $b="QueryPerformanceCounter" $c="timeGetTime" $d="NtDelayExecution"
  condition: uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550 and $d and 2 of ($a,$b,$c) }
rule Evasion_Disable_AMSI { meta: description="Parcheo de AMSI o desactivacion de Defender" severity="high"
  strings: $scan="AmsiScanBuffer" $dll="amsi.dll" nocase $vp="VirtualProtect" $mp="Set-MpPreference" nocase
           $d1="-DisableRealtimeMonitoring" nocase $d2="-DisableBehaviorMonitoring" nocase $d3="-DisableIOAVProtection" nocase
  condition: ($scan and $dll and $vp) or ($mp and 1 of ($d*)) }

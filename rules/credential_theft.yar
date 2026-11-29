/*
   Robo de credenciales y acceso a LSASS.

   Las herramientas (Mimikatz, Rubeus) solo cuentan dentro de un PE: un informe
   que las describe tiene las mismas palabras. Las ordenes de volcado (reg save,
   comsvcs MiniDump) si cuentan en un script.
*/
rule Cred_Mimikatz { meta: description="Mimikatz" severity="high" ref="public"
  strings: $a="sekurlsa" nocase $b="logonpasswords" nocase $c="kerberos::" nocase $d="gentilkiwi" nocase $e="mimikatz" nocase $f="wdigest" nocase
  condition: uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550 and 3 of them }
rule Cred_LSASS_Dump { meta: description="Volcado de memoria de LSASS" severity="medium"
  strings: $a="lsass.exe" nocase $b="MiniDumpWriteDump" $c="comsvcs.dll, MiniDump" nocase $c2="comsvcs.dll,#24" nocase $d="SeDebugPrivilege"
  condition: $c or $c2 or (uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550 and $a and $b and $d) }
rule Cred_SAM_Access { meta: description="Copia de las colmenas SAM, SYSTEM o SECURITY" severity="high"
  strings: $a="\\config\\SAM" nocase $b="\\config\\SYSTEM" nocase $c="reg save hklm\\sam" nocase $d="reg save hklm\\system" nocase $e="reg save hklm\\security" nocase
  condition: 2 of them }
rule Cred_DPAPI { meta: description="Descifrado de secretos con DPAPI y claves maestras" severity="low"
  strings: $a="CryptUnprotectData" $b="\\Microsoft\\Protect\\" nocase $c="masterkey" nocase
  condition: uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550 and all of them }
rule Cred_Kerberoast { meta: description="Herramienta de Kerberoasting o de abuso de tickets" severity="high"
  strings: $a="kerberoast" nocase $b="GetUserSPNs" nocase $c="asktgt" nocase $d="Rubeus" nocase
  condition: uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550 and 2 of them }

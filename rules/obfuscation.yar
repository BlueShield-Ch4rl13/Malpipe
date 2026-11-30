/*
   Ofuscacion y codificacion.

   FromBase64String o un bloque base64 largo estan en cualquier programa .NET,
   certificado o pagina con imagenes: solos no dicen nada. Cuentan junto a una
   orden de PowerShell codificada o a algo que decodifica y ejecuta.
*/
rule Obf_Encoded_PowerShell { meta: description="PowerShell con orden codificada o lanzado oculto" severity="high"
  strings: $ps="powershell" nocase $enc1="-EncodedCommand" nocase $enc2=" -enc " nocase $enc3=" -e JAB" $hid="-nop -w hidden" nocase
           $b64="FromBase64String" nocase $x1="IEX" fullword nocase $x2="Invoke-Expression" nocase
  condition: ($ps and (1 of ($enc*) or $hid)) or ($b64 and 1 of ($x*)) }
rule Obf_Base64_PE { meta: description="Ejecutable PE codificado en base64" severity="high"
  strings: $a="TVqQAAMAAAAEAAA" $b="TVpQAAIAAAAEAA8" $c="TVoAAAAAAAAAAAA"
  condition: any of them }
rule Obf_Long_Base64_Blob { meta: description="Bloque base64 largo que el propio fichero decodifica" severity="medium"
  strings: $blob = /[A-Za-z0-9+\/]{400,}={0,2}/
           $d1="FromBase64String" nocase $d2="base64_decode" nocase $d3="atob(" $d4="b64decode" $d5="certutil -decode" nocase
  condition: $blob and 1 of ($d*) }
rule Obf_XOR_Decode_Stub { meta: description="Bucle XOR sobre memoria que luego se hace ejecutable" severity="low"
  strings: $api="VirtualProtect" $stub = { 8B ?? ?? 30 ?? 40 }
  condition: uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550 and $api and $stub }
rule Obf_String_Stacking { meta: description="Muchas cadenas construidas byte a byte en la pila" severity="low"
  strings: $s = { C6 45 ?? ?? C6 45 ?? ?? C6 45 ?? ?? C6 45 ?? ?? }
  condition: uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550 and #s > 20 }
rule Obf_Hex_Encoded_Command { meta: description="Decodificacion con certutil" severity="medium"
  strings: $c="certutil" nocase $a=" -decode " nocase $b=" -decodehex " nocase
  condition: $c and 1 of ($a,$b) }

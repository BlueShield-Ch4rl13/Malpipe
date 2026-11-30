/*
   Ransomware: indicadores genericos y de familia (fuentes publicas).

   Las reglas de familia piden un ejecutable y al menos dos cadenas de la
   familia. Antes bastaba con que apareciera "LockBit" o "revil" en cualquier
   fichero, tambien en un informe o una noticia, y el resultado era "malware
   de la familia X". Son indicios: la atribucion fiable es la familia que
   identifica el sandbox.
*/
rule Ransom_Note_Generic { meta: description="Nota de rescate" severity="high"
  strings: $c1="your files have been encrypted" nocase wide ascii $c2="your files are encrypted" nocase wide ascii
           $c3="all of your files" nocase wide ascii $c4="have been encrypted" nocase wide ascii
           $p1=".onion" nocase wide ascii $p2="tor browser" nocase wide ascii $p3="bitcoin" nocase wide ascii $p4="personal id" nocase wide ascii
           $a1="do not rename" nocase wide ascii $a2="do not try to" nocase wide ascii $a3="will be lost" nocase wide ascii $a4="permanently" nocase wide ascii
  condition: 1 of ($c*) and 2 of ($p*) and 1 of ($a*) }
rule Ransom_Shadow_Deletion { meta: description="Borra las copias de sombra o desactiva la recuperacion" severity="high"
  strings: $a="vssadmin delete shadows" nocase wide ascii $a2="vssadmin.exe delete shadows" nocase wide ascii
           $b="shadowcopy delete" nocase wide ascii $c="recoveryenabled no" nocase wide ascii
           $d="wbadmin delete catalog" nocase wide ascii $e="resize shadowstorage" nocase wide ascii
           $f="Win32_ShadowCopy" nocase wide ascii $g=".Delete()" wide ascii
  condition: any of ($a,$a2,$b,$c,$d,$e) or ($f and $g) }
rule Ransom_Crypto_APIs { meta: description="APIs de cifrado y recorrido de ficheros" severity="low"
  strings: $a="CryptEncrypt" $b="CryptGenKey" $c="CryptAcquireContext" $f="BCryptEncrypt" $d="FindFirstFile" $e="FindNextFile"
  condition: uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550 and 1 of ($a,$b,$c,$f) and $d and $e }
rule Ransom_WannaCry { meta: description="Indicadores de WannaCry" severity="high" ref="public"
  strings: $a="WanaCrypt0r" nocase wide ascii $b="WNcry@2ol7" $c="taskdl.exe" $d="@WanaDecryptor@" nocase wide ascii $e="mssecsvc.exe" $f="tasksche.exe"
  condition: uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550 and 2 of them }
rule Ransom_LockBit { meta: description="Indicadores de LockBit" severity="high" ref="public"
  strings: $a="LockBit" nocase wide ascii $b="Restore-My-Files.txt" nocase wide ascii $c=".lockbit" wide ascii $d="lockbitsupp" nocase wide ascii
  condition: uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550 and 2 of them }
rule Ransom_Conti { meta: description="Indicadores de Conti" severity="high" ref="public"
  strings: $a="CONTI_README.txt" nocase wide ascii $b="R3ADM3.txt" wide ascii $c=".CONTI" wide ascii
  condition: uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550 and 2 of them }
rule Ransom_REvil { meta: description="Indicadores de REvil/Sodinokibi" severity="high" ref="public"
  strings: $a="Sodinokibi" nocase wide ascii $b="-nolan" wide ascii $c="revil" nocase wide ascii
  condition: uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550 and 2 of them }
rule Ransom_BlackCat { meta: description="Indicadores de BlackCat/ALPHV" severity="high" ref="public"
  strings: $a="ALPHV" wide ascii $b="RECOVER-" wide ascii $c="blackcat" nocase wide ascii $d="access-token" wide ascii
  condition: uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550 and 2 of them }
rule Ransom_Phobos { meta: description="Indicadores de Phobos" severity="high" ref="public"
  strings: $nota="info.hta" wide ascii $ext=".phobos" nocase wide ascii $id=".id[" wide ascii
  condition: uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550 and $nota and ($ext or $id) }
rule Ransom_STOP_Djvu { meta: description="Indicadores de STOP/Djvu" severity="high" ref="public"
  strings: $nota="_readme.txt" wide ascii $b="djvu" nocase wide ascii $c="personal ID" nocase wide ascii $d="IsNotAutoStart" wide ascii
  condition: uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550 and $nota and 1 of ($b,$c,$d) }

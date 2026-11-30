/*
   Documentos maliciosos.

   Anclados al formato: OLE (D0 CF 11 E0) para Word y Excel antiguos y RTF
   ("{\rt" al principio). En un .docx o un .xlsm las macros van comprimidas
   dentro del ZIP y estas cadenas no se ven: eso lo cubre el analisis
   dinamico, no YARA. Antes bastaba con la palabra "AutoOpen" en cualquier
   fichero, tambien en un texto que hablara de macros.
*/
rule Maldoc_VBA_AutoExec { meta: description="Macro VBA con auto-ejecucion" severity="high"
  strings: $a="Auto_Open" nocase $b="AutoOpen" nocase $c="Document_Open" nocase $d="Workbook_Open" nocase $e="Auto_Close" nocase $vba="VBA" wide ascii
  condition: uint32(0) == 0xE011CFD0 and $vba and 1 of ($a,$b,$c,$d,$e) }
rule Maldoc_VBA_Shell { meta: description="Macro VBA que ejecuta comandos" severity="high"
  strings: $a="Shell(" nocase $b="WScript.Shell" nocase $c="CreateObject" nocase $d="powershell" nocase $e="cmd.exe" nocase
  condition: uint32(0) == 0xE011CFD0 and 1 of ($a,$b) and 1 of ($c,$d,$e) }
rule Maldoc_RTF_EquationEditor { meta: description="RTF con exploit de Equation Editor (CVE-2017-11882)" severity="high" ref="public"
  strings: $a="\\objupdate" $b="Equation.3" nocase
           $c="02ce020000000000c000000000000046" nocase   // CLSID {0002CE02-...-000000000046} en hex
           $d="4571756174696f6e2e33" nocase               // "Equation.3" en hex dentro de objdata
  condition: uint32(0) == 0x74725C7B and 2 of them }
rule Maldoc_Excel4_Macro { meta: description="Macro Excel 4.0 (XLM)" severity="high"
  strings: $a="=CALL(" nocase $b="=EXEC(" nocase $c="=REGISTER(" nocase $d="Auto_Open" nocase
  condition: uint32(0) == 0xE011CFD0 and 2 of them }
rule Maldoc_DDE { meta: description="Campo DDE que ejecuta un programa" severity="medium"
  strings: $a="DDEAUTO" nocase $b="DDE " $c="!cmd" nocase $d="powershell" nocase
  condition: (uint32(0) == 0xE011CFD0 or uint32(0) == 0x74725C7B) and ($a or ($b and 1 of ($c,$d))) }
rule Maldoc_OLE_Header { meta: description="Documento OLE con proyecto VBA" severity="low"
  strings: $vba="VBA" wide ascii $proj="PROJECT" wide ascii
  condition: uint32(0) == 0xE011CFD0 and $vba and $proj }

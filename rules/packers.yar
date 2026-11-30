import "pe"
/*
   Empaquetadores y protectores. Uso defensivo.

   Se miran los nombres de seccion con el modulo pe en vez de buscar ".aspack"
   o "Enigma" en cualquier parte del fichero, que tambien salia en documentos y
   en programas que solo los nombran. Ser un empaquetador no es malicioso:
   gravedad baja o media.
*/
rule Packer_UPX { meta: description="Empaquetado con UPX" severity="low"
  strings: $magic="UPX!"
  condition: pe.is_pe and ((for any s in pe.sections : (s.name == "UPX0")) and (for any s in pe.sections : (s.name == "UPX1")) or $magic) }
rule Packer_ASPack { meta: description="Empaquetado con ASPack" severity="low"
  condition: pe.is_pe and for any s in pe.sections : (s.name == ".aspack" or s.name == ".adata") }
rule Packer_Themida { meta: description="Protegido con Themida/WinLicense" severity="medium"
  strings: $a="Themida" nocase wide ascii $b="WinLicense" nocase wide ascii
  condition: pe.is_pe and ((for any s in pe.sections : (s.name == ".themida" or s.name == ".winlice")) or ($a and $b)) }
rule Packer_VMProtect { meta: description="Protegido con VMProtect" severity="medium"
  condition: pe.is_pe and for any s in pe.sections : (s.name == ".vmp0" or s.name == ".vmp1" or s.name == ".vmp2") }
rule Packer_MPRESS { meta: description="Empaquetado con MPRESS" severity="low"
  condition: pe.is_pe and for any s in pe.sections : (s.name == ".MPRESS1" or s.name == ".MPRESS2") }
rule Packer_PECompact { meta: description="Empaquetado con PECompact" severity="low"
  strings: $a="PECompact2"
  condition: pe.is_pe and $a }
rule Packer_Enigma { meta: description="Protegido con Enigma Protector" severity="medium"
  condition: pe.is_pe and for any s in pe.sections : (s.name == ".enigma1" or s.name == ".enigma2") }
rule Packer_FSG { meta: description="Empaquetado con FSG" severity="low"
  strings: $a="FSG!"
  condition: pe.is_pe and $a in (0..0x400) }
rule Packer_NsPack { meta: description="Empaquetado con NsPack" severity="low"
  condition: pe.is_pe and for any s in pe.sections : (s.name == ".nsp0" or s.name == ".nsp1" or s.name == ".nsp2") }
rule Packer_Obsidium { meta: description="Protegido con Obsidium" severity="medium"
  strings: $a="Obsidium" nocase
  condition: pe.is_pe and $a }
rule Packer_DotNet_ConfuserEx { meta: description=".NET ofuscado con ConfuserEx" severity="medium"
  strings: $a="ConfusedByAttribute" $b="ConfuserEx" nocase
  condition: pe.is_pe and pe.imports("mscoree.dll") and ($a or $b) }
rule Packer_DotNet_SmartAssembly { meta: description=".NET ofuscado con SmartAssembly" severity="low"
  strings: $a="SmartAssembly.Attributes" $b="PoweredByAttribute"
  condition: pe.is_pe and pe.imports("mscoree.dll") and all of them }

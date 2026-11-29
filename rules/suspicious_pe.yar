import "pe"
/*
   Rasgos de PE sospechosos (modulo pe de YARA).

   Son pistas, no veredictos. Cambios: los .NET ya no salen como "pocos
   imports" (todos importan solo mscoree.dll); "pocos imports" y "LoadLibrary
   con pocos imports" eran la misma senal y ahora es una regla; los imports de
   inyeccion ya los mira Inj_Classic_RemoteThread; el overlay solo cuenta si el
   fichero no esta firmado (la firma Authenticode va al final y YARA la ve como
   overlay); y "se hace pasar por Microsoft" mira el CompanyName de la version,
   no la cadena en cualquier parte. Los binarios de Windows firmados por
   catalogo (sin firma dentro del fichero) tambien cumplen PE_Fake_Microsoft:
   compruebalo antes de darlo por bueno.
*/
rule PE_Section_RWX { meta: description="Seccion con escritura y ejecucion (RWX)" severity="medium"
  condition: pe.is_pe and for any s in pe.sections : ( (s.characteristics & pe.SECTION_MEM_WRITE) and (s.characteristics & pe.SECTION_MEM_EXECUTE) ) }
rule PE_Imports_Minimos { meta: description="Pocos imports y resolucion dinamica de APIs (indicio de empaquetado)" severity="low"
  condition: pe.is_pe and not pe.imports("mscoree.dll")
    and pe.number_of_imported_functions > 0 and pe.number_of_imported_functions < 15
    and pe.imports("kernel32.dll", "GetProcAddress")
    and (pe.imports("kernel32.dll", "LoadLibraryA") or pe.imports("kernel32.dll", "LoadLibraryW")
         or pe.imports("kernel32.dll", "LoadLibraryExA") or pe.imports("kernel32.dll", "LoadLibraryExW")) }
rule PE_Overlay_Present { meta: description="Datos anexos tras la ultima seccion en un PE sin firmar" severity="low"
  condition: pe.is_pe and pe.overlay.size > 0 and pe.number_of_signatures == 0 }
rule PE_Fake_Microsoft { meta: description="Dice ser de Microsoft y no lleva firma" severity="medium"
  condition: pe.is_pe and pe.version_info["CompanyName"] contains "Microsoft" and pe.number_of_signatures == 0 }

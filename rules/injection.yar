/*
   Inyeccion de codigo y evasion en memoria.

   Son imports que tambien usan depuradores, antivirus y herramientas de
   sistema: capacidades, no veredictos. Todas exigen un PE. La antigua
   Inj_DynamicAPI_Resolution (GetProcAddress + LoadLibrary + GetModuleHandle)
   salia en casi cualquier ejecutable y se ha quitado.
*/
rule Inj_Classic_RemoteThread { meta: description="Inyeccion clasica en proceso remoto" severity="medium"
  strings: $a="VirtualAllocEx" $b="WriteProcessMemory" $c="CreateRemoteThread"
  condition: uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550 and all of them }
rule Inj_Process_Hollowing { meta: description="Process hollowing (RunPE)" severity="high"
  strings: $a="NtUnmapViewOfSection" $b="ZwUnmapViewOfSection" $c="SetThreadContext" $d="ResumeThread" $e="CreateProcess" nocase $f="WriteProcessMemory"
  condition: uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550 and ($a or $b) and $c and $d and $e and $f }
rule Inj_APC_QueueUserAPC { meta: description="Inyeccion por APC" severity="medium"
  strings: $a="QueueUserAPC" $b="NtQueueApcThread" $c="VirtualAllocEx" $d="WriteProcessMemory"
  condition: uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550 and ($a or $b) and $c and $d }
rule Inj_Reflective_DLL { meta: description="Carga reflectiva de DLL" severity="medium"
  strings: $a="ReflectiveLoader" $b="LoadRemoteLibraryR"
  condition: uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550 and any of them }
rule Inj_SetWindowsHook { meta: description="Hook global de teclado o raton" severity="low"
  strings: $a="SetWindowsHookEx" $b="CallNextHookEx" $c="GetAsyncKeyState"
  condition: uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550 and all of them }
rule Inj_Doppelganging { meta: description="Process Doppelganging (TxF)" severity="high"
  strings: $a="CreateTransaction" $b="CreateFileTransacted" $c="NtCreateProcessEx" $d="RollbackTransaction" $e="NtCreateSection"
  condition: uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550 and $b and $c and 2 of ($a,$d,$e) }
rule Inj_EarlyBird { meta: description="Early Bird: proceso creado suspendido, APC y reanudacion" severity="high"
  strings: $a="NtQueueApcThread" $a2="QueueUserAPC" $b="CreateProcess" nocase $c="ResumeThread" $d="VirtualAllocEx" $e="WriteProcessMemory"
  condition: uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550 and ($a or $a2) and $b and $c and $d and $e }

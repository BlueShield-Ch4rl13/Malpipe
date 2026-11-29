/*
   Mecanismos de persistencia.

   Las rutas de persistencia salen en instaladores, en herramientas de
   administracion (Autoruns las nombra todas) y en cualquier texto que las
   explique, asi que se pide algo mas que la ruta: la API que la escribe, el
   comando que la crea o la pieza que la hace funcionar. Antes
   Persist_Scheduled_Task saltaba con "\Microsoft\Windows\", que esta en casi
   cualquier programa de Windows, y Persist_AppInit_IFEO con la palabra
   "Debugger".
*/
rule Persist_Run_Keys { meta: description="Escribe en las claves Run del registro" severity="medium"
  strings: $k="\\CurrentVersion\\Run" nocase wide ascii $api1="RegSetValueEx" $api2="RegCreateKeyEx"
  condition: uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550 and $k and 1 of ($api*) }
rule Persist_Service { meta: description="Crea un servicio de Windows" severity="low"
  strings: $a="CreateServiceA" $b="CreateServiceW" $c="OpenSCManager"
  condition: uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550 and ($a or $b) and $c }
rule Persist_Scheduled_Task { meta: description="Crea una tarea programada" severity="medium"
  strings: $a="schtasks /create" nocase wide ascii $b="schtasks.exe /create" nocase wide ascii $c="Register-ScheduledTask" nocase wide ascii
  condition: any of them }
rule Persist_WMI_Subscription { meta: description="Persistencia por suscripcion de eventos WMI" severity="high"
  strings: $a="__EventFilter" nocase wide ascii $b="CommandLineEventConsumer" nocase wide ascii $b2="ActiveScriptEventConsumer" nocase wide ascii
           $c="__FilterToConsumerBinding" nocase wide ascii
  condition: $c and ($a or $b or $b2) }
rule Persist_Startup_Folder { meta: description="Copia algo a la carpeta de inicio" severity="low"
  strings: $a="\\Start Menu\\Programs\\Startup" nocase wide ascii $b="shell:startup" nocase wide ascii
  condition: uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550 and any of them }
rule Persist_Winlogon { meta: description="Toca Userinit o Shell de Winlogon" severity="medium"
  strings: $a="\\Winlogon" nocase wide ascii $b="Userinit" nocase wide ascii $c="explorer.exe," nocase wide ascii
  condition: $a and ($b or $c) }
rule Persist_AppInit_IFEO { meta: description="Persistencia por AppInit_DLLs o por Debugger en IFEO" severity="medium"
  strings: $a="AppInit_DLLs" nocase wide ascii $b="Image File Execution Options" nocase wide ascii $c="Debugger" wide ascii
  condition: $a or ($b and $c) }

/*
   Infostealers y RATs: indicadores publicos.

   Todas piden un ejecutable (salvo el ladron de tokens de Discord, que suele
   ser un script y se reconoce por la expresion del token). Se han quitado
   cadenas que estan en programas normales: "cmd.exe /c ping", "Pastebin",
   "Authorization", "smtp" y "\soft\". Las cadenas van tambien en UTF-16
   (wide) porque los .NET guardan asi sus textos. Las reglas de familia son
   indicios: la atribucion fiable es la del sandbox o la de la configuracion
   extraida.
*/
rule Stealer_Browser_Paths { meta: description="Lee los datos guardados de varios navegadores" severity="medium"
  strings: $a="\\Google\\Chrome\\User Data" nocase wide ascii $b="Login Data" wide ascii $c="\\Mozilla\\Firefox\\Profiles" nocase wide ascii
           $d="logins.json" wide ascii $e="cookies.sqlite" wide ascii $f="\\Microsoft\\Edge\\User Data" nocase wide ascii
  condition: uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550 and 3 of them }
rule Stealer_Crypto_Wallets { meta: description="Busca carteras de criptomonedas de varias aplicaciones" severity="high"
  strings: $a="wallet.dat" nocase wide ascii $b="\\Electrum\\wallets" nocase wide ascii $c="\\Exodus\\exodus.wallet" nocase wide ascii
           $d="\\Ethereum\\keystore" nocase wide ascii $e="nkbihfbeogaeaoehlefnkodbefgpgknn" wide ascii   // extension de MetaMask
           $f="\\atomic\\Local Storage\\leveldb" nocase wide ascii $g="\\Armory\\" nocase wide ascii
  condition: uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550 and 3 of them }
rule Stealer_Discord_Token { meta: description="Robo de tokens de Discord" severity="high"
  strings: $db="\\discord\\Local Storage\\leveldb" nocase wide ascii
           $re1="[\\w-]{24}\\.[\\w-]{6}\\.[\\w-]{27}" wide ascii $re2="mfa\\.[\\w-]{84}" wide ascii
           $api1="discord.com/api" nocase wide ascii $api2="discordapp.com/api" nocase wide ascii
  condition: $db and (1 of ($re*) or (uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550 and 1 of ($api*))) }
rule RAT_AsyncRAT { meta: description="AsyncRAT" severity="high" ref="public"
  strings: $a="AsyncRAT" nocase wide ascii $b="AsyncClient" wide ascii $c="get_ActivatePong" $d="get_SslClient" $e="Stub.exe" wide ascii
  condition: uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550 and 2 of them }
rule RAT_njRAT { meta: description="njRAT/Bladabindi" severity="high" ref="public"
  strings: $sep="|'|'|" wide ascii $a="njrat" nocase wide ascii $b="netsh firewall add allowedprogram" nocase wide ascii
  condition: uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550 and $sep and ($a or $b) }
rule RAT_Remcos { meta: description="Remcos RAT" severity="high" ref="public"
  strings: $a="Remcos" wide ascii $b="Mutex_RemWatchdog" wide ascii $c="Remcos_Mutex_Inj" wide ascii $d="Breaking-Security" nocase wide ascii $e="BreakingSecurity" nocase wide ascii
  condition: uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550 and $a and 1 of ($b,$c,$d,$e) }
rule RAT_QuasarRAT { meta: description="Quasar RAT" severity="high" ref="public"
  strings: $a="Quasar" wide ascii $b="get_Keylogger" $c="DoUploadAndExecute" wide ascii $d="DoDownloadAndExecute" wide ascii
  condition: uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550 and $a and 1 of ($b,$c,$d) }
rule RAT_NanoCore { meta: description="NanoCore RAT" severity="high" ref="public"
  strings: $a="NanoCore" nocase wide ascii $b="ClientPlugin" wide ascii $c="PluginCommand" wide ascii
  condition: uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550 and $a and 1 of ($b,$c) }
rule Stealer_RedLine { meta: description="RedLine Stealer" severity="high" ref="public"
  strings: $a="RedLine" nocase wide ascii $b="ScanBrowsers" wide ascii $c="ScannedWallets" wide ascii
  condition: uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550 and 2 of them }
rule Stealer_AgentTesla { meta: description="Agent Tesla" severity="high" ref="public"
  strings: $a="AgentTesla" nocase wide ascii $b="get_KeyLoggerEnabled" $c="IELibrary.dll" wide ascii
  condition: uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550 and 2 of them }
rule Stealer_Lumma_Vidar { meta: description="Lumma o Vidar stealer" severity="high" ref="public"
  strings: $a="lumma" nocase wide ascii $b="vidar" nocase wide ascii $c="c2sock" wide ascii
  condition: uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550 and 2 of them }

/*
   Webshells (puertas traseras en servidores web).

   Se busca la entrada del usuario pasada a algo que ejecuta. Antes
   Webshell_PHP_System saltaba con cualquier PHP que usara $_POST en un sitio
   y system() en otro, que es casi cualquier aplicacion PHP.
*/
rule Webshell_PHP_Eval { meta: description="PHP que evalua lo que llega en la peticion" severity="high"
  strings: $re = /(eval|assert)\s*\(\s*(@\s*)?(base64_decode\s*\(\s*|gzinflate\s*\(\s*|str_rot13\s*\(\s*)*\$_(POST|GET|REQUEST|COOKIE)\s*\[/ nocase
  condition: $re }
rule Webshell_PHP_System { meta: description="PHP que ejecuta en el sistema lo que llega en la peticion" severity="high"
  strings: $re = /(system|shell_exec|passthru|exec|popen|proc_open|pcntl_exec)\s*\(\s*(@\s*)?\$_(POST|GET|REQUEST|COOKIE)\s*\[/ nocase
           $bt = /`\s*\$_(POST|GET|REQUEST|COOKIE)\s*\[[^\]]+\]\s*`/
  condition: $re or $bt }
rule Webshell_China_Chopper { meta: description="China Chopper (ASPX)" severity="high" ref="public"
  strings: $a="eval(Request.Item[" nocase $b=/eval\s*\(\s*Request\s*\[\s*["'][^"']+["']\s*\]\s*,\s*["']unsafe["']\s*\)/ nocase
  condition: any of them }
rule Webshell_ASPX { meta: description="ASP/ASPX que ejecuta comandos con lo que llega en la peticion" severity="high"
  strings: $asp="<%"
           $x1="WScript.Shell" nocase $x2="Process.Start" nocase $x3="cmd.exe" nocase $x4="ProcessStartInfo" nocase
           $in1="Request.Form" nocase $in2="Request.QueryString" nocase $in3="Request.Item" nocase $in4=/Request\s*\[/ nocase
  condition: $asp and 1 of ($x*) and 1 of ($in*) }
rule Webshell_JSP { meta: description="JSP que ejecuta comandos con lo que llega en la peticion" severity="high"
  strings: $jsp="<%" $a="Runtime.getRuntime().exec" $b="getParameter" $c="ProcessBuilder"
  condition: $jsp and $b and ($a or $c) }

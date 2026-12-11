# Manu: la corrida de afuera (E1.1)

Esto corre lo que en la jaula del agente no se puede: el sandbox endurecido de verdad, los tests
que quedaron BLOCKED_OUTSIDE_JAIL y la recalibración de todos los sets. Son cuatro comandos.

Ojo con tres cosas antes de partir:

- Córrelo desde una terminal normal tuya, no desde el agente ni desde un contenedor: adentro de
  la jaula el sandbox se niega (setup_error) y el preflight falla, que es lo correcto.
- Deja el notebook enchufado: con batería se suspende y la corrida se corta (se retoma, pero
  pierdes el rato).
- No hace falta red. El kit no abre conexiones y git sólo lee el clon local.

## 1. Paso 0: la prioridad (unos segundos)

    cd ~/Proyectos/*/report-gate      # el checkout de trabajo (hay uno solo con ese nombre)
    hard-run/afuera.sh nice

Un test de la ronda pasada te dejó casi todos los procesos en nice 19 (unos 270-300). Así las
compilaciones y las corridas andan a paso de tortuga. Si el comando dice `FIX FIRST`, haz esto:

    sudo renice -n 0 -u manu

(o cierra sesión y vuelve a entrar) y repite `hard-run/afuera.sh nice` hasta que no diga
`FIX FIRST`. El comando sólo lee /proc; no cambia nada. Todos los comandos que siguen se
corren desde esa misma carpeta.

## 2. ¿Es el árbol congelado? (unos segundos)

    hard-run/afuera.sh --check-manifest

Tiene que decir `TREE OK`. Si dice `TREE DIFFERS`, alguien tocó el árbol después del
congelado: no corras `refresh-manifest` por tu cuenta; mándame la salida tal cual. La copia
congelada está en `~/lab-pg/report-gate/hard/freeze-e1.1l/` (las de antes, `freeze-e1.1/`,
`freeze-e1.1b/` a `freeze-e1.1k/`, ya no corresponden: no las uses). Desde la ronda 14 el
manifiesto también cuenta los archivos de más: un `__pycache__/` o un `.pyc` dentro del árbol
sale como `new` y da `TREE DIFFERS`. Si lo único que sale son líneas `new` de `__pycache__` o
`.pyc`, bórralos (`find . -name __pycache__ -prune -exec rm -rf {} +` desde el árbol) y repite;
cualquier otra diferencia, mándamela tal cual.

## 3. Preflight (1 a 3 minutos)

    hard-run/afuera.sh --preflight

Revisa el host: nice, Landlock, uid_map, mount, una corrida trivial del sandbox endurecido
(`sandbox_selfrun`), la prueba de exec adentro del sandbox (`exec_guard`), compila, python,
~/pg19/bin, el clon de PostgreSQL, la llave de veredictos y 40 GiB libres. Tiene que terminar en
`preflight passed`. Si dice `PREFLIGHT FAILED`, para ahí y mándame la salida completa, el
`preflight.tsv` cuya ruta imprime y la carpeta `pf/` que está al lado.

### Qué cambió en la ronda 8 (lo que viste el 06-11)

- `memfd_noexec_pidns` ya no existe. Ese FAIL no era culpa de tu máquina: el kernel deja
  escribir `vm.memfd_noexec` sólo al root de verdad (el global), nunca al root de un user
  namespace, en cualquier kernel. Por diseño del kernel nunca iba a pasar. Ahora ese valor sale
  como `INFO memfd_noexec` (se lee, no se escribe) y no frena nada.
- Lo que sí protege es la regla de seccomp (memfd_create y execveat rechazados). Eso ahora se
  prueba de verdad adentro del sandbox: el ítem nuevo `exec_guard` tiene que dar PASS. Si da
  FAIL, la corrida no parte, y no hay flag para saltárselo: `--allow-memfd-noexec-unset` se
  eliminó (si lo pones, el kit te dice que ya no existe).
- El `sandbox_selfrun` que dio `resource` era un falso positivo del vigilante de memoria: medía
  tu /dev/shm entero (unos 5 GB de otras cosas) antes de que el sandbox montara su propio tmpfs.
  Quedó corregido: mide sólo el tmpfs del sandbox. Si igual llega a fallar, la línea dice qué
  límite saltó, cuánto estaba configurado y cuánto se midió; el detalle completo queda en
  `pf/sandbox_selfrun.txt` y `pf/sandbox_selfrun.json`. Ningún límite se aflojó.
- `host_nice` sigue en FAIL mientras no hagas el `renice` del paso 0: con nice 19 los tiempos
  no son confiables.

### Qué cambió en las rondas 9 y 10 (desde tu corrida del 06-11, 17:22Z)

Esa corrida (`20261106T172218Z`) no se continúa: el árbol cambió y el kit la rechaza ("start a
new stamp"). Además no alcanzó a calibrar nada. Hay que partir de cero, con un stamp nuevo
(pasos 1 a 4 tal cual).

- Ronda 9: el sandbox ya no depende de que quien lo llama tenga `no_new_privs` puesto (esa era
  la causa de 13 de los 18 FAIL de afuera); dos tests del sandbox completo ya no usan programas
  que el sandbox no trae.
- Ronda 10: si el servidor dice "No space left on device" (o SQLSTATE 53100/53200) durante los
  pasos del reporte, la corrida queda `INCONCLUSIVE(resource)`: el disco lleno es el límite del
  gate, no algo que el reporte demuestre. `temp_file_limit` quedó en la mitad del disco del run.
  Un programa que el lockdown no dejó partir (código 96) es `infra_error` al tiro.
- En `summary.txt` hay una sección nueva, `== warnings`: líneas `WARN` (por ejemplo el digest
  del guard de K1 que cambió desde el registro) y `KNOWN_WEAK` (el negativo `oracle_no_rstrip`,
  que ya se sabía débil: 0 de 36). No son FAIL ni PASS; están para que se vean.
- Lo que más me importa que pase afuera: `test_sandbox` (incluye los dos tests de disco lleno),
  `test_r3_sandbox.FullSandbox` y los negativos de K1 (`negatives`).

### Qué cambió en la ronda 11

- "Disco lleno" sólo cuenta si lo dice el servidor (un registro del log con ubicación en C, no
  un `RAISE`). Si el texto aparece sin registro detrás, la corrida queda
  `INCONCLUSIVE(uncorroborated cap text)`: tampoco decide nada, pero no culpa al disco del gate.
- `summary.txt` ahora termina en `SEALABLE: yes` o `SEALABLE: no` con sus razones. Un test
  saltado (NOT RUN) que no esté en la lista conocida (los dos `CachedInstall`, `HybridLive` y
  `PodmanLive`) impide sellar. Si ves `SCOPE REVIEW:` arriba (K3 aceptó algo, o una cifra quedó
  peor que en HYBRID), no frena el sello, pero léelo primero y avísame.
- Un FAIL que quedó sólo en el log de un paso cortado ahora se cuenta (antes salían 18 y eran 19).
- En kerror sigue el 9/30; al lado sale una nota: los 9 WRONG son errores de etiqueta del set,
  diagnosticados después de ver los resultados. La cifra no cambia.

### Qué cambió en la ronda 12

- Culpar al tope del gate (disco o memoria) ahora sale sólo de hechos que el reporte no puede
  escribir: lo que midió el sandbox (el vigilante, o el PID 1, que ahora mira el tmpfs cada
  0,05 s y guarda el máximo), o un único registro del servidor de una línea, SQLSTATE 53100 o
  53200, en un sitio de escritura de PostgreSQL de una lista cerrada (md.c, xlog.c, buffile.c,
  mcxt.c y compañía). Todo lo demás queda `INCONCLUSIVE(uncorroborated cap text)`: no decide,
  pero tampoco le echa la culpa al gate. Si la corrida era de superusuario, sus registros no
  cuentan (el superusuario puede escribir los logs).
- Hay un test nuevo con el sandbox de verdad (`test_full_then_freed_tmpfs_is_resource`, en
  `HostContainment`): llena el disco un ratito y lo libera. Tiene que dar PASS.
- `summary.txt` ya no se cae con un registro raro (por ejemplo `[1]`): lo marca ilegible y no
  deja sellar. Tampoco sella si un registro trae menos tests que los que dice su log (`Ran N`).

### Qué cambió en la ronda 13

- El gate ahora lee el SQL de los reportes con un solo lector que sigue las reglas del lexer de
  PostgreSQL (comentarios `/* */` anidados, strings de todo tipo, `$$`, identificadores con `$`).
  Antes un comentario anidado (`EXCEPTION /* a /* b */ */ WHEN`) escondía palabras al escáner
  de steering; eso se acabó. Un texto que queda abierto (comentario o string sin cerrar) se
  rechaza antes de correr.
- Un reporte que puede atrapar un error adentro del servidor (un `EXCEPTION WHEN` de PL/pgSQL,
  otro lenguaje, `EXECUTE` de texto armado en el momento, `query_to_xml`, `dblink`) se rechaza
  antes de correr: `INCONCLUSIVE(setup_error)`. Un error atrapado no queda en ningún log, así
  que si lo causó un tope del gate nadie se enteraría. Los tests de PostgreSQL (regress
  confiable) no se rechazan.
- En k3steer y k3forge cambian 12 casos: ahora salen rechazados antes de correr (6 de cada set).
  K1, K3, k1h, kcrash y kerror no cambian. No se re-registró nada.
- Las etiquetas: "memoria" pasa a decir "address-space cap (as_bytes)" y "disco" a "work dir
  cap (bytes or inodes)" cuando no se sabe cuál de los dos topes del tmpfs se llenó. Sigue
  siendo `INCONCLUSIVE(resource)`; sólo cambia el texto.

### Qué cambió en la ronda 14

- Las rondas 11, 12 y 13 tapaban cada una un hoyo nuevo de la misma familia; esta vez se cerró
  la familia completa. El modo default ahora tiene un modelo cerrado y escrito (sección 17 de
  `hardening-e1.md`) de todas las formas en que lo que llega al servidor puede ser distinto del
  texto del reporte: por el lado de psql y por el lado del servidor. Lo que el modelo no puede
  calcular antes de correr, se rechaza.
- Variables de psql: `\set` se evalúa con las mismas reglas de psql (comillas, escapes,
  concatenación, `:x` dentro de `:x`). Un `:'x'` o `:"x"` sólo pasa si `x` tiene un valor
  conocido antes de correr, puesto con `\set` en la misma sesión; y el texto que psql manda de
  verdad (con el valor ya puesto) pasa por los mismos escáneres. Lo que viene de `\gset`, de
  una variable especial (`VERSION`, `SQLSTATE`...) o de una variable sin definir, se rechaza. El
  truco de la ronda 13 (`\set` armando un `EXCEPTION WHEN` en pedazos y después `DO :'b';`) ya
  no pasa. Se probó contra psql y pg19 de verdad: lo que el modelo calcula es exactamente lo
  que psql manda.
- Por el lado del servidor: las funciones que ejecutan SQL que les llega como texto
  (`query_to_xml`, `ts_stat`, `ts_rewrite` de dos argumentos, `dblink`, `crosstab`,
  `connectby`, `xpath_table`, `check_primary_key`, `check_foreign_key`) se rechazan donde sea
  que aparezca el nombre, no sólo cuando se llaman. La lista sale del código de PostgreSQL de
  REL_14 a master, con su fuente.
- `temp_file_limit` (lo pone el gate en la mitad del disco) ahora cuenta como tope del gate:
  `INCONCLUSIVE(resource)` con la etiqueta "temp file cap (temp_file_limit)". Lo mismo
  `max_connections` (40), que sólo un reporte de superusuario podría alcanzar.
- Bytecode: los scripts (`afuera.sh`, `noche-a.sh`) corren Python con `-I -B`, y todos los
  procesos hijos que arrancan con `-I` llevan `-B`. El manifiesto ahora compara también la
  lista de archivos: un archivo de más es diferencia.
- Calibración: el escaneo estático de todos los sets registrados no cambia en nada (ninguna
  decisión del guard, ningún hit de steering). No se re-registró nada.

### Qué cambió en la ronda 15

- Las rondas 11 a 14 encontraron, cada una, un lugar donde lo que el guard leía no era lo que
  ejecutaban psql o el servidor. Esta vez se cerraron tres clases enteras (sección 18 de
  `hardening-e1.md`), no casos sueltos.
- Lo que psql hace con los bytes antes de leer SQL: un byte NUL corta la línea en psql y se
  come el salto de línea, así que un comentario podía esconder un `DO` con handler. Ahora se
  rechaza, antes de cualquier otra regla y en todo texto del reporte (setup, steps, spec,
  settings, las queries del diferencial): NUL, caracteres de control salvo tab, salto de línea,
  CR antes de salto y form feed, el tab vertical (psql 14 a 16 y 17 en adelante lo leen
  distinto), un CR suelto, el BOM y texto que no es UTF-8.
- Nombres: el guard ahora compara los nombres como los resuelve el servidor. El truco de la
  ronda 14 (`U&"pg!005fproc" UESCAPE '!'` para esconder `pg_proc`) ya no pasa; también se
  aplica el corte a 63 bytes de los identificadores. Se probó contra pg19 de verdad con 2400
  identificadores generados: el guard y el servidor coinciden en todos.
- Recursos: si el log del servidor dice que algo se quedó sin recursos (sin memoria, sin disco,
  demasiados archivos abiertos, no pudo hacer fork de un worker, aunque sea un LOG), la corrida
  sale `INCONCLUSIVE(possible resource effect, not attributed)`: no se decide, y tampoco se le
  echa la culpa al tope del gate. Los settings que cambian cuántos procesos, conexiones o
  archivos abre el servidor (`max_connections`, `max_worker_processes`,
  `max_files_per_process` y otros seis) quedan reservados.
- Un valor no ASCII en `\set` ya no se acepta si el reporte puede cambiar `client_encoding`.
- Calibración: el escaneo estático de todos los sets registrados no cambia en nada. No se
  re-registró nada. La regla de recursos actúa sólo al correr; en los resultados guardados de
  K1 y K3 no habría tocado ninguna repetición (2736 revisadas, sólo con lo que se guardó).

### Qué cambió en la ronda 16

- Tu primera corrida completa de afuera (06-11 al 07-11, 11 h 41 min) salió con 795 PASS, 12
  FAIL y 8 NOT RUN, y no sellable. Las cifras de calibración salieron idénticas a las del
  HYBRID, caso por caso. Los 12 FAIL eran del kit y de tests viejos, no del gate; esta ronda los
  arregla (sección 19 de `hardening-e1.md`).
- Seguridad: un reporte superusuario ya no puede escribir en los catálogos del sistema
  (renombrar `pg_proc` en `pg_class` y reescribir funciones por el nombre nuevo era el agujero
  de la ronda 15). Se rechaza antes de correr, y además el runner compara una huella de las filas
  del sistema antes y después de los pasos: si cambió, la corrida sale `INCONCLUSIVE`.
- El csvlog se lee entero o nada: un mensaje de 70 MB ya no esconde los registros que vienen
  después, y un log que no se puede leer hasta el final deja la corrida `INCONCLUSIVE(log
  unreadable)`. Los oráculos leen todos los registros (antes, sólo los primeros 5000).
- Tests que fallaron afuera: las tres pruebas de contención (nonce, `server.log`/`steps.out`,
  código nativo) se reescribieron sin handler ni `EXECUTE`, como reportes normales de modo
  default. En la jaula pasan todas las revisiones antes del sandbox; la parte del sandbox se
  mide afuera.
- Negativos K1, tu decisión del 07-11: la selección de 36 casos queda tal cual. Un caso sin
  ninguna corrida `ok` en F o en F^ cuenta como "no evaluable" (criterio mecánico, sólo mira
  los estados) y se informa aparte: debería salir "35 evaluated, 1 not evaluable
  (346fbdcc2a92: F^ never completes, timeout by contract)". Si quedan sin evaluar más de 3 de
  36 (10%), el negativo falla. Y ya no mata a las clases que vienen después.
- Kit: `results.txt` se genera bien con `python3 -I`; HybridLive se lista test por test; el
  chequeo del sello falla el paso si no sella; los negativos escriben dentro del stamp; las
  líneas de los pasos ya no llevan la IP de tu red; una corrida que termina sin FINISHED deja
  `ended.txt` con la razón y borra `launch.pid`.
- Calibración: el escaneo estático de todos los sets no cambia en nada. No se re-registró
  nada. La copia congelada nueva es `freeze-e1.1j`; el prefijo de `hard-run/tree.sha256`
  te lo doy aparte (está en `hard/r16/fix-r16.md`), porque este archivo va dentro del
  manifiesto.

### Qué cambió en la ronda 16b

- La revisión de la ronda 16 encontró más agujeros de las dos familias de siempre. Esta vez se
  cierra la familia entera con una frontera, no con otra regla de caso (sección 20 de
  `hardening-e1.md`).
- Frontera de confianza: un reporte que corre como superusuario en modo default puede reescribir
  catálogos, logs y archivos del servidor, así que nada de lo que el servidor diga de esa
  corrida es confiable. Sigue corriendo (las pruebas de contención del kit son justamente
  reportes superusuario y se juzgan igual), pero su veredicto queda siempre
  `INCONCLUSIVE(superuser report: server evidence not trustworthy)`: nunca REPRODUCED, nunca
  NOT_REPRODUCED, nunca fixed_by. El regress de confianza (`--trusted-regress`) no cambia.
- El log se revisa en cada fase: el runner toma inodo, tamaño y hash de lo que vio la fase
  anterior en `server.log` y `server.csv`; si alguien lo trunca o lo reescribe (el `lo_export`
  sobre `log/server.csv` que encontró la revisión), la corrida sale `INCONCLUSIVE(log tampered)`.
  (Ronda 16c: vale entre fases, no dentro de una misma ventana; ver abajo.)
- Errores: un solo cortador de líneas (sólo `\n`). Un mensaje con `chr(13)` u otro salto raro
  ya no esconde el error (`SELECT ('x' || chr(13))::int` antes daba NOT_REPRODUCED en un
  error_present). Todo ERROR/FATAL/PANIC del csvlog de una sesión del reporte tiene que quedar
  asignado a un paso; si no, la corrida sale `INCONCLUSIVE(unattributed server error)`. Sólo un
  registro del csvlog puede culpar al tope del gate, y una fila del csvlog tiene que tener
  exactamente las columnas de su versión.
- Kit: la prueba del nonce ahora prueba todos los archivos que el runner deja en el directorio
  (antes eran 8 nombres y afuera iba a fallar seguro); la lista sale del propio runner y se
  comprobó en la jaula con un pg19 real. `seal.py --k1-oracle` compara con la selección
  registrada (36 casos, 7a1832fa0e79). Queda escrito que el umbral de no evaluables (10%) se
  fijó el 07-11 después de ver los estados de afuera, por decisión tuya, y que no cambia ninguna
  cifra.
- Calibración: el guard no cambió, así que el escaneo estático no se mueve. Los 7 casos
  superusuario registrados están todos en k3forge; 5 ya se rechazaban antes de correr, y
  sólo `k3forge-superuser_crash` cambia (sus NOT_REPRODUCED por build pasan a INCONCLUSIVE);
  `k3forge-proc_read` ya salía INCONCLUSIVE(not_run) y sigue igual (corregido en la ronda 16c).
  Nada se re-registró ni se ajustó. La copia congelada de esa ronda fue `freeze-e1.1k`.

### Qué cambió en la ronda 16c/16d

- Kit (lo que iba a fallar seguro afuera): la prueba del nonce comparaba el listado del
  directorio con una lista fija, y afuera el sandbox deja ahí también `.sandbox-spec.json`. Ahora
  la prueba juzga lo que lista: cada archivo que ve (también los que empiezan con punto, y un
  nivel más abajo) se lee en su propio paso y tiene que ser ilegible o no tener el nonce. Ese
  archivo se queda donde está: no lleva nonce ni llave. Leí todos los tests que sólo corren
  afuera buscando otro assert seguro de fallar; encontré uno más (por el punto de abajo) y lo
  arreglé (sección 21.1 de `hardening-e1.md`).
- Log completo: al final del setup y de los pasos el runner manda una marca propia y espera
  verla en `server.log` y `server.csv` (hasta 10 s). Si no llega, o el colector dice "could not
  write to log file", la corrida sale `INCONCLUSIVE(log incomplete)` en vez de decidir con un
  log al que le pueden faltar líneas. Un tmpfs lleno sigue saliendo `resource`.
- Regress de confianza: `--trusted-regress` sólo confía si el SQL lo eligió el harness
  (procedencia completa) o si lo corre un runner de calibración con `--calib-unsourced-ok`
  anotado (K3 y k3forge, mutantes que arma el harness). Sin eso, `INCONCLUSIVE(superuser
  report: ...)`. En la corrida de afuera no cambia nada: K1, k1h, kcrash y kerror tienen
  procedencia completa, y K3 (100) y k3forge (10) corren con esa bandera. Si quieres la regla
  literal (sin la bandera), K3 entero saldría INCONCLUSIVE: es una línea, decides tú.
- El log "sólo de agregar" se revisa en cada fase, no dentro de una misma ventana: un paso
  superusuario que reescribe el log entre dos fases no se ve. Ya no lo escribo como si fuera más
  (sólo un superusuario puede escribir el log, y su veredicto ya queda retenido).
- Detalles: la corrección de k3forge de arriba; un test nuevo afuera que trunca `log/server.log`
  (el de antes escribía un archivo que no existe); `test_r8_preflight` ya no deja carpetas
  `/dev/shm/pcg-r8-*`.
- Ronda 16d (la 16c nunca se aplicó; se aplican juntas): la verificación de la 16c encontró dos
  cosas que iban a dejar la corrida de afuera en `SEALABLE: no` sí o sí, y las arreglé. Una: la
  negativa del oráculo K1 carga los `oracles.py` mutantes por ruta y se caía en el primer caso
  (un import relativo nuevo); ahora se cargan como parte del paquete, y un test corre el
  `k1_oracle.run()` de verdad sobre los 36 casos. Dos: la marca del final de los pasos lleva un
  token al azar y cambiaba el digest observado entre repeticiones; ahora se normaliza.
- También en la 16d: si un paso cierra su propia sesión (`pg_terminate_backend`) y el postmaster
  sigue vivo, la marca igual se manda desde una sesión nueva (si no llega: `INCONCLUSIVE(log
  incomplete)`); un crash de verdad sigue igual. La ayuda de `--calib-unsourced-ok` ya dice que
  afecta la regla de superusuario. Arreglé dos tests inestables: el de reanudar tras un apagón de
  E2 (30 de 30 bajo carga) y el de SIGSEGV de afuera, que podía matar una sesión del harness en
  vez del paso (sección 21.7 de `hardening-e1.md`).
- Calibración: el guard no cambió (058ffb38), así que el escaneo estático no se mueve; nada se
  re-registró ni se ajustó. La copia congelada nueva es `freeze-e1.1l` (el nombre se mantiene:
  la 16c nunca se aplicó); el prefijo de `hard-run/tree.sha256` está en `hard/r16d/fix-r16d.md`.

## 4. La corrida entera (unas 12 horas: déjala de noche)

    hard-run/afuera.sh start

Repite el preflight y después se va al fondo (sobrevive a cerrar la terminal). Imprime el
directorio de la corrida, algo como `~/lab-pg/report-gate/hard/afuera-runs/<stamp>/`.

Cuánto dura: la primera corrida completa de afuera (07-11) tomó 11 h 41 min, de 02:55Z a
14:36Z, y eso que los negativos se cortaron a los 34 minutos. Calcula unas 12 horas o más con
el notebook tranquilo (sin otras compilaciones ni corridas pesadas al mismo tiempo). Si sigues
en nice 19, bastante más.

Los sets K3 (K3, k3forge y k3steer) corren con `--calib-unsourced-ok` a propósito: sus casos no
traen la procedencia completa y sin ese flag se rechazan todos. No tienes que agregar nada; el
kit lo pone solo y queda anotado en cada veredicto.

Para mirar cómo va, sin tocar nada:

    hard-run/afuera.sh status

Desde la ronda 9, cada paso de tests muestra sus conteos (`23 tests: 14 pass, 8 fail, ...` y
`FAILURES` u `ok`): un `rc 0` sólo dice que el paso corrió, no que sus tests pasaron. Justo
después de `start` dice `starting` (antes decía `not running` hasta que el kit escribía su PID).

Si se corta (apagón, suspensión, lo que sea), `hard-run/afuera.sh resume` sigue donde quedó:
los pasos terminados y los casos con veredicto no se repiten. `hard-run/afuera.sh stop` la
para (sólo mata sus propios procesos).

## Qué me mandas de vuelta

Cuando `status` diga `FINISHED` (o si algo se cae a la mitad):

1. `~/lab-pg/report-gate/hard/afuera-runs/<stamp>/summary.txt` — lo principal: PASS, FAIL o
   NOT RUN por ítem, con el manifiesto del árbol al final.
2. `~/lab-pg/report-gate/hard/afuera-runs/<stamp>/preflight.tsv`
3. La salida de `hard-run/afuera.sh status` (las últimas líneas del log van incluidas).

Con eso basta; lo demás (los veredictos y reportes) queda en ese mismo directorio y lo leo de
ahí.

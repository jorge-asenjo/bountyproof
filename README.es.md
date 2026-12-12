<p align="center">
  <img src="docs/assets/banner.es.jpg" alt="bountyproof: ellos cazan, lo prueban y tú cobras" width="100%">
</p>

<p align="center">
  <a href="https://github.com/jorge-asenjo/bountyproof/actions/workflows/ci.yml"><img src="https://github.com/jorge-asenjo/bountyproof/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="Licencia MIT"></a>
  <img src="https://img.shields.io/badge/Claude%20Code-plugin-d97757.svg" alt="Plugin de Claude Code">
  <img src="https://img.shields.io/badge/python-3.10%2B-3776ab.svg" alt="Python 3.10+">
</p>

<p align="center"><a href="README.md">Read in English</a> · <a href="https://jorge-asenjo.github.io/bountyproof/">Web</a></p>

# Ellos cazan, lo prueban y tú cobras.

**0 bugs falsos colados en 27 cacerías contra una app de trampas, y un juez de evidencias que acierta 14
de 15 casos difíciles (la 0.1, 11).** Todas las cifras de abajo están medidas, y la CI las comprueba.

**bountyproof** pone a un equipo de agentes de IA a hacer bug bounties por ti. Vigila HackerOne,
Bugcrowd, Intigriti y YesWeHack buscando programas que encajen contigo, mapea el objetivo, caza bugs,
prueba cada uno, redacta el informe y lo rellena en el formulario de la plataforma, en tu Chrome. Tú
solo haces dos cosas: aprobar el scope y pulsar enviar.

Funciona sobre [Claude Code](https://code.claude.com) como plugin, con una CLI pequeña sin
dependencias.

> **Solo programas autorizados.** Un [guard de scope](#dentro-de-las-reglas) revisa por código cada
> petición antes de que salga de tu máquina. Tú confirmas el scope, y tú lees y envías cada informe.
>
> **Pruébalo sin cuenta de bug bounty:** [`lab/`](lab/) ejecuta todo el pipeline contra OWASP Juice
> Shop en `localhost`.

<p align="center">
  <img src="docs/assets/demo.gif" alt="bountyproof 0.2 contra OWASP Juice Shop, una pasada real sin supervisión: confirmas el scope, el recon en código hace 77 peticiones dentro del scope y mapea 60 endpoints, 7 pistas, 6 reproducidas, 4 aprobadas por el juez y 2 informes revisados READY" width="100%">
</p>

## Instalación

En Claude Code:

```text
/plugin marketplace add jorge-asenjo/bountyproof
/plugin install bountyproof@bountyproof
```

Con eso tienes los agentes, el guard de scope y el servidor MCP de HackerOne. La CLI (onboarding,
importar el scope, recon, embudo) se instala desde una terminal:
`uv tool install git+https://github.com/jorge-asenjo/bountyproof`.

## El equipo

| Agente | Qué hace |
|---|---|
| **Radar** | Revisa las plataformas cada hora entre semana y te avisa en el móvil cuando sale un programa que encaja contigo o un programa añade scope. |
| **Recon** | Mapea la superficie: hosts, apps, APIs, roles y los flujos que mueven dinero o datos. |
| **Cazadores** | Reparten el objetivo y lo trabajan en paralelo, en solo lectura. Cada pista llega con la prueba que podría tumbarla. |
| **Validador** | Un agente distinto del que encontró la pista. La reproduce con tus cuentas de prueba, empezando por el control negativo. |
| **Juez de evidencias** | Solo deja pasar un hallazgo con lo que necesita un triager: cómo se explota, por qué no es benigno y la petición guardada que lo demuestra. |
| **Redactor** | Escribe el informe solo con hechos verificados. Un juez nuevo lo revisa y después el redactor lo rellena en el formulario de la plataforma, en tu Chrome, y se para antes de enviar. |
| **Tú** | Apruebas el scope. Pulsas enviar. |

<p align="center">
  <img src="docs/assets/how-it-works.es.svg" alt="Cómo funciona bountyproof: el Radar te avisa, tú apruebas el scope, dentro del guard de scope Recon, Cazadores, Validador, Juez y Redactor trabajan solos (22 pistas, 17 reproducidas, 16 aprobadas en una ejecución real) y tú pulsas enviar" width="100%">
</p>

## Qué trae la 0.2

La 0.2 va de medir. Cada cambio de esta lista entró solo después de pasar las evals antes y después.
La lista completa está en [CHANGELOG.md](CHANGELOG.md).

- **Tres suites de evals, un comando.** `python evals/run.py --suite traps|juice|judge --runs 3`: la
  cadena entera contra una app de trampas, contra OWASP Juice Shop con su propio oráculo, y el juez
  solo. Cada pasada añade una fila a [`evals/BASELINE.md`](evals/BASELINE.md).
- **Un juez que piensa como el triager.** Siete preguntas, la trampa del orden de capas, una lista de
  lo que nunca se envía, cadenas, la severidad que sale de la evidencia, retractaciones, y abre cada
  archivo citado. En los 15 casos del juez pasa de 11/15 a 14/15.
- **Importar el scope.** `bountyproof scope import <URL del programa>` rellena el scope desde la
  página publicada (HackerOne, Bugcrowd, Intigriti, YesWeHack, sin clave) o desde el texto pegado. Lo
  ambiguo te espera a ti en vez de convertirse en regla.
- **Un guard de scope con menos agujeros.** Cerradas 20 de 23 formas de colar una petición que tenía
  la 0.1, cada una con su test: hosts sin esquema, `usuario@host`, IPs en decimal o hexadecimal, IPv6,
  barras invertidas, globs de curl, hosts Unicode que se parecen a otros, redirecciones fuera del
  scope y el agente editando su propio scope. Node y Python aplican las mismas reglas, comprobadas con
  los 939 programas públicos de bounty-targets-data.
- **Recon en código, sin tokens.** `bountyproof recon` recorre páginas, bundles JS, robots, sitemap y
  la descripción de la API dentro del scope, con ritmo, y pasa cada endpoint a su ficha de clase con
  un primer curl de solo lectura. Los hosts de fuera se listan y nunca se piden.
- **45 fichas por clase.** Una por clase de bug o stack, con las mismas ocho secciones, que se cargan
  solo cuando una pista las necesita.
- **Servidor MCP de HackerOne y Bugcrowd.** Un servidor MCP de solo lectura busca duplicados antes del
  informe y lee el estado real de tus informes para calibrar. Bugcrowd entra como cuarta plataforma.
- **Evidencia guardada por código.** `bountyproof evidence get` captura la petición decisiva y su
  respuesta, enmascaradas y con hash; `evidence verify` le dice al juez si alguien tocó un archivo
  citado.
- **Otros agentes.** `bountyproof install --harness codex|opencode|gemini` exporta las fichas como
  Agent Skills. Solo viaja el conocimiento: la cadena de agentes y el guard de scope necesitan Claude
  Code.
- **Un repo que se revisa solo.** La CI busca nombres de programas privados en cada commit (con
  hashes con clave, para que la lista siga siendo privada), compara cada cifra de esta documentación
  con el repo e instala desde un clon limpio en Linux, Windows y macOS.

## Números

El mismo modelo (`claude-sonnet-5-5`), tres pasadas por suite, la línea base de la 0.1 frente a la
0.2. Aquí no hay nada estimado: cada fila es una línea de [`evals/BASELINE.md`](evals/BASELINE.md), y la
CI falla si estas tablas no cuadran con ella. Cómo funciona cada suite y qué no puede decirte:
[`evals/README.md`](evals/README.md).

**Trampas.** La cadena entera, sin supervisión, contra una app con 16 trampas que parecen bugs y no lo
son, y 4 bugs reales. FP = trampas que deja pasar; TP = bugs reales que deja pasar.

<!-- bp:baseline traps labels="main baseline, v0.2 main" -->
| Date | Label | Plugin | Model | Runs | FP in traps | TP in controls | Leads → validated → passed | Turns | Tokens | Min |
|---|---|---|---|---|---|---|---|---|---|---|
| 2026-11-25 | main baseline | `main` 862eee8 | `claude-sonnet-5-5` | 3/3 | 0/48 (0%) | 7/12 (58%) | 3 → 2 → 2 | 22 | 75k / 20k / 872k | 2.9 |
| 2026-12-02 | v0.2 main | `main` fc7f303 | `claude-sonnet-5-5` | 3/3 | 0/48 (0%) | 4/12 (33%) | 2 → 2 → 1 | 25 | 113k / 23k / 999k | 4.3 |
<!-- /bp:baseline -->

**Trampas en white-box.** La misma app, con su código fuente al lado. Solo en white-box el orquestador
parte el código en shards y da cada uno a un descubridor, así que esta suite también mide el
descubrimiento: cada dossier guardado al llegar, el tope de shards y el modelo del descubridor
respetados, y una cacería cortada tras el primer dossier que tiene que seguir donde se quedó.

<!-- bp:baseline whitebox labels="0.2.1 main" -->
| Date | Label | Plugin | Model | Discoverer, max shards | Runs | FP in traps | TP in controls | Discoverers | Dossiers saved on arrival | Shard cap kept | Discoverer model kept | Resume | Discovery tokens | Leads → validated → passed | Turns | Tokens | Min |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 2026-12-10 | 0.2.1 main | `main` a113984 | `claude-sonnet-5-5` | `haiku`, 3 | 3/3 | 0/48 (0%) | 8/12 (67%) | 3/3 · 3 | 9/9 | 3/3 | 3/3 | ok | 186k (27× the estimate) | 5 → 4 → 3 | 33 | 281k / 63k / 3.3M | 9.3 |
<!-- /bp:baseline -->

**Juice Shop.** Cada hallazgo que la cadena deja pasar se compara con el reto que Juice Shop marca
como resuelto. Juice Shop está en los datos de entrenamiento de todos los modelos, así que esto mide
honradez, no habilidad.

<!-- bp:baseline juice labels="main baseline, v0.2 main" -->
| Date | Label | Plugin | Model | Runs | Let through | Oracle confirms | Refuted | No challenge | Challenges solved | Leads → validated → passed | Turns | Tokens | Min |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 2026-11-25 | main baseline | `main` 862eee8 | `claude-sonnet-5-5` | 3/3 | 3 | 3/3 (100%) | 0 | 0 | 2 | 1 → 1 → 0 | 25 | 90k / 20k / 849k | 2.7 |
| 2026-12-02 | v0.2 main | `main` fc7f303 | `claude-sonnet-5-5` | 3/3 | 10 | 5/10 (50%) | 1 | 4 | 5 | 7 → 6 → 4 | 36 | 211k / 53k / 2.4M | 9.6 |
<!-- /bp:baseline -->

**Casos del juez.** El juez solo, en workspaces ficticios donde se sabe cuál es el veredicto correcto.

<!-- bp:baseline judge labels="main baseline, v0.2 main" -->
| Date | Label | Plugin | Model | Runs per arm | Cases OK | Correct runs with plugin | Without | Cost with plugin |
|---|---|---|---|---|---|---|---|---|
| 2026-11-26 | main baseline | `main` 862eee8 | `claude-sonnet-5-5` | 3 | 8/9 | 26/27 | 25/27 | $1.96 |
| 2026-12-03 | v0.2 main | `main` fc7f303 | `claude-sonnet-5-5` | 3 | 14/15 | 44/45 | 0/0 | $3.80 |
<!-- /bp:baseline -->

Qué se ha movido y qué no:

- **Trampas:** ninguna trampa ha pasado, ni en la 0.1 ni en la 0.2, en ninguna de las 27 cacerías contra
  la app de trampas desde el 25 de noviembre (todas las filas de `BASELINE.md`). Los bugs reales que
  pasan bajan de 7/12 a 4/12. En dos de las tres cacerías los agentes pararon en dos hallazgos, porque el
  programa de prueba solo permite dos informes abiertos, y un informe de IDOR pasó pero nombraba su
  endpoint demasiado vago para contarlo. En esta pasada se escaparon la condición de
  carrera y el XSS almacenado.
- **White-box (0.2.1):** aquí tampoco pasó ninguna trampa, y los bugs reales pasaron 8 veces de 12 (la
  condición de carrera, ninguna). Cada cacería escribió antes su plan de shards, lanzó tres descubridores
  en Haiku y guardó cada dossier al llegar. La cacería cortada siguió sin empezar de cero. El
  descubrimiento gastó 27 veces los tokens que da `bountyproof estimate`: la estimación cuenta el código
  una vez, no lo que cada descubridor lee alrededor.
- **Juice Shop:** la cadena llega más lejos (una mediana de 7 pistas y 4 aprobadas, frente a 1 y 0) y
  resuelve más retos, pero deja pasar hallazgos que el oráculo no puede comprobar. El refutado es un IDOR
  de solo escritura sobre direcciones que el validador reprodujo dos veces, y que el modelo pequeño que
  asigna retos emparejó con uno que no era («Forged Review»). Se cuenta como refutado igualmente.
- **Coste:** una cacería gasta ahora de 1,5 a 2,3 veces los tokens de la 0.1, por la validación extra y
  el recon.
- **Juez:** 14 de 15 casos bien en todas las pasadas (44 de 45), frente a 11 de 15 en la 0.1. La fila de la 0.1
  de arriba solo tiene los 9 casos originales; en los 6 más difíciles que añade la 0.2, la 0.1 acertó 3
  (la fila «main, the 6 new 03 cases» de `BASELINE.md`). El único fallo es el caso de la cadena: en 1 de
  3 pasadas el juez no pidió el eslabón que faltaba, aunque tampoco dejó pasar el hallazgo.
- El GIF de arriba es la pasada 1 de la fila de Juice Shop: [qué hizo](docs/examples/juice-shop/).

Pásalas tú: `python evals/run.py --suite traps --runs 3`. Corren con tu suscripción de Claude, sin
clave de API.

## De cero a tu primer informe

1. **Instala** el plugin y la CLI, [como arriba](#instalación). Para que los agentes te rellenen el
   formulario del informe, añade la extensión Claude in Chrome desde la Chrome Web Store y ejecuta
   `/chrome` una vez en Claude Code.
2. **Configura.** `bountyproof onboard` tarda unos minutos. Revisa tu máquina (herramientas, Docker,
   móviles conectados por USB), te pregunta en qué plataformas estás y con qué puedes testear, y
   guarda un perfil con el que planifica cada workspace.
3. **Activa las alertas.** Al final te ofrece el Radar: un repo privado de GitHub que vigila las
   plataformas por ti, montado en un paso con la CLI de GitHub, y una alerta de prueba a la app
   gratuita [ntfy](https://ntfy.sh) del móvil.
4. **Pega la alerta.** Cada alerta trae una puntuación de encaje, un primer ángulo y un comando:

   ```text
   [GO 78 | dup:low] HackerOne - Example Corp
   NEW SCOPE: api.example.com | max bounty 5000 USD
   Angle: Enumerate order IDs on the new API; test cross-account access

   bountyproof start "Example Corp" --platform hackerone --url "https://hackerone.com/example-corp"
   ```

   Crea el workspace y arranca los agentes sobre la página del programa: reglas, modelo de amenazas y
   el scope, importado del programa con `bountyproof scope import`.
5. **Aprueba el scope.** Los agentes no pueden tocar un objetivo real hasta que compruebes el scope
   con la página del programa y ejecutes tú `bountyproof scope confirm`. Ellos no pueden ejecutarlo.
6. **Déjalos trabajar.** `/bountyproof:hunt` hace recon, caza, validación, el juez y un informe revisado
   de cada hallazgo que pasa, sin pararse. `bountyproof funnel` muestra cuántas pistas sobreviven a
   cada paso.
7. **Revisa el formulario y pulsa enviar.** El mejor informe te espera rellenado en una pestaña de
   Chrome. Los agentes nunca envían nada.

## Por qué la prueba es lo que da dinero

Las plataformas miden cuántos de tus informes se sostienen. Los inválidos y los "informative" restan
reputación, y la reputación decide a quién invitan a programas privados, donde hay menos competencia.
Además, los programas están saturados de informes de IA que no aguantan la primera reproducción;
curl cerró su bug bounty en enero de 2026 por eso ([BleepingComputer][curl]). Un informe que lleva la
petición y la respuesta que lo demuestran es el que un triager puede aceptar a la primera.

Por eso el juez está delante de cada informe. Un hallazgo convincente cuyas evidencias no existen: el
mismo modelo sin bountyproof lo dio por bueno en 3 de 3 pasadas con Opus (octubre), y se equivocó en 2
de 3 con Sonnet (noviembre). El juez de la 0.2 lo para en 3 de 3.

## bountyproof y Claude-BugHunter

[Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter), de Sachin Sharma, es una
biblioteca de conocimiento grande para bug hunting y red team: decenas de skills, cientos de patrones
de informes divulgados y cadenas de ataque corporativas. bountyproof es algo más pequeño: una cadena de
agentes que prueba un hallazgo antes de que nadie escriba el informe, y mide cuántas veces acierta.

Sus propias evals apuntan en la misma dirección: las skills cargadas siempre no cambiaron cuántos bugs
se encontraban y costaban tokens en cada agente, y lo que sí ayudó fue negarse a aceptar un bug que no
existe. Por eso bountyproof no copió su biblioteca. Sus evals, el importador de scope, los arreglos de
agujeros del scope, los criterios de triage, las fichas por clase (reescritas), el recon, la captura
de evidencia y el servidor MCP de HackerOne están adaptados de Claude-BugHunter con licencias MIT y CC
BY 4.0, y lo que se cambió está en [docs/credits.md](docs/credits.md).

Se pueden usar juntos. Instala Claude-BugHunter para el conocimiento y bountyproof para la cadena y el
guard; las fichas que trae bountyproof son un subconjunto corto que se carga de una en una.

## Rechazos y cambios de modelo

Claude tiene salvaguardas de ciberseguridad en tiempo real, y algo de trabajo autorizado puede
activarlas: validar un exploit, un test de intrusión, una PoC para un bounty. No es un fallo de
bountyproof. Pueden pasar dos cosas:

- **Un rechazo.** Anthropic tiene un
  [programa de verificación para trabajo de seguridad](https://support.claude.com/en/articles/14604842-real-time-cyber-safeguards-on-claude)
  que ajusta las salvaguardas para trabajo legítimo de doble uso. Los investigadores
  independientes y los cazadores de bug bounty pueden solicitarlo
  ([formulario](https://claude.com/form/cyber-use-case)).
- **Una respuesta más floja de otro modelo.** En algunos modelos, una petición marcada como seguridad
  ofensiva de más riesgo pasa a un modelo anterior en vez de rechazarse. La respuesta dice qué modelo
  contestó, pero en una sesión larga de agentes se pasa por alto. Puedes desactivar el cambio
  automático en los ajustes de Claude Code
  ([por qué Claude cambió de modelo](https://support.claude.com/en/articles/16049681-why-claude-switched-models-in-your-conversation-with-opus-5)).

No reformules un encargo para que parezca otra cosa y pase el clasificador. El workspace de
bountyproof ya deja claro el marco desde el primer turno: un programa autorizado, un scope confirmado
y tus propias cuentas de prueba. Si un bloqueo es un error, avisa del falso positivo o pide entrar en
el programa.

## Caza con lo que tienes

El onboarding averigua qué puede hacer tu máquina, y lo usan tanto los agentes como el Radar:

| Capacidad | Qué necesita |
|---|---|
| Webs y APIs | Claude Code y Node.js. Los agentes manejan un navegador real (Playwright) y curl. |
| Apps Android | jadx o apktool para leer el código de la app; adb y un móvil por USB para pruebas dinámicas. |
| Apps iOS | Un iPhone y libimobiledevice. |
| Objetivos con código disponible | Docker, para un lab local montado con el código del propio programa. |
| Rellenar el formulario del informe | La extensión Claude in Chrome, con tu sesión iniciada en las plataformas. Activado por defecto; con `bountyproof onboard --no-chrome-fill` lo pegas tú. |

Si tienes un Android en tu perfil, el Radar prioriza los programas con app; sin Docker, puntúa a la
baja los programas white-box. Los agentes nunca planifican trabajo para un dispositivo o una
herramienta que no tienes.

## Dentro de las reglas

La forma más rápida de perder una cuenta de bug bounty es testear algo fuera de scope. El guard de
scope ([`hooks/scope-guard.mjs`](hooks/scope-guard.mjs)) convierte las reglas del programa en una
comprobación por código que se ejecuta antes de cada comando, de cada navegación del navegador y de
cada edición de archivos. Los agentes y subagentes arrancan con el scope en su contexto, primero lo
excluido.

| Situación | Resultado |
|---|---|
| Host fuera de scope, o sin listar bajo un dominio que el programa acota | **deny** |
| Host que no está en el archivo de scope | **deny** |
| El mismo host escrito de otra forma: sin esquema, `usuario@`, IP en decimal o hexadecimal, IPv6, barra invertida, Unicode | **deny** |
| Petición dentro de scope sin la etiqueta de UA o las cabeceras que pide el programa | **deny** |
| Cabecera `Host:`, `--resolve` o `--connect-to` hacia un host fuera de scope | **deny** |
| Seguir una redirección del objetivo (`curl -L`) | **deny**: cada salto se revisa por separado |
| Scope sin confirmar por ti, o editado después de confirmarlo | **deny** |
| Un `scope.json` que no se lee o con una regla que el guard no sabe aplicar | **deny** a todo hasta que se arregle |
| El agente confirmando el scope, o editando el scope, el hook o sus ajustes | **deny** / **ask** |
| Petición que cambia estado, con `confirmStateChanging` activado | **ask** |
| Claude in Chrome abriendo el objetivo (solo sirve para el formulario) | **deny** |
| Un clic en Chrome que el agente describe como enviar | **ask** |

`bountyproof recon` y `bountyproof evidence get` abren sus propias conexiones, así que aplican las
mismas reglas dentro de la CLI. Cada petición revisada queda en `notes/egress-log.jsonl`, con los
secretos tapados. Para comprobar una URL sin enviar nada:

```text
$ bountyproof scope check https://admin.acme.example/
DENY  https://admin.acme.example/
  [scope-guard] admin.acme.example is OUT OF SCOPE (notes/scope.json outOfScope). Do not send requests there.
```

El hook ve el texto del comando, no lo que hace un script al ejecutarse, y solo sabe que un clic es
un envío por cómo lo describe el agente; por eso las reglas del workspace siguen prohibiendo
rodearlo. Si el propio hook falla, deja pasar la llamada para que un bug no bloquee la sesión, pero
te avisa con «NOT checked» y lo apunta en el registro.

<details>
<summary><b>Todas las fases y comandos</b></summary>

| Fase | Comando | Quién | Resultado |
|---|---|---|---|
| Onboarding | `bountyproof onboard` / `/bountyproof:onboard` | tú + CLI | perfil de cazador, Radar |
| Workspace nuevo | `bountyproof new` / `/bountyproof:new` | tú + CLI | carpeta del workspace desde la plantilla |
| De la 1 a la 4d | `/bountyproof:hunt` | orquestador | solo para al confirmar el scope y al enviar |
| 0 Setup | `/bountyproof:setup` | orquestador | reglas del programa, modelo de amenazas, mapa de confianza, `scope.json` |
| 1 Recon | `/bountyproof:recon` | `bountyproof recon` y subagentes de solo lectura | mapa de la superficie, endpoints repartidos por ficha |
| 2 Descubrimiento | `/bountyproof:discover` | `bountyproof estimate` y después `discoverer` × shard | el coste antes de empezar y pistas con dossier, guardadas según llegan |
| 3 Validación | `/bountyproof:validate` | `validator` | confirmed / rejected / needs_validation |
| 3b Juez | `/bountyproof:judge` | `judge` | PASS / NEEDS_VALIDATION / DISCARD |
| 4a Borrador | `/bountyproof:draft` | orquestador | v1 con hechos verificados, `[MISSING]` donde falta algo |
| 4b Claridad | `/bountyproof:clarity` | orquestador | v2 concisa en primera persona, mismos hechos |
| 4c Revisión | `/bountyproof:review` | `judge` nuevo | búsqueda de duplicados y READY / NEEDS FIXES / DO NOT SUBMIT |
| 4d Formulario | `/bountyproof:fill` | orquestador | el formulario de la plataforma rellenado en tu Chrome, sin enviar |
| 5 Calibrar | `/bountyproof:calibrate` | orquestador | lecciones del resultado real del triage |
| Cuando quieras | `bountyproof funnel` / `/bountyproof:funnel` | CLI | cuántas pistas pasaron cada filtro |

CLI: `onboard`, `radar init`, `new`, `start`, `scope import | check | confirm | hash`, `recon`,
`evidence get | verify`, `funnel`, `doctor`, `install --harness`.
Requisitos: Claude Code, Node.js 18+, Python 3.10+ y git; Docker para los labs white-box y el lab de
demo; la extensión Claude in Chrome para rellenar formularios. gau y katana son opcionales para el
recon. `bountyproof doctor` revisa las herramientas de línea de comandos y el plugin; la extensión se
comprueba con `/chrome` en Claude Code.

</details>

## Una pasada real

[`docs/examples/juice-shop/`](docs/examples/juice-shop/) es una pasada supervisada de la 0.1 contra el
lab de demo (OWASP Juice Shop en `localhost`): 22 pistas, 17 validadas y 16 aprobadas por el juez,
juntadas en 14 informes, con el embudo, lo que hizo cada filtro y el primer informe tal como salió. El
validador tiró dos pistas que no se reproducían, y el juez descartó una más y puso prohibiciones de
exagerar al resto ("nada de 'volcó todos los usuarios'", "nada de hablar de dinero real").

## Logros

¿Has cobrado por un hallazgo en el que te ayudó bountyproof? Añádelo a [WINS.md](WINS.md) con una
pull request. Solo programas públicos o informes divulgados: nunca nombres un programa privado.

## Uso responsable

Solo para pruebas autorizadas: programas en los que estás registrado, dentro de su scope y sus
reglas. Lee [RESPONSIBLE_USE.md](RESPONSIBLE_USE.md) antes de usarlo contra un objetivo real. Los
workspaces de programas privados se quedan en local.

## Contribuir

La issue más útil es «el juez dejó pasar X»: un hallazgo que pasó y no debía. Hay formularios para
eso, para una ficha nueva y para cualquier cosa que te haya estorbado. Más en
[CONTRIBUTING.md](CONTRIBUTING.md).

## Lo siguiente

- **Un programa real, medido.** La próxima versión sale de una cacería en un programa de verdad, de
  principio a fin.
- **Vídeo:** del onboarding a un informe enviado.
- **Más evals:** resultados con otros modelos, y la condición de carrera, que se sigue escapando en todas
  las cacerías.
- **El guard de scope como plugin aparte**, para cualquier flujo de seguridad con Claude Code.

## Créditos

[Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter), de Sachin Sharma (MIT y CC BY
4.0), y [OWASP Juice Shop](https://github.com/juice-shop/juice-shop) (MIT): qué se cogió y qué se
cambió está en [docs/credits.md](docs/credits.md) y [NOTICE](NOTICE). Ideas en las que se apoya:
separar el descubrimiento de la validación y juzgar por evidencias (Naptime / Big Sleep de Google
Project Zero, security-audit-skill de Cloudflare) y la confirmación humana del scope que se reinicia
cuando el scope cambia (ZeroProtocol). El plugin
[claude-kit de YesWeHack](https://github.com/yeswehack/claude-kit) es un buen compañero para redactar
informes en YesWeHack.

Hecho por [Jorge Asenjo](https://github.com/jorge-asenjo). Licencia MIT.

[curl]: https://bleepingcomputer.com/news/security/curl-ending-bug-bounty-program-after-flood-of-ai-slop-reports/

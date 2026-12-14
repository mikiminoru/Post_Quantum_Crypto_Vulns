# Post_Quantum_Crypto_Vulns

**Inventario criptográfico y de preparación post-cuántica (PQC) de los servicios expuestos de una organización.**

Post_Quantum_Crypto_Vulns es una herramienta en Python que toma una lista de activos (IPs, rangos, nombres DNS o URLs) y, para cada uno:

- descubre los servicios con cifrado (TLS, STARTTLS, SSH, RDP…);
- inventaría los protocolos y algoritmos que ofrecen: suites, grupos de intercambio de claves, KEM post-cuánticos, certificados y algoritmos SSH;
- clasifica cada algoritmo en una de estas categorías: **roto**, **débil**, **clásico vulnerable a un ordenador cuántico** o **post-cuántico**;
- asigna a cada servicio un **nivel de preparación PQC**;
- correlaciona las vulnerabilidades con **NVD**, **CISA KEV** y **FIRST EPSS**.

El resultado se entrega en dos informes, **XLSX** y **HTML** interactivo, cuyo nombre es la fecha y hora en que se lanzó el escaneo.

Se puede usar de dos formas:
- **Interfaz web local** (`webui.py`): se abre en el navegador y permite introducir los activos, elegir las opciones, lanzar el escaneo, seguir su progreso y abrir los informes.
- **Línea de comandos** (`Post_Quantum_Crypto_Vulns.py`): para automatizarlo o lanzarlo desde un servidor.

Los escaneos se ejecutan siempre en el equipo del usuario, con nmap, testssl.sh y sslscan. El navegador solo es la interfaz: un navegador no puede abrir conexiones TCP arbitrarias ni ejecutar estas herramientas.

> ⚠️ **Uso autorizado.** Esta herramienta realiza escaneos activos (nmap, testssl.sh, sslscan). Utilícela solo contra sistemas propios o para los que tenga autorización expresa y por escrito.

---

## Índice

- [Por qué](#por-qué)
- [Instalación](#instalación)
- [Interfaz web](#interfaz-web)
- [Uso desde la línea de comandos](#uso-desde-la-línea-de-comandos)
- [Resultados](#resultados)
- [Metodología](#metodología)
- [Limitaciones](#limitaciones)
- [Personalización](#personalización)
- [Ficheros del proyecto](#ficheros-del-proyecto)
- [Referencias](#referencias)

---

## Por qué

En diciembre de 2026 la NSA pidió acelerar la transición a la criptografía post-cuántica en el aviso [*Immediate Actions to Push Toward Post-Quantum* (PP-26-4956)](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF). Su **primera acción** es inventariar todos los sistemas que usan criptografía de clave pública, empezando por TLS, SSH, VPN y certificados. La amenaza inmediata es *harvest now, decrypt later*: un adversario puede grabar hoy tráfico protegido con RSA, ECDH o DH y descifrarlo cuando exista un ordenador cuántico capaz de hacerlo. Por eso el intercambio de claves es lo primero que hay que migrar.

Los plazos ya están fijados:

| Ámbito | Requisito | Plazo |
|---|---|---|
| CNSA 2.0 (NSS de EE. UU.) | Nuevas adquisiciones conformes | 01/01/2027 |
| EO 14412 | Intercambio de claves post-cuántico en activos de alto valor | 31/12/2030 |
| EO 14412 | Firmas post-cuánticas | 31/12/2031 |
| NCSC (Reino Unido) | Acciones prioritarias de migración completadas | 01/01/2031 |

Esta herramienta automatiza ese inventario para los servicios accesibles por red, de forma independiente de cualquier fabricante. Responde a estas preguntas:

- ¿Qué servicios siguen ofreciendo protocolos o algoritmos rotos?
- ¿Cuáles no admiten TLS 1.3, requisito para el intercambio de claves híbrido ML-KEM?
- ¿Cuáles ofrecen ya `X25519MLKEM768`, `SecP384r1MLKEM1024` o `mlkem768x25519-sha256`?
- ¿Qué certificados son cuántico-vulnerables y cuándo caducan? Su caducidad es el momento natural para sustituirlos.
- ¿Qué CVE afectan a cada activo, cuáles se explotan activamente (KEV) y cuáles tienen más probabilidad de explotación (EPSS)?

---

## Instalación

Requisitos: **Python 3.10 o superior**, **nmap** (obligatorio) y, de forma recomendable, **testssl.sh** y **sslscan**.

### Debian / Ubuntu

```bash
sudo apt install nmap sslscan bsdextrautils dnsutils git    # bsdextrautils aporta hexdump, que testssl.sh necesita
sudo git clone --depth 1 https://github.com/testssl/testssl.sh.git /opt/testssl
```

### macOS

```bash
brew install nmap sslscan
git clone --depth 1 https://github.com/testssl/testssl.sh.git ~/testssl.sh
```

> Use **testssl.sh 3.3dev o posterior**, desde git. Las versiones empaquetadas por las distribuciones no detectan los KEM post-cuánticos (`FS_KEMs`).
>
> Si dispone de **OpenSSL 3.5 o superior**, indíquelo con `--openssl /ruta/openssl` para activar la sonda directa de los grupos `X25519MLKEM768`, `SecP256r1MLKEM768` y `SecP384r1MLKEM1024`.

### Dependencias de Python

```bash
pip install requests openpyxl cryptography
python3 Post_Quantum_Crypto_Vulns.py --version
```

No necesita instalación: basta con descargar el proyecto e instalar las tres dependencias anteriores. La interfaz web no añade ninguna dependencia, porque solo usa la biblioteca estándar de Python. Si `testssl.sh` no está en el `PATH`, en `/opt/testssl/` ni en `~/testssl.sh/`, indique su ruta con `--testssl-path`.

---

## Interfaz web

```bash
python3 webui.py
```

El servidor arranca en `http://127.0.0.1:8765/` y abre esa dirección en el navegador. Para salir, pulse `Ctrl+C`; si hay un escaneo en curso, se detiene y se genera su informe parcial.

| Opción | Descripción | Por defecto |
|---|---|---|
| `--port` | Puerto en el que escucha | 8765 |
| `--scans-dir` | Carpeta donde se guarda cada escaneo, con sus informes, su registro y sus evidencias | `escaneos/` |
| `--no-browser` | No abre el navegador automáticamente | — |
| `--host` | Dirección en la que escuchar. **No la cambie** salvo en una red de confianza: quien alcance ese puerto podría lanzar escaneos desde su equipo | `127.0.0.1` |

**Qué se puede hacer desde la interfaz:**

1. **Activos.** Escríbalos, péguelos, cárguelos desde un `.txt` o arrastre el fichero. Se validan mientras escribe con las mismas reglas que el escáner: las líneas no válidas y los duplicados se marcan en rojo y amarillo junto a su número de línea.
2. **Opciones.** Puertos, profundidad de testssl.sh, herramientas que usar, consultas a Internet (crt.sh, NVD, KEV, EPSS), clave de NVD, paralelismo y opciones avanzadas. Se recuerdan entre sesiones, salvo la clave de NVD. En "Comando equivalente" puede ver el comando de línea de comandos que corresponde a lo elegido.
3. **Lanzamiento.** Exige confirmar que tiene autorización para escanear los activos. Solo se ejecuta un escaneo a la vez.
4. **Seguimiento.** Muestra el porcentaje, la pista de las 7 fases (cada segmento es proporcional a su peso), la prueba en curso, el tiempo transcurrido y el registro en directo. **Detener y generar informe** interrumpe las pruebas y genera el informe con lo recogido hasta ese momento.
5. **Resultados.** Al terminar se muestran los indicadores principales, el botón para abrir el informe HTML y la descarga del XLSX y del registro.
6. **Escaneos anteriores.** Lista los escaneos guardados en `--scans-dir`, con su estado, duración, vulnerabilidades y CVE en KEV, y permite abrir sus informes o eliminarlos.

**Seguridad.** La interfaz puede lanzar escaneos activos desde su equipo, así que está protegida para que solo la use quien está delante:

- Escucha solo en `127.0.0.1`.
- Rechaza las peticiones cuyo `Host` no sea el esperado, lo que evita ataques de *DNS rebinding*.
- La API exige una cookie de sesión `SameSite=Strict` y una cabecera propia, de modo que otras webs abiertas en el navegador no pueden lanzar escaneos (CSRF).
- La página se sirve con una política de contenido (CSP) que solo permite recursos propios. No carga nada de Internet.
- La clave de NVD se pasa al escáner por variable de entorno: no se guarda en disco ni aparece en la línea de comandos ni en el registro.

---

## Uso desde la línea de comandos

### 1. Prepare el fichero de activos

Un activo por línea; lo que sigue a `#` es un comentario. Por ejemplo:

```text
# Nombre DNS: puertos criptográficos por defecto + consulta a crt.sh
www.ejemplo.es
# Host y puerto concretos (STARTTLS se detecta automáticamente)
mail.ejemplo.es:587
# URL, IP, rango CIDR e IPv6 con puerto
https://intranet.ejemplo.es:8443/portal
192.0.2.10
198.51.100.0/28
[2001:db8::10]:22
```

| Formato | Ejemplo | Puertos escaneados |
|---|---|---|
| Nombre DNS | `www.ejemplo.es` | Lista de puertos criptográficos por defecto. También se consulta crt.sh |
| Host y puerto | `mail.ejemplo.es:587` | Solo ese puerto |
| URL | `https://intranet.ejemplo.es:8443/portal` | El de la URL o el del esquema (`https` → 443) |
| IP o rango | `192.0.2.10`, `198.51.100.0/28` | Lista por defecto |
| IPv6 con puerto | `[2001:db8::10]:22` | Ese puerto |

### 2. Lance el escaneo

```bash
# Ejecución completa
python3 Post_Quantum_Crypto_Vulns.py -i activos.txt

# Con clave de NVD: pasa de unas 5 a unas 50 peticiones cada 30 s
export NVD_API_KEY=xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx
python3 Post_Quantum_Crypto_Vulns.py -i activos.txt -o informes/

# Más rápido: testssl.sh en modo reducido y más endpoints en paralelo
python3 Post_Quantum_Crypto_Vulns.py -i activos.txt --testssl-mode fast --tls-workers 12

# Certificate Transparency de todo el dominio y análisis de los 10 certificados más recientes
python3 Post_Quantum_Crypto_Vulns.py -i activos.txt --crtsh-subdomains --crtsh-deep 10

# Sin acceso a Internet: no consulta crt.sh, NVD, KEV ni EPSS
python3 Post_Quantum_Crypto_Vulns.py -i activos.txt --offline

# SYN scan (requiere privilegios)
sudo python3 Post_Quantum_Crypto_Vulns.py -i activos.txt --nmap-args "-sS"
```

Durante la ejecución se muestra una **barra de progreso** con el porcentaje de pruebas completadas, la fase en curso (de 7), las pruebas hechas en esa fase, el tiempo transcurrido y la última prueba terminada:

```text
[██████████████░░░░░░░░░░░░░░]  50.0% │ fase 2/7: Análisis TLS (testssl, sslscan, ML-KEM) │ 3/6 │ 00:02:42 │ testssl www.ejemplo.es:443
```

Cada fase pesa un porcentaje fijo del total (nmap 30 %, análisis TLS 40 %, crt.sh 5 %, análisis 3 %, CVE por versión 7 %, enriquecimiento de CVE 10 %, informes 5 %). Dentro de cada fase, la barra avanza con cada prueba terminada: cada activo escaneado, cada testssl, sslscan o sonda ML-KEM, y cada consulta a crt.sh o NVD. Así el porcentaje nunca retrocede aunque el número de servicios TLS solo se conozca al terminar nmap. Los mensajes de log se escriben por encima de la barra. Si la salida se redirige a un fichero, el progreso se registra como una línea cada 10 %. Con `--no-progress` la barra no se muestra.

### Paralelismo y escaneos grandes

El número de procesos simultáneos se ajusta automáticamente a los núcleos de la máquina que escanea. Se basa en mediciones de cuánta CPU consume cada herramienta:

- **nmap:** pasa casi todo el tiempo esperando respuestas (≈0,02 núcleos por proceso), así que se lanzan 8 procesos por núcleo, con un máximo de 32.
- **testssl.sh:** consume ≈0,6 núcleos por proceso, así que se lanzan 3 por núcleo, con un máximo de 48. Esta fase es la que más tarda en escaneos grandes y está limitada por la CPU: **cuantos más núcleos, más rápida**.
- **Límite por IP:** para no saturar un servidor con muchos servicios, nunca se analizan a la vez más de 4 endpoints de la misma IP (`--max-per-host`). Los endpoints se intercalan por IP para que este límite no deje procesos parados.
- **Valores explícitos:** `-w` y `--tls-workers` sustituyen siempre a los automáticos. La línea "Paralelismo" del resumen y del log indica los valores usados.

Para escaneos de cientos de activos:

- Use una máquina con varios núcleos: el análisis TLS es aproximadamente proporcional a `nº de endpoints TLS × 55 s de CPU ÷ núcleos`.
- Configure la clave de NVD (`NVD_API_KEY`): sin ella, cada consulta debe esperar 6,5 s.
- Avise a los equipos de monitorización: el número de conexiones simultáneas aumenta con el número de núcleos.

Si interrumpe la ejecución con `Ctrl+C`, el informe se genera igualmente con lo recogido hasta ese momento.

### Opciones

| Grupo | Opción | Descripción | Valor por defecto |
|---|---|---|---|
| Entrada/salida | `-i, --input` | Fichero de activos | *(obligatorio)* |
| | `-o, --output-dir` | Carpeta de salida | `informes` |
| nmap | `-p, --ports` | Puertos cuando el activo no indica ninguno | lista criptográfica |
| | `--top-ports N` | Usa `--top-ports N` en lugar de `-p` | — |
| | `--nmap-args` | Argumentos adicionales para nmap | — |
| | `-w, --workers` | Activos escaneados con nmap en paralelo | automático: 8 por núcleo (8–32) |
| | `--host-timeout`, `--script-timeout` | Tiempos máximos por activo y por NSE (s) | 1800 / 180 |
| TLS | `--testssl-path` | Ruta a `testssl.sh` | autodetección |
| | `--testssl-mode` | `full` o `fast` | `full` |
| | `--testssl-args` | Argumentos adicionales para testssl.sh | — |
| | `--openssl` | OpenSSL 3.5 o superior para la sonda ML-KEM | `openssl` del PATH |
| | `--tls-workers` | Endpoints TLS analizados en paralelo | automático: 3 por núcleo (3–48) |
| | `--max-per-host` | Máximo de endpoints TLS de una misma IP analizados a la vez | 4 |
| | `--tool-timeout` | Tiempo máximo de testssl/sslscan por endpoint (s) | 900 |
| | `--skip-testssl`, `--skip-sslscan`, `--skip-pqc-probe` | Omiten herramientas | — |
| crt.sh | `--skip-crtsh` | No consulta Certificate Transparency | — |
| | `--crtsh-subdomains` | Consulta también `%.dominio` | — |
| | `--crtsh-exclude-expired` | Excluye certificados caducados | — |
| | `--crtsh-deep N` | Analiza la clave y la firma de los N certificados vigentes más recientes | 5 |
| CVE | `--nvd-api-key` | Clave de NVD (o la variable `NVD_API_KEY`) | — |
| | `--skip-cve` | No consulta NVD, KEV ni EPSS | — |
| | `--skip-cpe-cves` | No busca CVE por versión de producto | — |
| | `--nvd-max-per-cpe` | Máximo de CVE por versión de producto | 300 |
| General | `--offline` | Sin consultas a Internet | — |
| | `--cache`, `--no-cache` | Caché de consultas (12–24 h) | `~/.cache/Post_Quantum_Crypto_Vulns/` |
| | `-v, --verbose` | Muestra los comandos ejecutados | — |
| | `--no-progress` | No muestra la barra de progreso | — |

---

## Resultados

En la carpeta de salida se generan:

```
informes/
├── 2026-12-11_13-23-49.xlsx      ← nombre = fecha y hora de lanzamiento
├── 2026-12-11_13-23-49.html
└── raw_2026-12-11_13-23-49/      ← evidencias en bruto
    ├── nmap_<activo>.xml
    ├── testssl_<host_puerto>.json
    └── sslscan_<host_puerto>.xml
```

### Informe HTML

Es un único fichero autocontenido, sin dependencias externas, que puede abrirse sin conexión o compartirse.

- **Filtros globales**: activo, endpoint, riesgo mínimo y búsqueda libre. Se aplican a todas las pestañas y recalculan los indicadores.
- **Por activo**: cada activo con su peor riesgo, su nivel PQC y sus vulnerabilidades. Al desplegarlo aparecen los endpoints afectados, la descripción y la remediación.
- **Por vulnerabilidad**: cada CVE o problema de configuración con su descripción, la remediación, CVSS, EPSS y KEV, y **todos los activos afectados**.
- **Ficha de activo o endpoint**: todo lo obtenido de cada servicio, que incluye datos generales, postura PQC, protocolos, suites, intercambio de claves, el certificado tal como lo ve cada herramienta, SSH, hallazgos, CVE, crt.sh y la evidencia en bruto de NSE y testssl.
- Pestañas de detalle: postura PQC, hallazgos, CVE, inventario criptográfico, certificados, crt.sh, SSH, servicios, resultados completos de testssl, salidas NSE y log.
- En todas las tablas: filtro por columna, ordenación, paginación y **exportación a CSV de la vista filtrada**. Pulsar un activo, endpoint o CVE lleva a su detalle.

### Informe XLSX

| Hoja | Contenido |
|---|---|
| `Resumen` | Metadatos, herramientas y sus versiones, recuentos y plazos |
| `Por_activo` | Una fila por par activo–vulnerabilidad, ordenada por el peor riesgo del activo. Incluye también los activos sin vulnerabilidades |
| `Por_vulnerabilidad` | Los mismos pares, ordenados por el riesgo de la vulnerabilidad |
| `Catalogo_vulnerabilidades` | Una fila por vulnerabilidad, con su descripción, la remediación y la lista de activos y endpoints afectados |
| `Resumen_Activos` | Una fila por activo con sus totales |
| `Detalle_Activos` | Todo lo obtenido de cada activo, en formato largo, agrupado en tres niveles plegables (activo › endpoint › detalle) |
| `Postura_PQC`, `Hallazgos`, `CVEs`, `Inventario_Cripto`, `Certificados`, `crt.sh`, `SSH`, `Activos_Servicios` | Vistas por endpoint |
| `testssl_completo`, `NSE_salida` | Evidencia en bruto |
| `Log` | Desarrollo de la ejecución, avisos y errores |

Todas las hojas tienen autofiltro y paneles inmovilizados, y el riesgo se resalta con colores. Las celdas *Activo* y *Endpoint* enlazan a su sitio en `Detalle_Activos`.

---

## Metodología

### Clasificación de algoritmos

| Riesgo | Significado | Ejemplos |
|---|---|---|
| **CRÍTICO** | Roto o explotable hoy | SSLv2/v3, suites NULL, EXPORT o anónimas, RC4, DES, MD5, DH < 1024, `ssh-dss`, `diffie-hellman-group1-sha1` |
| **ALTO** | Obsoleto o débil | TLS 1.0/1.1, 3DES (SWEET32), intercambio RSA estático (sin PFS), firmas SHA-1, RSA < 2048, `ssh-rsa` |
| **MEDIO** | Clásico y **vulnerable a un ordenador cuántico** (*harvest now, decrypt later*), o modo CBC | ECDHE/DHE/X25519 sin componente PQ, certificados RSA/ECDSA, suites CBC |
| **BAJO** | Robusto pero no conforme con CNSA 2.0 | AES-128, ChaCha20, SHA-256, TLS 1.2, `sntrup761x25519` |
| **OK** | Post-cuántico o conforme con CNSA 2.0 | TLS 1.3, `TLS_AES_256_GCM_SHA384`, `X25519MLKEM768`, `SecP384r1MLKEM1024`, `mlkem768x25519-sha256`, ML-DSA |

Cada elemento indica además si es **vulnerable a un ordenador cuántico**, si es **conforme con CNSA 2.0** (ML-KEM-1024, ML-DSA-87, AES-256, SHA-384), una **recomendación** y un **plazo**: inmediato, 31/12/2030 para el intercambio de claves o 31/12/2031 para las firmas.

### Nivel de preparación PQC por endpoint

| Nivel | Criterio | Acción |
|---|---|---|
| **0 · Criptografía rota** | SSLv2/v3 o alguna suite crítica | Deshabilitar de inmediato |
| **1 · Clásico legado** | Sin TLS 1.3, o SSH con algoritmos SHA-1, 3DES/Blowfish o MAC truncados | Habilitar TLS 1.3 y retirar TLS 1.0/1.1 |
| **2 · Moderno clásico** | TLS 1.3 sin KEM post-cuántico | Habilitar `X25519MLKEM768` |
| **3 · KEX híbrido PQ** | Ofrece ML-KEM híbrido | Para CNSA 2.0: ML-KEM-1024 + AES-256. Planificar certificados ML-DSA |
| **4 · Alineado con CNSA 2.0** | ML-KEM-1024 y `TLS_AES_256_GCM_SHA384` | Mantener y migrar las firmas |

### Vulnerabilidades y priorización

Hay dos tipos de vulnerabilidad:

- **CVE**:
  - los que reportan testssl.sh, los NSE y sslscan (confianza *Alta*);
  - los que se deducen de la configuración (Logjam, SWEET32, BEAST, Terrapin…), con confianza *Media*;
  - los que corresponden a la **versión del producto** (CPE de nmap) en NVD, con confianza *Media* o *Baja*.
- **Configuración**: hallazgos sin CVE, como "TLS 1.3 no ofrecido", "Sin intercambio de claves post-cuántico", "Suites anónimas" o "Cadena de confianza no válida".

Cada vulnerabilidad lleva una **descripción en español y una remediación**, tomadas de una base de conocimiento incluida (`intel/kb.py`). Así hay descripción aunque NVD no esté accesible; si un CVE no está en la base, se usa la descripción oficial de NVD.

| Fuente | Clave | Aporta |
|---|---|---|
| [NVD (NIST)](https://nvd.nist.gov) | Opcional. Sube el límite de unas 5 a unas 50 peticiones cada 30 s | CVSS (v4.0 > v3.1 > v3.0 > v2), CWE, descripción y CVE por CPE |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | — | Explotación activa, fecha de alta, fecha límite y uso en ransomware |
| [FIRST EPSS](https://www.first.org/epss) | — | Probabilidad de explotación en 30 días y su percentil |

| Prioridad | Criterio |
|---|---|
| **P1 · Crítica** | En KEV, o EPSS ≥ 0,5, o CVSS ≥ 9 con EPSS ≥ 0,1 |
| **P2 · Alta** | CVSS ≥ 7 o EPSS ≥ 0,1 |
| **P3 · Media** | CVSS ≥ 4 |
| **P4 · Baja** | El resto |

---

## Limitaciones

- **CVE por versión de banner**: muchas distribuciones aplican parches sin cambiar el número de versión (*backporting*). Por eso los CVE de origen `NVD-CPE` se marcan con confianza *Media* o *Baja* y deben comprobarse contra el paquete instalado.
- **Visión externa**: solo se ve lo que el servicio ofrece por la red. La criptografía en reposo, las librerías internas o la firma de código requieren un inventario en el propio host.
- **Duración**: testssl.sh en modo `full` tarda entre 1 y 3 minutos por endpoint y es la fase que más pesa. Vea [Paralelismo y escaneos grandes](#paralelismo-y-escaneos-grandes).
- **Detección**: el escaneo es activo y ruidoso. Avise a los equipos de monitorización antes de lanzarlo.
- **Disponibilidad de crt.sh**: el servicio es inestable a menudo. Se reintenta y, si no responde, se deja de consultar en esa ejecución y queda constancia en el Log.
- **Sonda ML-KEM directa**: necesita OpenSSL 3.5 o superior en el equipo que escanea. Sin ella, la detección de KEM depende de testssl.sh 3.3dev o posterior.

---

## Personalización

El script está organizado en secciones, cada una con un encabezado comentado (`# ====` + nombre en mayúsculas). Para adaptarlo:

| Qué cambiar | Sección del script |
|---|---|
| Puertos por defecto, scripts NSE, servicios STARTTLS, URLs de las fuentes, niveles PQC y plazos | `CONFIG` |
| Reglas de clasificación (riesgo, vulnerabilidad cuántica, CNSA 2.0, recomendación) | `CLASSIFY`, una función por tipo de elemento |
| Descripciones y remediaciones de vulnerabilidades: añada una entrada `ID: (nombre, descripción, remediación)` a `VULN_KB` (el ID puede ser un CVE o el de un hallazgo de testssl o nmap) | `KB` |
| Nuevos scripts NSE: añádalos a `NSE_SCRIPTS` e interprete su salida en `parse_nmap_scripts` | `CONFIG` y `NMAP` |
| Criterios de prioridad de los CVE | `CVE` (función `priority`) |
| Columnas y hojas de los informes | `COLUMNS` |
| Aspecto y comportamiento del informe HTML (plantilla, CSS y JavaScript) | constantes `_REPORT_HTML`, `_REPORT_CSS` y `_REPORT_JS` al principio del script |
| Opciones de la línea de comandos | `CLI` |

En la interfaz web:

| Qué cambiar | Fichero |
|---|---|
| Rutas de la API, validación de opciones y lanzamiento del escáner | `webui.py` (función `build_args` para añadir una opción nueva) |
| Estructura, estilos y comportamiento de la página | `web/index.html`, `web/app.css`, `web/app.js` |

---

## Ficheros del proyecto

```
Post_Quantum_Crypto_Vulns/
├── Post_Quantum_Crypto_Vulns.py   # escáner y generador de informes (también se usa solo, desde la línea de comandos)
├── webui.py                       # servidor local de la interfaz web (solo biblioteca estándar de Python)
├── web/
│   ├── index.html                 # estructura de la interfaz
│   ├── app.css                    # estilos
│   ├── app.js                     # lógica: validación, lanzamiento, seguimiento e historial
│   └── favicon.svg
├── .gitignore                     # excluye escaneos/, informes y listas de activos: no los suba a GitHub
└── README.md
```

Cada escaneo lanzado desde la interfaz se guarda en `escaneos/<fecha>-<id>/` con:
- `activos.txt`, los activos validados;
- `scan.json`, las opciones y el comando, sin la clave de NVD;
- `status.json`, el progreso;
- `scan.log`, el registro;
- los informes `.xlsx` y `.html`;
- la carpeta `raw_*` con las evidencias.

---

## Referencias

- NSA, [*Immediate Actions to Push Toward Post-Quantum* (PP-26-4956)](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF), diciembre de 2026.
- NSA, [CNSA 2.0 FAQ](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF).
- SentinelOne, [*Answering the NSA's Post-Quantum Call: How SentinelOne Helps Customers Find Weak Encryption*](https://www.sentinelone.com/blog/answering-the-nsa-s-post-quantum-call-how-sentinelone-helps-customers-find-weak-encryption/).
- NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA) y NIST IR 8547 (*Transition to Post-Quantum Cryptography Standards*).
- Herramientas: [nmap](https://nmap.org), [testssl.sh](https://github.com/testssl/testssl.sh), [sslscan](https://github.com/rbsec/sslscan) y [crt.sh](https://crt.sh).

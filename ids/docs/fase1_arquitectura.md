# NetSentinel IDS — FASE 1: Arquitectura y Diseño del Sistema

> **Sistema Inteligente de Detección de Intrusiones con Automatización Forense**  
> Plataforma: Kali Linux | Lenguaje: Python 3 | Entorno: Local / Sin contenedores

---

## 1. Visión General del Sistema

NetSentinel IDS es un sistema de detección de intrusiones (IDS) de tipo **Network-based (NIDS)** que opera en modo pasivo, capturando y analizando el tráfico de red en tiempo real. Su diseño sigue el modelo **monolítico modular**: todos los componentes se ejecutan en un único proceso Python, comunicándose a través de funciones y una base de datos SQLite compartida.

```
┌────────────────────────────────────────────────────────────────┐
│                     NetSentinel IDS                            │
│                                                                │
│   Entrada: Tráfico de Red (interfaz de red física/virtual)    │
│                          │                                     │
│              ┌───────────▼───────────┐                        │
│              │   Packet Sniffer      │  ← scapy / pyshark     │
│              └───────────┬───────────┘                        │
│                          │                                     │
│         ┌────────────────┼────────────────┐                   │
│         ▼                ▼                ▼                   │
│  ┌─────────────┐  ┌─────────────┐  ┌──────────────┐         │
│  │  Whitelist  │  │ DNS Monitor │  │Threat Intel  │         │
│  │  Checker    │  │ HTTP Monitor│  │(AbuseIPDB)   │         │
│  └──────┬──────┘  └──────┬──────┘  └──────┬───────┘         │
│         │                │                 │                   │
│         └────────────────┼─────────────────┘                  │
│                          ▼                                     │
│              ┌───────────────────────┐                        │
│              │   Database (SQLite)   │                        │
│              └───────────┬───────────┘                        │
│                          │                                     │
│              ┌───────────▼───────────┐                        │
│              │  Alert & Report Engine│                        │
│              └───────────┬───────────┘                        │
│                          │                                     │
│         ┌────────────────┼────────────────┐                   │
│         ▼                ▼                ▼                   │
│  ┌─────────────┐  ┌─────────────┐  ┌──────────────┐         │
│  │  Email Alert│  │  CSV Report │  │  Forensic    │         │
│  │  (SMTP/SSL) │  │  Generator  │  │  (WHOIS/RDAP)│         │
│  └─────────────┘  └─────────────┘  └──────────────┘         │
└────────────────────────────────────────────────────────────────┘
```

---

## 2. Tipo de IDS: Network-Based IDS (NIDS)

| Característica | Detalle |
|---|---|
| **Modo de operación** | Pasivo (sin modificar tráfico) |
| **Punto de captura** | Interfaz de red (ej. `eth0`, `wlan0`) |
| **Protocolo objetivo** | ARP, IP, TCP, UDP, DNS, HTTP |
| **Método de detección** | Basado en reglas (whitelist/blacklist) + Threat Intel externa |
| **Respuesta** | Pasiva: alerta, log, correo, reporte forense |
| **Persistencia** | SQLite + archivos CSV + logs estructurados |

---

## 3. Arquitectura Modular

El sistema se divide en **8 módulos** con responsabilidades únicas y bien definidas:

### 3.1 Módulo: `packet_sniffer.py` — Motor de Captura

**Responsabilidad:** Capturar paquetes de red en tiempo real desde la interfaz especificada.

```
┌────────────────────────────────────────────────────┐
│ packet_sniffer.py                                  │
│                                                    │
│  scapy.sniff() → callback por cada paquete        │
│       ├─ Extrae: src_ip, dst_ip, src_mac, proto   │
│       ├─ Llama a whitelist.check_packet()         │
│       ├─ Llama a dns_monitor.analyze_packet()     │
│       └─ Llama a threat_intel.check_ip()          │
└────────────────────────────────────────────────────┘
```

**Protocolos analizados:**
- `ARP` → extrae MAC origen
- `IP/TCP/UDP` → extrae IP origen/destino
- `DNS` → extrae dominio consultado
- `HTTP` → extrae host del encabezado (puerto 80)

---

### 3.2 Módulo: `whitelist.py` — Control de Acceso (Capas 2 y 3)

**Responsabilidad:** Comparar IPs y MACs capturadas contra la lista de dispositivos autorizados.

```
┌────────────────────────────────────────────────────┐
│ whitelist.py                                       │
│                                                    │
│  load_whitelist() → lee config/whitelist.json     │
│  check_ip(ip)   → retorna True si autorizada      │
│  check_mac(mac) → retorna True si autorizada      │
│  handle_violation(ip, mac, pkt_info):             │
│       ├─ Registra en DB (tabla: violations)       │
│       ├─ Genera log estructurado                  │
│       └─ Dispara alert.send_email()               │
└────────────────────────────────────────────────────┘
```

**Conceptos de seguridad implementados:**
- **Identificación:** cada dispositivo tiene IP y MAC registradas
- **Autenticación:** comparación exacta contra whitelist
- **Autorización:** solo dispositivos en whitelist pueden generar tráfico sin alerta

---

### 3.3 Módulo: `dns_monitor.py` — Monitor de Sitios

**Responsabilidad:** Interceptar consultas DNS y peticiones HTTP para registrar qué dominios son visitados.

```
┌────────────────────────────────────────────────────┐
│ dns_monitor.py                                     │
│                                                    │
│  analyze_packet(pkt):                             │
│       ├─ Si es DNS query:                         │
│       │    extrae: dominio, src_ip, timestamp     │
│       │    guarda en DB (tabla: dns_queries)      │
│       │    actualiza top_domains counter          │
│       └─ Si es HTTP (puerto 80):                  │
│            extrae: Host header, src_ip            │
│            guarda en DB (tabla: http_requests)    │
│                                                   │
│  get_top_domains(n=10) → lista top N dominios    │
│  export_csv() → genera reports/dns_report.csv    │
└────────────────────────────────────────────────────┘
```

---

### 3.4 Módulo: `threat_intel.py` — Inteligencia de Amenazas

**Responsabilidad:** Consultar APIs externas para determinar si una IP es maliciosa.

```
┌────────────────────────────────────────────────────┐
│ threat_intel.py                                    │
│                                                    │
│  check_ip_abuseipdb(ip):                          │
│       ├─ GET https://api.abuseipdb.com/api/v2/    │
│       │   check?ipAddress={ip}                    │
│       ├─ Retorna: score, categories, country      │
│       └─ Si score > THRESHOLD: → alerta crítica  │
│                                                   │
│  check_ip_virustotal(ip): (opcional)              │
│       └─ GET https://www.virustotal.com/...       │
│                                                   │
│  Cache local (dict en memoria):                   │
│       └─ evita consultas repetidas (TTL 5 min)   │
└────────────────────────────────────────────────────┘
```

**Nota:** Las IPs privadas (RFC 1918) y localhost se excluyen automáticamente de las consultas externas.

---

### 3.5 Módulo: `forensic.py` — Automatización Forense

**Responsabilidad:** Cuando se detecta una IP de alta amenaza, ejecutar investigación forense automática.

```
┌────────────────────────────────────────────────────┐
│ forensic.py                                        │
│                                                    │
│  run_whois(ip) → ejecuta whois via python-whois   │
│       └─ extrae: registrant, org, country, email  │
│                                                   │
│  run_rdap(ip) → consulta https://rdap.arin.net/   │
│       └─ extrae: ASN, handle, name, abuse email   │
│                                                   │
│  build_forensic_report(ip):                       │
│       ├─ combina WHOIS + RDAP                     │
│       ├─ guarda en DB (tabla: forensic_reports)   │
│       └─ retorna dict con toda la información     │
└────────────────────────────────────────────────────┘
```

---

### 3.6 Módulo: `alerts.py` — Motor de Alertas

**Responsabilidad:** Centralizar el envío de alertas por correo electrónico con distintos niveles de criticidad.

```
┌────────────────────────────────────────────────────┐
│ alerts.py                                          │
│                                                    │
│  Nivel de alertas:                                │
│  ├─ INFO    → dispositivo desconocido detectado   │
│  ├─ WARNING → dominio sospechoso visitado         │
│  └─ CRITICAL→ IP maliciosa confirmada (AbuseIPDB) │
│                                                   │
│  send_email(subject, body, level):               │
│       ├─ Usa smtplib + ssl (TLS en puerto 587)   │
│       ├─ Credenciales desde .env                 │
│       └─ Body incluye timestamp, datos, contexto │
│                                                   │
│  send_forensic_alert(ip, forensic_data):         │
│       └─ Email con reporte forense completo      │
└────────────────────────────────────────────────────┘
```

---

### 3.7 Módulo: `database.py` — Persistencia

**Responsabilidad:** Gestionar todas las operaciones con SQLite.

```
┌────────────────────────────────────────────────────┐
│ database.py                                        │
│                                                    │
│  Tablas:                                          │
│  ├─ violations     → IP/MAC no autorizadas        │
│  ├─ dns_queries    → dominios consultados         │
│  ├─ http_requests  → URLs HTTP visitadas          │
│  ├─ threat_events  → IPs maliciosas detectadas    │
│  └─ forensic_reports → resultados WHOIS/RDAP      │
│                                                   │
│  Funciones:                                       │
│  ├─ init_db()      → crea tablas si no existen   │
│  ├─ insert_*(data) → inserta registro            │
│  └─ query_*(filters) → consulta con filtros      │
└────────────────────────────────────────────────────┘
```

---

### 3.8 Módulo: `utils.py` — Utilidades

**Responsabilidad:** Funciones auxiliares compartidas por todos los módulos.

```
┌────────────────────────────────────────────────────┐
│ utils.py                                           │
│                                                    │
│  setup_logger(name) → logger con rich + filehandler│
│  is_private_ip(ip)  → True si RFC1918/loopback    │
│  get_timestamp()    → ISO 8601 timestamp           │
│  format_mac(mac)    → normaliza MAC a XX:XX:XX:.. │
│  load_env()         → carga .env con python-dotenv │
│  generate_csv(data, filepath) → escribe CSV        │
└────────────────────────────────────────────────────┘
```

---

### 3.9 Módulo: `main.py` — Punto de Entrada

**Responsabilidad:** Orquestar todos los módulos, parsear argumentos CLI, iniciar el sniffer.

```
┌────────────────────────────────────────────────────┐
│ main.py                                            │
│                                                    │
│  1. Carga .env y configuración                    │
│  2. Inicializa base de datos                      │
│  3. Carga whitelist                               │
│  4. Muestra banner con rich                       │
│  5. Inicia packet_sniffer en loop principal       │
│  6. Maneja CTRL+C para salida limpia              │
│  7. Genera reporte final al salir                 │
└────────────────────────────────────────────────────┘
```

---

## 4. Flujo Completo de Ejecución

```
sudo python3 main.py
         │
         ▼
┌─────────────────────┐
│  Inicialización     │
│  - Carga .env       │
│  - Abre SQLite DB   │
│  - Lee whitelist    │
│  - Muestra banner   │
└────────┬────────────┘
         │
         ▼
┌─────────────────────┐
│  Bucle Principal    │◄──────────────────────┐
│  scapy.sniff()      │                       │
└────────┬────────────┘                       │
         │                                    │
    ┌────▼────┐                               │
    │ Paquete │                               │
    │capturado│                               │
    └────┬────┘                               │
         │                                    │
    ┌────▼──────────────────────────────┐     │
    │ ANÁLISIS DE CAPAS                 │     │
    │                                   │     │
    │ ¿Es ARP?  → extrae MAC           │     │
    │ ¿Es IP?   → extrae src/dst IP    │     │
    │ ¿Es DNS?  → extrae dominio       │     │
    │ ¿Es HTTP? → extrae Host header   │     │
    └────┬──────────────────────────────┘     │
         │                                    │
    ┌────▼──────────────────────────────┐     │
    │ WHITELIST CHECK                   │     │
    │                                   │     │
    │ ¿IP en whitelist? → OK           │     │
    │ ¿MAC en whitelist? → OK          │     │
    │                                   │     │
    │ ¿NO autorizado?                   │     │
    │   → log violation                 │     │
    │   → DB insert                     │     │
    │   → email ALERT                   │     │
    └────┬──────────────────────────────┘     │
         │                                    │
    ┌────▼──────────────────────────────┐     │
    │ DNS/HTTP MONITOR                  │     │
    │                                   │     │
    │ → guarda dominio en DB           │     │
    │ → actualiza contador dominios    │     │
    └────┬──────────────────────────────┘     │
         │                                    │
    ┌────▼──────────────────────────────┐     │
    │ THREAT INTELLIGENCE               │     │
    │                                   │     │
    │ ¿IP pública?                      │     │
    │   → consulta AbuseIPDB            │     │
    │   ¿Score > 50?                    │     │
    │     → email CRITICAL              │     │
    │     → inicia FORENSIC             │     │
    │       → WHOIS + RDAP              │     │
    │       → email FORENSE             │     │
    └────┬──────────────────────────────┘     │
         │                                    │
         └────────────────────────────────────┘
                    (siguiente paquete)

         CTRL+C
         │
         ▼
┌─────────────────────┐
│  Cierre limpio      │
│  - Genera CSV final │
│  - Muestra estadíst.│
│  - Cierra DB        │
│  - Muestra top 10   │
│    dominios         │
└─────────────────────┘
```

---

## 5. Diseño de Base de Datos SQLite

```sql
-- Violaciones de whitelist
CREATE TABLE violations (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp   TEXT NOT NULL,
    src_ip      TEXT,
    src_mac     TEXT,
    dst_ip      TEXT,
    protocol    TEXT,
    reason      TEXT,       -- 'IP_NOT_AUTHORIZED' | 'MAC_NOT_AUTHORIZED'
    alerted     INTEGER DEFAULT 0
);

-- Consultas DNS capturadas
CREATE TABLE dns_queries (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp   TEXT NOT NULL,
    src_ip      TEXT,
    domain      TEXT,
    query_type  TEXT        -- 'A', 'AAAA', 'MX', etc.
);

-- Peticiones HTTP capturadas
CREATE TABLE http_requests (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp   TEXT NOT NULL,
    src_ip      TEXT,
    dst_ip      TEXT,
    host        TEXT,
    method      TEXT
);

-- Eventos de amenazas (Threat Intel)
CREATE TABLE threat_events (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp       TEXT NOT NULL,
    ip              TEXT,
    abuse_score     INTEGER,
    country         TEXT,
    isp             TEXT,
    categories      TEXT,   -- JSON string
    source          TEXT    -- 'abuseipdb' | 'virustotal'
);

-- Reportes forenses
CREATE TABLE forensic_reports (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp       TEXT NOT NULL,
    ip              TEXT,
    whois_raw       TEXT,
    rdap_raw        TEXT,
    org             TEXT,
    asn             TEXT,
    country         TEXT,
    abuse_email     TEXT
);
```

---

## 6. Árbol del Proyecto

```
ids/
│
├── src/
│   ├── main.py              # Orquestador principal + CLI
│   ├── packet_sniffer.py    # Motor de captura con scapy
│   ├── whitelist.py         # Control acceso Capa 2/3
│   ├── dns_monitor.py       # Monitoreo DNS + HTTP
│   ├── alerts.py            # Motor de alertas SMTP/SSL
│   ├── threat_intel.py      # AbuseIPDB + VirusTotal
│   ├── forensic.py          # WHOIS + RDAP automático
│   ├── database.py          # Abstracción SQLite
│   └── utils.py             # Utilidades compartidas
│
├── config/
│   ├── whitelist.json       # IPs y MACs autorizadas
│   ├── blacklist.json       # Dominios/IPs bloqueados
│   └── settings.json        # Configuración general
│
├── reports/                 # CSV y reportes generados
│   └── .gitkeep
│
├── logs/                    # Archivos de log estructurados
│   └── .gitkeep
│
├── docs/
│   ├── manual_usuario.md    # Manual completo
│   ├── arquitectura.md      # Este documento
│   ├── legal.md             # Análisis legal México
│   └── bibliografia.md      # Referencias APA
│
├── ids.db                   # Base de datos SQLite (auto-generada)
├── requirements.txt         # Dependencias Python
├── .env.example             # Plantilla de variables de entorno
├── .env                     # Credenciales reales (NO subir a git)
├── .gitignore               # Excluye .env, ids.db, logs, reports
└── README.md                # Inicio rápido
```

---

## 7. Dependencias del Proyecto

### 7.1 Librerías Python (requirements.txt)

| Librería | Versión | Uso |
|---|---|---|
| `scapy` | ≥ 2.5.0 | Captura y análisis de paquetes de red |
| `pyshark` | ≥ 0.6 | Análisis alternativo con TShark (opcional) |
| `python-dotenv` | ≥ 1.0.0 | Carga segura de variables de entorno |
| `requests` | ≥ 2.31.0 | Consultas HTTP a APIs (AbuseIPDB, RDAP) |
| `rich` | ≥ 13.0.0 | Salida en consola con colores y tablas |
| `python-whois` | ≥ 0.9.4 | Consultas WHOIS automatizadas |

### 7.2 Librerías Estándar de Python (sin instalación adicional)

| Módulo | Uso |
|---|---|
| `sqlite3` | Base de datos embebida |
| `smtplib` | Envío de correos SMTP |
| `ssl` | Cifrado TLS para correos |
| `json` | Lectura de configuraciones |
| `csv` | Generación de reportes |
| `logging` | Sistema de logs estructurados |
| `datetime` | Timestamps precisos |
| `os`, `sys` | Variables de entorno y sistema |
| `re` | Expresiones regulares para parsing |
| `ipaddress` | Validación de IPs (RFC1918) |
| `threading` | Procesamiento concurrente básico |

### 7.3 Herramientas del Sistema (Kali Linux)

| Herramienta | Uso |
|---|---|
| `whois` | Binario del sistema (complementa python-whois) |
| `tshark` | Backend de pyshark para captura avanzada |
| `python3-pip` | Gestión de paquetes Python |

---

## 8. Explicación Técnica de Decisiones de Diseño

### 8.1 ¿Por qué Scapy?

Scapy es la librería estándar para manipulación de paquetes en Python. Permite:
- Capturar paquetes en tiempo real con `sniff()`
- Decodificar protocolos ARP, IP, TCP, UDP, DNS automáticamente
- Funcionar sin depender de TShark instalado
- Operar con privilegios `sudo` directamente

### 8.2 ¿Por qué SQLite?

SQLite es ideal para este proyecto porque:
- No requiere servidor de base de datos separado
- El archivo `.db` es portátil y fácil de auditar
- Soporta consultas SQL completas para reportes
- Viene integrado en Python (módulo `sqlite3`)
- Suficiente para volúmenes académicos de tráfico

### 8.3 ¿Por qué .env y no hardcoded?

Las buenas prácticas de seguridad exigen separar configuración del código:
- `.env` permite cambiar credenciales sin tocar código fuente
- `.gitignore` evita que se publiquen secretos accidentalmente
- `python-dotenv` carga las variables al inicio de la ejecución
- Simula prácticas de producción reales (12-Factor App)

### 8.4 Concurrencia: Threading básico

Para no bloquear el sniffer mientras se hacen consultas API lentas (AbuseIPDB puede tardar 1-3 segundos), se usará `threading.Thread` para ejecutar:
- Consultas de Threat Intelligence
- Envío de correos

En hilos separados sin afectar la captura de paquetes.

### 8.5 Cache de IPs consultadas

Para evitar consultar AbuseIPDB por la misma IP cientos de veces por minuto:
- Se mantiene un diccionario `{ip: (resultado, timestamp)}`
- TTL de 5 minutos por entrada
- Reduce uso de API y latencia

---

## 9. Niveles de Alerta

```
┌────────────────────────────────────────────────────────────┐
│  NIVEL     │ COLOR  │ TRIGGER                              │
├────────────┼────────┼──────────────────────────────────────┤
│  INFO      │ 🟢     │ Paquete normal procesado             │
│  WARNING   │ 🟡     │ IP/MAC no en whitelist               │
│  CRITICAL  │ 🔴     │ AbuseIPDB score > 50                 │
│  FORENSIC  │ 🟣     │ WHOIS/RDAP completado en IP crítica  │
└────────────────────────────────────────────────────────────┘
```

---

## 10. Consideraciones de Seguridad del Propio IDS

| Riesgo | Mitigación |
|---|---|
| Credenciales expuestas | `.env` + `.gitignore` |
| Pérdida de logs | Logs con `RotatingFileHandler` (10 MB max) |
| API key AbuseIPDB comprometida | Variable de entorno, nunca en código |
| Evasión por cambio de MAC | Análisis de ambas capas (ARP + IP) |
| Flooding de alertas | Rate limiting: máximo 1 email por IP cada 5 min |

---

## 11. Limitaciones Conocidas (Scope Académico)

1. **No es un IPS**: No puede bloquear tráfico, solo detectar y alertar
2. **Sin cifrado de tráfico HTTPS**: El SNI en TLS puede capturarse, pero no el contenido
3. **Dependencia de red**: Requiere estar en la misma red (o modo monitor en Wi-Fi)
4. **Volumen**: Para tráfico masivo (>10,000 pkt/s) se requeriría optimización adicional
5. **AbuseIPDB gratuito**: Límite de 1,000 consultas/día en plan free

---

## Resumen de la Fase 1

✅ Arquitectura NIDS basada en captura pasiva con Scapy  
✅ 8 módulos con responsabilidades únicas y bien definidas  
✅ Flujo completo desde captura hasta alerta forense  
✅ Base de datos SQLite con 5 tablas especializadas  
✅ Sistema de alertas por niveles (INFO / WARNING / CRITICAL / FORENSIC)  
✅ Árbol de proyecto completo con 14 archivos principales  
✅ Stack tecnológico 100% Python + Kali Linux sin Docker  
✅ Decisiones de diseño justificadas técnicamente  

---

**Siguiente Fase:** Una vez aprobada esta arquitectura, la FASE 2 creará toda la estructura de carpetas, `requirements.txt`, `.env.example`, archivos de configuración JSON y la base de datos SQLite con sus tablas.

# NetSentinel IDS — Arquitectura del Sistema

## Sistema Inteligente de Detección de Intrusiones con Automatización Forense

**Versión:** 1.0  
**Plataforma:** Kali Linux  
**Lenguaje:** Python 3.10+  

---

## 1. Tipo de IDS

NetSentinel IDS es un **Network-Based IDS (NIDS)** que opera en modo **pasivo**: captura y analiza el tráfico de red en tiempo real sin modificarlo ni bloquearlo.

| Característica | Detalle |
|---|---|
| **Modo de operación** | Pasivo (sin modificar tráfico) |
| **Punto de captura** | Interfaz de red (`eth0`, `wlan0`, etc.) |
| **Protocolos analizados** | ARP, IP, TCP, UDP, DNS, HTTP |
| **Método de detección** | Whitelist/Blacklist + Threat Intelligence externa |
| **Respuesta** | Pasiva: alerta, log, correo, reporte forense |
| **Persistencia** | SQLite + archivos CSV + logs estructurados |

---

## 2. Vista General del Sistema

```
┌────────────────────────────────────────────────────────────────┐
│                     NetSentinel IDS                            │
│                                                                │
│   Entrada: Tráfico de Red (interfaz de red física/virtual)    │
│                          │                                     │
│              ┌───────────▼───────────┐                        │
│              │   Packet Sniffer      │  ← Scapy               │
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
│  │  (SMTP/TLS) │  │  Generator  │  │ (WHOIS+RDAP) │         │
│  └─────────────┘  └─────────────┘  └──────────────┘         │
└────────────────────────────────────────────────────────────────┘
```

---

## 3. Módulos del Sistema

### 3.1 `packet_sniffer.py` — Motor de Captura

Usa **Scapy** para capturar paquetes en tiempo real y enrutarlos a los analizadores correspondientes.

```
scapy.sniff() → callback por cada paquete
     ├─ Extrae: src_ip, dst_ip, src_mac, protocolo
     ├─ → whitelist.check_packet()
     ├─ → dns_monitor.analyze_packet()
     └─ → threat_intel.check_ip()
```

**Protocolos manejados:** ARP · IP · TCP · UDP · DNS · HTTP (puerto 80)

---

### 3.2 `whitelist.py` — Control de Acceso (Capas 2 y 3)

Compara IPs y MACs de cada paquete contra `config/whitelist.json`.

```
load_whitelist()   → lee config/whitelist.json
check_ip(ip)       → True si autorizada
check_mac(mac)     → True si autorizada
handle_violation() → DB insert + log + email WARNING
```

**Implementa los principios:**
- **Identificación:** IP + MAC registradas
- **Autenticación:** comparación exacta contra whitelist
- **Autorización:** solo dispositivos en whitelist circulan sin alerta

---

### 3.3 `dns_monitor.py` — Monitor de Sitios Web

Intercepta consultas DNS y peticiones HTTP (puerto 80) para registrar qué dominios visita cada dispositivo.

```
analyze_packet(pkt):
     ├─ DNS query  → extrae dominio, src_ip → DB dns_queries
     └─ HTTP/80    → extrae Host header → DB http_requests

get_top_domains(n=10)  → ranking de dominios
export_csv()           → reports/dns_queries_*.csv
```

**Nota:** DNS over HTTPS (DoH, puerto 443) no es interceptable en texto plano.

---

### 3.4 `threat_intel.py` — Inteligencia de Amenazas

Consulta **AbuseIPDB** para determinar si una IP es maliciosa. Incluye caché en memoria para minimizar el uso de la API.

```
check_ip(ip):
     ├─ ¿IP privada RFC 1918? → ignorar
     ├─ ¿En caché (TTL 5 min)? → retornar resultado cacheado
     └─ GET api.abuseipdb.com → score, categories, country
          └─ score > THRESHOLD (default 50):
               ├─ alert_engine.send_threat_critical()  [hilo]
               └─ ForensicEngine.run(ip)               [hilo]
```

**Rate limiting:** máximo 10 req/min, cooldown de 5 min entre alertas por IP.

---

### 3.5 `forensic.py` — Automatización Forense

Se ejecuta en un hilo separado cuando se detecta una IP crítica. Consulta 6 endpoints RDAP + WHOIS.

```
ForensicEngine.run(ip, abuse_score):
     ├─ Paso 1: _query_rdap(ip)
     │    Itera: rdap.org → ARIN → LACNIC → RIPE → APNIC → AFRINIC
     │    Extrae: org, ASN, país, abuse_email (jCard RFC 9083)
     ├─ Paso 2: _query_whois(ip)  [python-whois]
     ├─ Paso 3: db.insert_forensic_report()
     ├─ Paso 4: _save_text_report() → reports/forensic_IP_*.txt
     └─ Paso 5: alert_engine.send_forensic_report() → correo HTML
```

| RIR | Cobertura | Endpoint |
|---|---|---|
| RDAP.org | Router multi-RIR | `https://rdap.org/ip/{ip}` |
| ARIN | América del Norte | `https://rdap.arin.net/registry/ip/{ip}` |
| LACNIC | América Latina | `https://rdap.lacnic.net/rdap/ip/{ip}` |
| RIPE NCC | Europa/Medio Oriente | `https://rdap.db.ripe.net/ip/{ip}` |
| APNIC | Asia-Pacífico | `https://rdap.apnic.net/ip/{ip}` |
| AFRINIC | África | `https://rdap.afrinic.net/rdap/ip/{ip}` |

---

### 3.6 `alerts.py` — Motor de Alertas

Centraliza el envío de correos SMTP/TLS con 4 niveles de criticidad.

```
send_unauthorized_device()  → ⚠ WARNING   (IP/MAC no en whitelist)
send_blacklist_domain()     → ⚠ WARNING   (dominio en blacklist)
send_threat_critical()      → 🔴 CRITICAL  (AbuseIPDB score alto)
send_forensic_report()      → 🔬 FORENSIC  (WHOIS+RDAP completado)
```

**Configuración:** Gmail con contraseña de aplicación (SMTP puerto 587 + STARTTLS).

---

### 3.7 `database.py` — Persistencia SQLite

Gestiona todas las operaciones con SQLite en modo thread-safe.

```sql
-- 5 tablas
violations        → IP/MAC no autorizadas
dns_queries       → dominios consultados
http_requests     → URLs HTTP visitadas
threat_events     → IPs maliciosas detectadas
forensic_reports  → resultados WHOIS/RDAP
```

---

### 3.8 `utils.py` — Utilidades Compartidas

```
setup_logger(name)      → logger con Rich + RotatingFileHandler (10MB/5 backups)
is_private_ip(ip)       → True si RFC1918 / loopback
get_timestamp()         → ISO 8601 timestamp
format_mac(mac)         → normaliza MAC a XX:XX:XX:XX:XX:XX
load_env()              → carga .env con python-dotenv
generate_csv(data, fp)  → escribe archivo CSV
```

---

### 3.9 `main.py` — Orquestador + CLI

```
1. Parsea argumentos CLI (argparse)
2. Carga .env y configuración
3. Inicializa Database, WhitelistChecker, AlertEngine,
   DNSMonitor, ThreatIntelEngine, ForensicEngine
4. Muestra banner Rich + tabla de configuración
5. Inicia PacketSniffer en bucle principal
6. Maneja CTRL+C → estadísticas finales + exporta CSV
```

---

## 4. Flujo Completo de Ejecución

```
sudo python3 src/main.py
         │
    [Inicialización]
    Carga .env → SQLite → Whitelist → Banner
         │
    [Bucle: scapy.sniff()]
         │
    ┌────▼────┐
    │ Paquete │
    └────┬────┘
         │
    ┌────▼──────────────────────────────────┐
    │ ANÁLISIS DE CAPAS                     │
    │  ARP  → extrae MAC                   │
    │  IP   → extrae src/dst IP            │
    │  DNS  → extrae dominio               │
    │  HTTP → extrae Host header           │
    └────┬──────────────────────────────────┘
         │
    ┌────▼──────────────────────────────────┐
    │ WHITELIST CHECK                       │
    │  IP/MAC en whitelist? → OK           │
    │  NO autorizado?                       │
    │    → DB + log + email WARNING        │
    └────┬──────────────────────────────────┘
         │
    ┌────▼──────────────────────────────────┐
    │ DNS/HTTP MONITOR                      │
    │  → guarda dominio en DB             │
    │  → actualiza contador               │
    └────┬──────────────────────────────────┘
         │
    ┌────▼──────────────────────────────────┐
    │ THREAT INTELLIGENCE                   │
    │  IP pública? → AbuseIPDB            │
    │  Score > 50?                          │
    │    → email CRITICAL     [hilo 1]    │
    │    → ForensicEngine     [hilo 2]    │
    │       → RDAP + WHOIS               │
    │       → email FORENSIC  [hilo 3]   │
    └────┬──────────────────────────────────┘
         │
    (siguiente paquete)

    CTRL+C
         │
    [Cierre limpio]
    Estadísticas finales + Top 10 dominios
    Exporta CSV → Cierra DB
```

---

## 5. Esquema de Base de Datos

```sql
CREATE TABLE violations (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp   TEXT NOT NULL,
    src_ip      TEXT,
    src_mac     TEXT,
    dst_ip      TEXT,
    protocol    TEXT,
    reason      TEXT,    -- 'IP_NOT_AUTHORIZED' | 'MAC_NOT_AUTHORIZED'
    alerted     INTEGER DEFAULT 0
);

CREATE TABLE dns_queries (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp   TEXT NOT NULL,
    src_ip      TEXT,
    domain      TEXT,
    query_type  TEXT     -- 'A', 'AAAA', 'MX', etc.
);

CREATE TABLE http_requests (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp   TEXT NOT NULL,
    src_ip      TEXT,
    dst_ip      TEXT,
    host        TEXT,
    method      TEXT
);

CREATE TABLE threat_events (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp       TEXT NOT NULL,
    ip              TEXT,
    abuse_score     INTEGER,
    country         TEXT,
    isp             TEXT,
    categories      TEXT,  -- JSON string
    source          TEXT   -- 'abuseipdb'
);

CREATE TABLE forensic_reports (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp       TEXT NOT NULL,
    ip              TEXT,
    org             TEXT,
    asn             TEXT,
    asn_description TEXT,
    country         TEXT,
    abuse_email     TEXT,
    network_name    TEXT,
    rdap_source     TEXT,
    whois_raw       TEXT,
    rdap_raw        TEXT
);
```

---

## 6. Dependencias

### Librerías Python

| Librería | Versión | Uso |
|---|---|---|
| `scapy` | ≥ 2.5.0 | Captura y análisis de paquetes |
| `pyshark` | ≥ 0.6 | Análisis alternativo con TShark |
| `python-dotenv` | ≥ 1.0.0 | Variables de entorno seguras |
| `requests` | ≥ 2.31.0 | HTTP a AbuseIPDB, RDAP |
| `rich` | ≥ 13.0.0 | Consola con colores y tablas |
| `python-whois` | ≥ 0.9.4 | Consultas WHOIS automáticas |

### Módulos estándar de Python (sin instalación)

`sqlite3` · `smtplib` · `ssl` · `json` · `csv` · `logging` · `datetime` · `os` · `sys` · `re` · `ipaddress` · `threading` · `argparse`

### Herramientas del sistema (Kali Linux)

| Herramienta | Uso |
|---|---|
| `tshark` | Backend de PyShark |
| `whois` | Complemento de python-whois |
| `arp-scan` | Descubrimiento de dispositivos |

---

## 7. Decisiones de Diseño

### ¿Por qué arquitectura monolítica modular?

Se eligió un único proceso Python con múltiples módulos (en lugar de microservicios) porque:
- El proyecto es académico: la simplicidad facilita la comprensión
- SQLite no requiere servidor separado
- El sniffer y los analizadores deben compartir estado en tiempo real
- `threading` es suficiente para la concurrencia necesaria (I/O-bound)

### ¿Por qué Scapy sobre PyShark?

Scapy permite captura directa sin depender de TShark instalado, ofrece mejor rendimiento y decodifica ARP/IP/DNS de forma nativa. PyShark queda como alternativa opcional.

### ¿Por qué SQLite sobre una DB en red?

- No requiere servidor: portátil y auditarle directamente
- API SQL completa para reportes ad-hoc
- Viene integrado en Python (`sqlite3`)
- Suficiente para volúmenes académicos de tráfico

### ¿Por qué .env y no configuración hardcodeada?

Sigue el modelo **12-Factor App**: separar configuración del código permite cambiar credenciales sin modificar fuente, y `.gitignore` evita exponer secretos en repositorios.

### Concurrencia: Threading para I/O-bound

Las consultas a APIs externas (AbuseIPDB ~1-3s, RDAP ~3-10s) se ejecutan en hilos separados para no bloquear la captura de paquetes. Se usa `threading.Thread` (no asyncio) para mantener la simplicidad.

---

## 8. Niveles de Alerta

```
┌────────────────────────────────────────────────────────────┐
│  NIVEL     │ COLOR  │ TRIGGER                              │
├────────────┼────────┼──────────────────────────────────────┤
│  INFO      │ 🟢     │ Paquete normal procesado             │
│  WARNING   │ 🟡     │ IP/MAC no en whitelist               │
│  CRITICAL  │ 🔴     │ AbuseIPDB score ≥ 50                 │
│  FORENSIC  │ 🟣     │ WHOIS/RDAP completado                │
└────────────────────────────────────────────────────────────┘
```

---

## 9. Limitaciones del Sistema

| Limitación | Descripción |
|---|---|
| **No es IPS** | Solo detecta, no bloquea tráfico |
| **Sin descifrado TLS** | No puede ver contenido HTTPS |
| **DoH** | DNS over HTTPS elude el monitor DNS |
| **Volumen** | Para >10,000 pkt/s se requiere optimización |
| **API gratuita** | AbuseIPDB: 1,000 consultas/día en plan free |
| **Red local** | Requiere estar en la misma red o modo monitor |

---

## 10. Seguridad del Propio IDS

| Riesgo | Mitigación |
|---|---|
| Credenciales expuestas | `.env` + `.gitignore` |
| Pérdida de logs | `RotatingFileHandler` (10 MB, 5 backups) |
| API key comprometida | Variable de entorno, nunca en código |
| Flooding de alertas | Rate limiting: 1 email por IP cada 5 min |
| Evasión por cambio de MAC | Análisis de ambas capas (ARP + IP) |

---

*NetSentinel IDS — Arquitectura del Sistema v1.0*

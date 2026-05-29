# NetSentinel IDS — FASE 2: Estructura y Configuración ✅

## Archivos Creados

### Árbol final verificado

```
ids/
├── .env.example             ✅ Plantilla de credenciales (15 variables)
├── .gitignore               ✅ Protege .env, .db, logs/, reports/
├── README.md                ✅ Inicio rápido + referencia de módulos
├── requirements.txt         ✅ 5 dependencias externas + notas stdlib
│
├── config/
│   ├── whitelist.json       ✅ IPs, MACs y redes CIDR autorizadas
│   ├── blacklist.json       ✅ Dominios e IPs bloqueados + keywords
│   └── settings.json        ✅ Config completa de todos los módulos
│
├── docs/
│   └── .gitkeep             ✅ (se llenará en Fase 7)
│
├── logs/
│   └── .gitkeep             ✅ (logs generados en runtime)
│
├── reports/
│   └── .gitkeep             ✅ (CSVs generados en runtime)
│
└── src/
    ├── __init__.py          ✅ Hace src/ un paquete Python
    ├── database.py          ✅ SQLite — 5 tablas, WAL mode, thread-safe
    └── utils.py             ✅ Logger Rich, validación IP/MAC, CSV, .env
```

---

## Descripción de cada archivo

### `requirements.txt`
```
scapy>=2.5.0          # Captura y análisis de paquetes
pyshark>=0.6          # Backend alternativo con TShark
python-dotenv>=1.0.0  # Variables de entorno seguras
requests>=2.31.0      # HTTP a APIs externas
rich>=13.0.0          # Consola con colores y tablas
python-whois>=0.9.4   # Consultas WHOIS automatizadas
```

### `.env.example` → Variables configuradas
| Variable | Propósito |
|---|---|
| `SMTP_SENDER` / `SMTP_PASSWORD` | Credenciales de correo |
| `SMTP_HOST` / `SMTP_PORT` | Servidor SMTP (Gmail: 587 TLS) |
| `ALERT_RECIPIENT` | Email que recibe las alertas |
| `ABUSEIPDB_API_KEY` | API gratuita Threat Intelligence |
| `VIRUSTOTAL_API_KEY` | API opcional VirusTotal |
| `NETWORK_INTERFACE` | Interfaz de red (eth0, wlan0...) |
| `ABUSE_SCORE_THRESHOLD` | Umbral criticidad (0-100, default: 50) |
| `LOG_LEVEL` | DEBUG/INFO/WARNING/ERROR |
| `ALERT_COOLDOWN_SECONDS` | Anti-spam de emails (default: 300s) |
| `THREAT_CACHE_TTL` | TTL del caché de IPs (default: 300s) |
| `DB_PATH` / `LOG_DIR` / `REPORTS_DIR` | Rutas del sistema |

### `database.py` — Esquema SQLite

| Tabla | Propósito | Columnas clave |
|---|---|---|
| `violations` | IP/MAC no autorizadas | src_ip, src_mac, reason, alerted |
| `dns_queries` | Dominios consultados | domain, src_ip, query_type |
| `http_requests` | URLs HTTP visitadas | host, method, path, src_ip |
| `threat_events` | IPs maliciosas detectadas | ip, abuse_score, is_critical |
| `forensic_reports` | Resultados WHOIS/RDAP | ip, asn, org, abuse_email |

**Características técnicas de `database.py`:**
- `threading.local()` — conexión independiente por hilo
- `threading.Lock()` — escrituras atómicas thread-safe
- `PRAGMA journal_mode=WAL` — mejor rendimiento concurrente
- `sqlite3.Row` — acceso por nombre de columna
- Índices en campos de búsqueda frecuente (ip, domain, timestamp)

### `utils.py` — Funciones disponibles

| Función | Propósito |
|---|---|
| `setup_logger(name)` | Logger Rich (consola) + archivo rotativo 10MB |
| `load_env()` | Carga .env desde la raíz del proyecto |
| `get_env(key, default, required)` | Variable de entorno con validación |
| `is_private_ip(ip)` | RFC1918 + loopback + link-local |
| `is_valid_ip(ip)` | Valida IPv4 con ipaddress module |
| `is_broadcast_ip/mac(addr)` | Detecta broadcast |
| `is_multicast_ip/mac(addr)` | Detecta multicast |
| `ip_in_network(ip, cidr)` | Pertenencia a red CIDR |
| `normalize_mac(mac)` | Normaliza a XX:XX:XX:XX:XX:XX |
| `get_timestamp()` | ISO 8601 con microsegundos |
| `get_timestamp_for_filename()` | Formato seguro para archivos |
| `generate_csv(data, path)` | Exporta lista de dicts a CSV |
| `load_json_config(path)` | Carga JSON ignorando claves `_comment` |
| `get_local_ip()` | IP local de la máquina |
| `format_bytes(n)` | Formato legible (KB/MB/GB) |
| `sanitize_for_log(s)` | Elimina caracteres de control |

---

## Instrucciones de Instalación en Kali Linux

### Paso 1: Ir al directorio del proyecto
```bash
cd ~/Desktop/IDS/ids
# o donde hayas clonado el repositorio
```

### Paso 2: Instalar dependencias del sistema
```bash
sudo apt update
sudo apt install -y python3-pip tshark whois
```

### Paso 3: Instalar dependencias Python
```bash
pip3 install -r requirements.txt
```

### Paso 4: Configurar credenciales
```bash
cp .env.example .env
nano .env
# Completar: SMTP_*, ABUSEIPDB_API_KEY, NETWORK_INTERFACE
```

### Paso 5: Configurar tu whitelist
```bash
nano config/whitelist.json
# Agregar tus IPs y MACs autorizadas
# Ver IPs en red: sudo arp-scan --localnet
# Ver tu MAC: ip link show eth0
```

### Paso 6: Verificar que database.py funciona
```bash
python3 -c "
import sys; sys.path.insert(0, 'src')
from database import Database
db = Database('test.db')
print('✅ Base de datos inicializada correctamente')
print('Tablas:', db.get_summary_stats())
import os; os.remove('test.db')
"
```

---

## Siguiente: FASE 3

Con la estructura en su lugar, la **FASE 3** implementará:
- `packet_sniffer.py` — Motor de captura con Scapy
- `whitelist.py` — Control de acceso Capa 2 y 3
- `main.py` — Orquestador con banner Rich y CLI

¿Apruebas la Fase 2 y continuamos?

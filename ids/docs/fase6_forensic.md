# NetSentinel IDS — FASE 6: Automatización Forense ✅

## Sistema Completo — Inventario de Módulos

```
src/                        KB    Fase
├── main.py               25.3   Orquestador + CLI + Dashboard Rich
├── packet_sniffer.py     21.3   Motor de captura Scapy
├── whitelist.py          14.4   Control acceso Capa 2/3
├── alerts.py             17.5   Motor SMTP/TLS — 4 niveles alerta
├── dns_monitor.py        25.6   Monitor DNS+HTTP + blacklist + CSV
├── threat_intel.py       29.0   AbuseIPDB + VirusTotal + caché
├── forensic.py           27.1   WHOIS + RDAP multi-RIR ← NUEVO
├── database.py           18.4   SQLite — 5 tablas thread-safe
└── utils.py              14.0   Logger, validación IP/MAC, helpers
```

**Total: 192 KB de código Python funcional**

---

## Arquitectura de forensic.py

### Clases implementadas

```
ForensicEngine           ← Motor principal
  └─ ForensicReport      ← Contenedor del reporte completo
```

### Flujo completo

```
ThreatIntelEngine._handle_critical(result)
    │
    └─► [hilo daemon] ForensicEngine.run(ip)
              │
         ┌────▼──────────────────────────────────┐
         │  Paso 1: _query_rdap(ip)               │
         │    Itera sobre 6 RIR endpoints:        │
         │    rdap.org → ARIN → LACNIC →          │
         │    RIPE → APNIC → AFRINIC              │
         │    Parsea vCard jCard (RFC 9083)       │
         │    Extrae: org, ASN, país, abuse email │
         └────┬──────────────────────────────────┘
              │
         ┌────▼──────────────────────────────────┐
         │  Paso 2: _query_whois(ip)              │
         │    python-whois → texto libre WHOIS   │
         │    _parse_whois_text() si RDAP         │
         │    no dio info completa                │
         └────┬──────────────────────────────────┘
              │
         ┌────▼──────────────────────────────────┐
         │  Paso 3: db.insert_forensic_report()  │
         │  Paso 4: _save_text_report()          │
         │          → reports/forensic_IP_*.txt  │
         │  Paso 5: alert_engine.send_forensic_  │
         │          report() → correo HTML       │
         └────────────────────────────────────────┘
```

---

## RIR Endpoints Consultados

| # | RIR | Cobertura geográfica | Endpoint |
|---|---|---|---|
| 1 | **RDAP.org** | Router multi-RIR | `https://rdap.org/ip/{ip}` |
| 2 | **ARIN** | América del Norte | `https://rdap.arin.net/registry/ip/{ip}` |
| 3 | **LACNIC** | América Latina y Caribe | `https://rdap.lacnic.net/rdap/ip/{ip}` |
| 4 | **RIPE NCC** | Europa, Medio Oriente | `https://rdap.db.ripe.net/ip/{ip}` |
| 5 | **APNIC** | Asia-Pacífico | `https://rdap.apnic.net/ip/{ip}` |
| 6 | **AFRINIC** | África | `https://rdap.afrinic.net/rdap/ip/{ip}` |

---

## Datos extraídos del ForensicReport

| Campo | Fuente | Descripción |
|---|---|---|
| `org` | RDAP + WHOIS | Organización propietaria de la IP |
| `asn` | RDAP + WHOIS | ASN (ej: "AS15169") |
| `asn_description` | RDAP | Descripción del ASN |
| `country` | RDAP + WHOIS | Código de país ISO (ej: "MX") |
| `abuse_email` | RDAP (role=abuse) + WHOIS | Email de contacto para reportar abuso |
| `network_name` | RDAP | Nombre de la red |
| `registrar` | RDAP | Registrador de la red |
| `whois_raw` | WHOIS | Texto completo del WHOIS |
| `rdap_raw` | RDAP | JSON completo de la respuesta |
| `rdap_source` | RDAP | RIR que respondió |

---

## Salidas del Motor Forense

### 1. Base de datos SQLite (`ids.db`)
Tabla `forensic_reports` — todos los campos del reporte

### 2. Archivo de texto (`reports/forensic_IP_*.txt`)
```
======================================================================
NETSENTINEL IDS — REPORTE FORENSE AUTOMÁTICO
======================================================================
Generado:        2025-01-15T14:30:25.123456
Versión IDS:     1.0

──────────────────────────────────────────────────────────────────────
DATOS DE LA IP INVESTIGADA
──────────────────────────────────────────────────────────────────────
IP:              1.2.3.4
Organización:    Evil Corp Ltd
ASN:             AS12345 — EVIL-AS
País:            RU
Email de Abuso:  abuse@evil-isp.ru
Fuente RDAP:     RIPE NCC

──────────────────────────────────────────────────────────────────────
DATOS RDAP
──────────────────────────────────────────────────────────────────────
Handle          1.2.3.4/24
Nombre Red      EVIL-NET
Start IP        1.2.3.0
End IP          1.2.3.255
País            RU

──────────────────────────────────────────────────────────────────────
WHOIS COMPLETO
──────────────────────────────────────────────────────────────────────
[... texto completo del WHOIS ...]
```

### 3. Correo forense HTML
Enviado a `ALERT_RECIPIENT` con toda la información + extracto WHOIS

---

## Cadena completa de eventos para una IP crítica

```
Paquete capturado
  → PacketSniffer._check_threat_intel(dst_ip)
    → ThreatIntelEngine.check_ip(ip)
      → AbuseIPDB API → score=85 (> umbral 50)
        → ThreatIntelEngine._handle_critical()
          → alert_engine.send_threat_critical()  [hilo 1]
             └─► Correo 🔴 CRÍTICO enviado

          → ForensicEngine.run(ip)               [hilo 2]
             ├─ RDAP multi-RIR
             ├─ WHOIS python-whois
             ├─ db.insert_forensic_report()
             ├─ _save_text_report() → reports/forensic_*.txt
             └─ alert_engine.send_forensic_report() [hilo 3]
                  └─► Correo 🔬 FORENSE con WHOIS adjunto
```

El usuario recibe **2 correos** para cada IP crítica:
1. 🔴 Alerta inmediata (dentro de ~1s)
2. 🔬 Reporte forense completo (~3-10s, cuando RDAP/WHOIS terminan)

---

## Pruebas en Kali Linux

### Prueba 1: Importar y verificar
```bash
cd ~/Desktop/IDS/ids
python3 -c "
import sys; sys.path.insert(0, 'src')
from forensic import ForensicEngine, ForensicReport
from database import Database
db = Database('test.db')
engine = ForensicEngine(db=db)
print('Motor forense:', engine)
import os; os.remove('test.db')
"
```

### Prueba 2: Análisis forense real
```bash
python3 -c "
import sys; sys.path.insert(0, 'src')
from utils import load_env
load_env()
from forensic import ForensicEngine
from database import Database
db = Database('test.db')
engine = ForensicEngine(db=db)

# Analizar una IP pública conocida
report = engine.run('8.8.8.8', abuse_score=0)
if report:
    print('Organización:', report.get('org'))
    print('ASN:', report.get('asn'))
    print('País:', report.get('country'))
    print('Abuse email:', report.get('abuse_email'))
else:
    print('Sin datos')
import os; os.remove('test.db')
"
```

### Prueba 3: Solo RDAP
```bash
python3 -c "
import sys; sys.path.insert(0, 'src')
from forensic import ForensicEngine
engine = ForensicEngine()
rdap = engine.get_rdap_only('1.1.1.1')
import json; print(json.dumps(rdap, indent=2)[:500])
"
```

### Prueba 4: IDS completo con todos los módulos
```bash
sudo python3 src/main.py --interface eth0
# La tabla de configuración ahora mostrará:
# ✓ Forense (WHOIS+RDAP) | RIR endpoints: 6 | ✓ Activo
```

---

## Próxima: FASE 7 — Documentación

La **FASE 7** generará:
- `docs/manual_usuario.md` — Manual completo paso a paso
- `docs/legal.md` — Análisis legal México (LFPDPPP)
- `docs/bibliografia.md` — Referencias APA
- Sección de troubleshooting con errores comunes

¿Apruebas la Fase 6 y continuamos con la documentación?

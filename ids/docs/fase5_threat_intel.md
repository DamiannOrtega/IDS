# NetSentinel IDS — FASE 5: Threat Intelligence ✅

## Módulos del Sistema (Estado Actual)

```
src/
├── threat_intel.py   ✅  29.0 KB — Motor AbuseIPDB + VirusTotal opcional
├── dns_monitor.py    ✅  25.6 KB — (Fase 4)
├── main.py           ✅  24.7 KB — ThreatIntelEngine integrado
├── packet_sniffer.py ✅  21.3 KB — _run_threat_check actualizado
├── alerts.py         ✅  17.5 KB — (Fase 3)
├── database.py       ✅  18.4 KB — (Fase 2)
├── whitelist.py      ✅  14.4 KB — (Fase 3)
└── utils.py          ✅  14.0 KB — (Fase 2)
```

---

## Arquitectura de threat_intel.py

### Clases implementadas

```
ThreatIntelEngine          ← Motor principal
  ├─ _CacheEntry           ← Entrada del caché con TTL
  └─ ThreatIntelResult     ← Contenedor de resultado de API
```

### Flujo de check_ip()

```
PacketSniffer._check_threat_intel(dst_ip)
        │
        └─► ThreatIntelEngine.check_ip(ip)
                │
           ┌────▼────────────────────────────────────────┐
           │ ¿IP privada/broadcast/multicast/segura? → None
           └────┬────────────────────────────────────────┘
                │
           ┌────▼──────────────────┐
           │ ¿En caché (no expirado)? → retorna resultado cacheado
           └────┬──────────────────┘
                │
           ┌────▼────────────────────────────────┐
           │ ¿Rate limit OK? (<10 req/min)        │
           │   NO → retorna None (espera)         │
           └────┬────────────────────────────────┘
                │
           ┌────▼──────────────────────────────────┐
           │ _query_abuseipdb(ip)                  │
           │   → GET abuseipdb.com/api/v2/check    │
           │   → Parsea JSON → ThreatIntelResult   │
           │   → Maneja 401/429/422/timeout        │
           └────┬──────────────────────────────────┘
                │
           ┌────▼──────────────────────────────────┐
           │ Guardar en caché (TTL: 300s default)  │
           │ Guardar en DB (tabla: threat_events)  │
           └────┬──────────────────────────────────┘
                │
           ┌────▼──────────────────────────────────┐
           │ ¿score >= umbral (default: 50)?        │
           │   SÍ → _handle_critical(result)        │
           │          ├─ log WARNING rojo           │
           │          ├─ alert_engine.send_threat_  │
           │          │  critical() [hilo]          │
           │          └─ forensic_engine.run()      │
           │             [hilo — Fase 6]            │
           └────────────────────────────────────────┘
```

---

## ThreatIntelResult — Atributos

| Atributo | Tipo | Descripción |
|---|---|---|
| `ip` | str | IP analizada |
| `abuse_score` | int | Puntaje 0-100 (0=limpia, 100=muy maliciosa) |
| `country_code` | str | Código de país ISO (ej: "MX", "RU", "CN") |
| `isp` | str | Proveedor de internet |
| `domain` | str | Dominio asociado a la IP |
| `usage_type` | str | Tipo de uso (Commercial, ISP, Data Center...) |
| `categories` | list[int] | IDs de categorías de abuso |
| `category_names` | list[str] | Nombres legibles de categorías |
| `is_critical` | bool | True si score >= umbral |
| `is_whitelisted` | bool | True si AbuseIPDB la marca como de confianza |
| `source` | str | `"abuseipdb"` o `"virustotal"` |
| `from_cache` | bool | True si el resultado viene del caché local |

---

## Manejo de Errores HTTP de la API

| Código | Causa | Acción |
|---|---|---|
| `200` | Éxito | Parsear y retornar resultado |
| `401` | API key inválida | Desactivar motor + log ERROR |
| `422` | IP inválida/privada | Retornar None silenciosamente |
| `429` | Límite diario alcanzado | Desactivar 5 min + log WARNING |
| Timeout | Sin respuesta en 10s | Retornar None + log WARNING |
| ConnectionError | Sin internet | Retornar None + log WARNING |

---

## Caché Local de IPs

| Parámetro | Default | Variable .env |
|---|---|---|
| TTL por IP limpia | 300s (5 min) | `THREAT_CACHE_TTL` |
| TTL por IP fallida | 60s (1 min) | Fijo |
| Rate limit | 10 req/min | `THREAT_MAX_RPM` |
| Exclusiones automáticas | 8.8.8.8, 1.1.1.1, etc. | Hard-coded |

---

## IPs excluidas automáticamente

```python
_WELL_KNOWN_SAFE = {
    "8.8.8.8", "8.8.4.4",        # Google DNS
    "1.1.1.1", "1.0.0.1",        # Cloudflare
    "9.9.9.9", "149.112.112.112", # Quad9
    "208.67.222.222",              # OpenDNS
}
```
Además de todas las RFC 1918, loopback, link-local, broadcast y multicast.

---

## Niveles de Log por Score

| Score | Color | Mensaje |
|---|---|---|
| >= umbral (50) | 🔴 WARNING | `IP CRÍTICA DETECTADA` |
| 25-49 | 🟡 INFO | `IP SOSPECHOSA` |
| 0-24 | 🟢 DEBUG | `IP LIMPIA` |

---

## Configuración en .env

```bash
# API key gratuita — registro en https://www.abuseipdb.com/register
ABUSEIPDB_API_KEY=tu_api_key_aqui

# Umbral de criticidad (0-100) — default: 50
ABUSE_SCORE_THRESHOLD=50

# TTL del caché en segundos — default: 300 (5 min)
THREAT_CACHE_TTL=300

# Máximo de requests por minuto — default: 10
THREAT_MAX_RPM=10

# VirusTotal (opcional)
VIRUSTOTAL_API_KEY=tu_vt_key_aqui
VIRUSTOTAL_ENABLED=false
```

---

## Pruebas en Kali Linux

### Prueba 1: Importar y verificar
```bash
cd ~/Desktop/IDS/ids
python3 -c "
import sys; sys.path.insert(0, 'src')
from threat_intel import ThreatIntelEngine, ThreatIntelResult
from database import Database
db = Database('test.db')

# Sin API key (modo degradado)
engine = ThreatIntelEngine(db=db)
print('Motor:', engine)
print('Stats:', engine.get_stats())
import os; os.remove('test.db')
"
```

### Prueba 2: Consulta real con API key configurada
```bash
# Primero configurar .env con ABUSEIPDB_API_KEY real
cp .env.example .env
nano .env  # Poner tu API key

python3 -c "
import sys; sys.path.insert(0, 'src')
from utils import load_env
load_env()
from threat_intel import ThreatIntelEngine
from database import Database
db = Database('test.db')
engine = ThreatIntelEngine(db=db)

# IP pública de prueba (conocida como maliciosa en AbuseIPDB)
result = engine.check_ip_force('218.92.0.187')
if result:
    print(f'IP: {result.ip}')
    print(f'Score: {result.abuse_score}/100')
    print(f'País: {result.country_code}')
    print(f'ISP: {result.isp}')
    print(f'Crítica: {result.is_critical}')
    print(f'Categorías: {result.category_names}')
else:
    print('Sin resultado (verificar API key)')
import os; os.remove('test.db')
"
```

### Prueba 3: IDS completo con Threat Intel activo
```bash
sudo python3 src/main.py --interface eth0 --threshold 25
# --threshold 25: más sensible para ver más alertas en pruebas
```

---

## Siguiente: FASE 6

Con Threat Intelligence activo, la **FASE 6** implementará:
- `forensic.py` — WHOIS + RDAP automático
- Conexión con `ThreatIntelEngine.forensic_engine`
- Correo forense completo con reporte WHOIS

¿Apruebas la Fase 5 y continuamos?

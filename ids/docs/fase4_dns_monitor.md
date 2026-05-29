# NetSentinel IDS — FASE 4: Monitor DNS/HTTP ✅

## Módulo Implementado

```
src/
├── dns_monitor.py    ✅  25.6 KB — Monitor DNS + HTTP completo
├── main.py           ✅  23.7 KB — Integración DNSMonitor activa
├── packet_sniffer.py ✅  21.1 KB — Callbacks dns_monitor activos
├── alerts.py         ✅  (Fase 3)
├── whitelist.py      ✅  (Fase 3)
├── database.py       ✅  (Fase 2)
└── utils.py          ✅  (Fase 2)
```

---

## Arquitectura del DNSMonitor

```
PacketSniffer._handle_dns()  ──────► DNSMonitor.on_dns_query()
PacketSniffer._handle_http() ──────► DNSMonitor.on_http_request()
                                              │
                              ┌───────────────▼───────────────┐
                              │         DNSMonitor             │
                              │                               │
                              │  _domain_counter (Counter)    │
                              │  _http_counter   (Counter)    │
                              │  _ip_history     (defaultdict)│
                              │  _blacklist_domains (set)     │
                              │  _alerted_domains   (set)     │
                              └───────────────┬───────────────┘
                                              │
                       ┌──────────────────────┼─────────────────────┐
                       ▼                      ▼                     ▼
              Database (SQLite)        AlertEngine            CSV Reports
              (ya insertado          (correo si dominio     (3 archivos al
               por sniffer)           en blacklist)          finalizar)
```

---

## Funciones Principales de DNSMonitor

| Método | Propósito |
|---|---|
| `on_dns_query(src_ip, domain, query_type)` | Callback principal desde sniffer DNS |
| `on_http_request(src_ip, host, method)` | Callback principal desde sniffer HTTP |
| `_check_blacklist(src_ip, domain, event_type)` | Verifica blacklist + keywords |
| `_send_blacklist_alert(...)` | Email en hilo separado si hay hit |
| `get_top_domains(n=10)` | Top N dominios más consultados |
| `get_top_http_hosts(n=10)` | Top N hosts HTTP visitados |
| `get_ip_history(src_ip, limit=50)` | Historial de navegación por IP |
| `get_all_active_ips()` | Lista de IPs con actividad DNS/HTTP |
| `get_stats()` | Estadísticas de sesión para dashboard |
| `search_domain(query)` | Búsqueda de dominios por substring |
| `export_dns_csv()` | CSV de todas las consultas DNS |
| `export_top_domains_csv(n=100)` | CSV del ranking de dominios |
| `export_ip_activity_csv()` | CSV de actividad por IP origen |
| `export_all_reports()` | Genera los 3 CSV de una vez |
| `print_top_domains_table(n)` | Tabla Rich con top dominios |
| `print_ip_history_table(ip)` | Tabla Rich con historial de IP |

---

## Reportes CSV Generados Automáticamente

| Archivo | Contenido | Columnas |
|---|---|---|
| `dns_queries_YYYYMMDD_HH-MM-SS.csv` | Todas las consultas DNS | id, timestamp, src_ip, domain, query_type, response_ip |
| `top_domains_YYYYMMDD_HH-MM-SS.csv` | Ranking de dominios | rank, domain, count, source |
| `ip_activity_YYYYMMDD_HH-MM-SS.csv` | Resumen por IP | src_ip, total_events, dns_queries, http_requests, unique_domains, first_seen, last_seen |

---

## Verificación de Blacklist

La verificación se hace en 3 niveles:

```python
# Nivel 1: Coincidencia exacta
"malware.example.com" → en blacklist → ALERTA

# Nivel 2: Subdominio de dominio bloqueado
"evil.malware.example.com" → termina en ".malware.example.com" → ALERTA

# Nivel 3: Keyword sospechosa
"torrent-files.com" → contiene "torrent" → ALERTA
```

---

## Correo de Blacklist Hit

Cuando se detecta un dominio bloqueado, se envía un email con:
- Dominio detectado
- IP origen del cliente
- Tipo de evento (DNS o HTTP)
- Motivo del bloqueo
- Total de consultas a ese dominio
- Timestamp

---

## Filtrado de Dominios Locales

Los siguientes sufijos se ignoran automáticamente:
- `.local` — mDNS / Bonjour (Apple)
- `.arpa` — Consultas PTR de resolución inversa
- `.lan` — Redes locales comunes
- `.internal` — Redes corporativas internas
- `.home`, `.localdomain`, `.corp` — Otros locales

---

## Orden de Inicialización en main.py (corregido)

```
main()
  ├─ 1. Database
  ├─ 2. WhitelistChecker
  ├─ 3. AlertEngine
  ├─ 4. DNSMonitor(db=db, alert_engine=alert_engine)  ← orden correcto
  ├─ 5. PacketSniffer(interface)
  └─ 6. Inyección de dependencias:
         whitelist.db = db
         whitelist.alert_engine = alert_engine
         sniffer.whitelist_checker = whitelist
         sniffer.dns_monitor = dns_monitor   ← ACTIVO
         sniffer.db = db
```

---

## Pruebas en Kali Linux

### Prueba 1: Importar DNSMonitor
```bash
cd ~/Desktop/IDS/ids
python3 -c "
import sys; sys.path.insert(0, 'src')
from dns_monitor import DNSMonitor
from database import Database
db = Database('test.db')
monitor = DNSMonitor(db=db, blacklist_path='config/blacklist.json')
print('✅ DNSMonitor:', monitor)

# Simular consultas DNS
monitor.on_dns_query('192.168.1.5', 'google.com', 'A')
monitor.on_dns_query('192.168.1.5', 'github.com', 'A')
monitor.on_dns_query('192.168.1.10', 'google.com', 'A')
monitor.on_http_request('192.168.1.5', 'google.com', 'GET')

# Ver top dominios
print()
monitor.print_top_domains_table(5)

# Ver estadísticas
print()
print('Stats:', monitor.get_stats())

# Ver historial de IP
print()
monitor.print_ip_history_table('192.168.1.5')

# Exportar CSVs
paths = monitor.export_all_reports()
print('CSVs generados:', paths)

import os; os.remove('test.db')
"
```

### Prueba 2: Probar detección de blacklist
```bash
python3 -c "
import sys; sys.path.insert(0, 'src')
from dns_monitor import DNSMonitor
from database import Database
db = Database('test.db')
monitor = DNSMonitor(db=db, blacklist_path='config/blacklist.json')

# Esta consulta debería generar WARNING (dominio en blacklist)
monitor.on_dns_query('192.168.1.5', 'malware.example.com', 'A')

# Esta debería generar WARNING por keyword 'torrent'
monitor.on_dns_query('192.168.1.10', 'torrent-files.net', 'A')

import os; os.remove('test.db')
"
```

### Prueba 3: Iniciar el IDS completo
```bash
# Ver todas las interfaces disponibles
ip link show

# Iniciar el IDS (en Kali con interfaz real)
sudo python3 src/main.py --interface eth0

# En otra terminal, generar tráfico DNS:
nslookup google.com
nslookup github.com
curl http://example.com
```

### Prueba 4: Ver top dominios durante la ejecución
Al presionar CTRL+C, el IDS mostrará automáticamente:
1. 📊 Tabla de estadísticas de sesión
2. 🌐 Top 10 dominios más visitados (con 🥇🥈🥉 medals)
3. Exportación automática de 6 archivos CSV en `reports/`

---

## Siguiente: FASE 5

Con el monitor DNS/HTTP activo, la **FASE 5** implementará:
- `threat_intel.py` — Integración con AbuseIPDB
- Caché local de IPs consultadas (TTL configurable)
- Alertas críticas por correo cuando score > umbral
- Integración en `packet_sniffer.py` y `main.py`

¿Apruebas la Fase 4 y continuamos?

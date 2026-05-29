# NetSentinel IDS — FASE 3: Captura y Whitelist ✅

## Módulos Implementados

```
src/
├── whitelist.py      ✅  14.4 KB — Control acceso Capa 2/3
├── alerts.py         ✅  17.5 KB — Motor SMTP/TLS con 4 niveles
├── packet_sniffer.py ✅  20.9 KB — Motor de captura Scapy
├── main.py           ✅  22.1 KB — Orquestador + CLI + Dashboard Rich
├── database.py       ✅  (Fase 2)
└── utils.py          ✅  (Fase 2)
```

---

## Descripción Técnica de cada Módulo

### `whitelist.py` — WhitelistChecker

**Clase principal:** `WhitelistChecker`

| Método | Propósito |
|---|---|
| `reload()` | Recarga whitelist.json en caliente (thread-safe) |
| `is_ip_authorized(ip)` | Valida IP: lista directa + CIDR + broadcast/multicast |
| `is_mac_authorized(mac)` | Valida MAC normalizada: lista directa + broadcast |
| `check_packet(src_ip, src_mac, dst_ip, proto)` | **Punto de entrada principal** del sniffer |
| `_handle_violation(...)` | Registra en DB + aplica cooldown + dispara alerta |
| `add_ip/mac(addr)` | Agrega en tiempo de ejecución (solo en memoria) |
| `get_status()` | Retorna conteos para el dashboard |

**Características técnicas:**
- `threading.Lock()` para acceso thread-safe al conjunto de IPs/MACs
- Cooldown por IP: evita spam (default: 300s = 5 min por IP)
- Ignora automáticamente: broadcast, multicast, IPs inválidas
- Dependencias inyectadas: `db` y `alert_engine` se asignan desde `main.py`

---

### `alerts.py` — AlertEngine

**Clase principal:** `AlertEngine`

| Método | Nivel | Trigger |
|---|---|---|
| `send_whitelist_violation(...)` | ⚠ WARNING | IP/MAC no en whitelist |
| `send_threat_critical(...)` | 🔴 CRITICAL | Score AbuseIPDB > umbral |
| `send_forensic_report(...)` | 🔬 FORENSIC | WHOIS/RDAP completado |
| `send_test_email()` | ✅ INFO | Prueba manual con `--test-email` |

**Características técnicas:**
- SMTP con `STARTTLS` en puerto 587 (Gmail compatible)
- Credenciales 100% desde variables de entorno (.env)
- `threading.Thread(daemon=True)`: envío asíncrono (no bloquea el sniffer)
- Templates HTML responsivos con colores por nivel
- Cooldown por clave `{tipo}_{ip}`: evita duplicados
- `TimeoutError` capturado: 15s máximo por conexión SMTP

---

### `packet_sniffer.py` — PacketSniffer

**Clase principal:** `PacketSniffer`

| Método | Propósito |
|---|---|
| `start()` | Inicia sniff bloqueante (para main.py) |
| `start_background()` | Inicia en hilo daemon (para pruebas) |
| `stop()` | Para limpiamente con `threading.Event` |
| `_handle_arp(pkt)` | Extrae src_ip + src_mac → whitelist check |
| `_handle_ip(pkt)` | Enruta a TCP/UDP/DNS/HTTP handlers |
| `_handle_dns(pkt, src_ip)` | Extrae DNSQR.qname → DB + dns_monitor |
| `_handle_http(pkt, src_ip, dst_ip)` | Parsea Raw TCP → Host header |
| `_check_threat_intel(ip)` | Lanza hilo daemon de análisis |
| `get_stats()` | Retorna contadores + uptime + pkt/s |

**Decisiones técnicas:**
- `store=False` en `sniff()`: no acumula paquetes en RAM
- `stop_filter=lambda p: event.is_set()`: parada limpia desde CTRL+C
- Deduplicación de IPs en análisis: `_ips_being_analyzed: set`
- `try/except Exception` en el callback: un paquete malformado no detiene el sniffer
- DNS: itera sobre `qdcount` preguntas del paquete
- HTTP: parsea solo metadata (Method, Path, Host) — NO el cuerpo

---

### `main.py` — Orquestador

**Argumentos CLI disponibles:**

```bash
sudo python3 src/main.py --interface eth0         # Interfaz específica
sudo python3 src/main.py --interface wlan0        # WiFi
sudo python3 src/main.py --test-email             # Probar SMTP
sudo python3 src/main.py --show-whitelist         # Ver whitelist
sudo python3 src/main.py --export-csv             # Exportar CSV
sudo python3 src/main.py --verbose                # Debug logs
sudo python3 src/main.py --no-email               # Sin correos
sudo python3 src/main.py --threshold 75           # Umbral estricto
```

**Flujo de inicialización:**
```
main()
  ├─ 1. parse_args() + load_env()
  ├─ 2. Database(db_path)
  ├─ 3. WhitelistChecker(config/whitelist.json)
  ├─ 4. AlertEngine()
  ├─ 5. PacketSniffer(interface)
  ├─ 6. Inyección: whitelist.db + whitelist.alert_engine
  ├─ 7. Inyección: sniffer.whitelist_checker + sniffer.db
  ├─ 8. show_config_table()
  ├─ 9. sniffer.start()  ← BLOQUEANTE
  └─ CTRL+C → show_stats + show_top_domains + export_csv + db.close()
```

---

## Cómo Probar en Kali Linux

### Prerequisito: instalar dependencias
```bash
cd ~/Desktop/IDS/ids
pip3 install -r requirements.txt
```

### Prueba 1: Verificar que se importan correctamente
```bash
python3 -c "
import sys; sys.path.insert(0, 'src')
from database import Database
from utils import setup_logger, is_private_ip
from whitelist import WhitelistChecker
from alerts import AlertEngine
print('✅ Todos los módulos importados correctamente')
db = Database('test.db')
print('✅ DB inicializada:', db.get_summary_stats())
wl = WhitelistChecker('config/whitelist.json')
print('✅ Whitelist:', wl)
import os; os.remove('test.db')
"
```

### Prueba 2: Verificar SMTP (configurar .env primero)
```bash
cp .env.example .env
nano .env  # Completar SMTP_SENDER, SMTP_PASSWORD, ALERT_RECIPIENT
python3 src/main.py --test-email
```

### Prueba 3: Ver whitelist
```bash
python3 src/main.py --show-whitelist
```

### Prueba 4: Iniciar el IDS (requiere root)
```bash
# Ver interfaces disponibles
ip link show

# Iniciar el IDS
sudo python3 src/main.py --interface eth0
```

### Prueba 5: Generar una violación de whitelist
En otra terminal, mientras el IDS está activo:
```bash
# Ver dispositivos en tu red (su IP/MAC no estará en whitelist)
sudo arp-scan --localnet

# Puedes generar tráfico ARP desde otro dispositivo
# o agregar una IP falsa a la whitelist para probar la exclusión
```

---

## Diagrama de Flujo de Paquete (Fase 3)

```
Paquete capturado por Scapy
         │
    ┌────▼────────────────────────────────┐
    │ ¿Es ARP?                            │
    │   → extrae src_ip + src_mac        │
    │   → whitelist.check_packet()       │
    │       ├─ IP autorizada? ✓ → OK     │
    │       ├─ MAC autorizada? ✓ → OK    │
    │       └─ NO autorizado?            │
    │           → db.insert_violation()  │
    │           → alert_engine.send_     │
    │             whitelist_violation()  │
    │             [en hilo separado]     │
    └────┬────────────────────────────────┘
         │
    ┌────▼────────────────────────────────┐
    │ ¿Es IP?                             │
    │   → whitelist.check_packet(IP)     │
    │   ┌──────────────────────────────┐ │
    │   │ ¿DNS? → db.insert_dns_query  │ │
    │   │ ¿HTTP?→ db.insert_http_req   │ │
    │   └──────────────────────────────┘ │
    │   → _check_threat_intel(dst_ip)    │
    │     [hilo daemon separado]         │
    └─────────────────────────────────────┘
```

---

## Siguiente: FASE 4

Con el motor de captura funcionando, la **FASE 4** implementará:
- `dns_monitor.py` — Estadísticas, historial y exportación CSV de dominios
- Integración completa con `packet_sniffer.py`
- Reportes de sitios visitados

¿Apruebas la Fase 3 y continuamos?

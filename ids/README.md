# NetSentinel IDS 🛡️

**Sistema Inteligente de Detección de Intrusiones con Automatización Forense**

> Proyecto académico | Python 3 | Kali Linux | Sin Docker

---

## ¿Qué es NetSentinel?

NetSentinel IDS es un **Network-Based IDS (NIDS)** que captura tráfico de red en tiempo real y:

- 🔍 **Detecta dispositivos no autorizados** (IP y MAC fuera de whitelist)
- 🌐 **Monitorea sitios visitados** (DNS y HTTP)
- 🚨 **Consulta Threat Intelligence** (AbuseIPDB) para IPs maliciosas
- 🔬 **Automatiza análisis forense** (WHOIS + RDAP) ante amenazas críticas
- 📧 **Envía alertas por correo** con niveles WARNING / CRITICAL / FORENSIC
- 📊 **Genera reportes CSV** y persiste eventos en SQLite

---

## Inicio Rápido

```bash
# 1. Clonar / ir al directorio del proyecto
cd ids/

# 2. Instalar dependencias
pip3 install -r requirements.txt

# 3. Configurar credenciales
cp .env.example .env
nano .env    # Editar con tus datos reales

# 4. Editar lista blanca con tus IPs y MACs autorizadas
nano config/whitelist.json

# 5. Ejecutar el IDS (requiere root para captura de red)
sudo python3 src/main.py
```

---

## Estructura del Proyecto

```
ids/
├── src/
│   ├── main.py              # Punto de entrada principal
│   ├── packet_sniffer.py    # Motor de captura (Scapy)
│   ├── whitelist.py         # Control de acceso Capa 2/3
│   ├── dns_monitor.py       # Monitor DNS + HTTP
│   ├── alerts.py            # Motor de alertas SMTP/TLS
│   ├── threat_intel.py      # Integración AbuseIPDB
│   ├── forensic.py          # WHOIS + RDAP automático
│   ├── database.py          # Persistencia SQLite
│   └── utils.py             # Utilidades compartidas
├── config/
│   ├── whitelist.json       # IPs/MACs autorizadas
│   ├── blacklist.json       # Dominios/IPs bloqueados
│   └── settings.json        # Configuración general
├── reports/                 # CSV generados automáticamente
├── logs/                    # Logs estructurados del IDS
├── docs/                    # Documentación completa
├── requirements.txt
├── .env.example             # Plantilla de configuración
└── .gitignore
```

---

## Requisitos del Sistema

| Requisito | Versión mínima |
|---|---|
| Kali Linux | 2023.x o superior |
| Python | 3.10+ |
| Privilegios | `sudo` (para captura de red) |
| Memoria RAM | 512 MB |
| Disco | 500 MB libres |

---

## Variables de Entorno Requeridas

Copia `.env.example` a `.env` y configura:

| Variable | Descripción |
|---|---|
| `SMTP_SENDER` | Correo que envía las alertas |
| `SMTP_PASSWORD` | Contraseña de aplicación Gmail |
| `ALERT_RECIPIENT` | Correo que recibe las alertas |
| `ABUSEIPDB_API_KEY` | API key de AbuseIPDB (gratuita) |
| `NETWORK_INTERFACE` | Interfaz de red (ej: `eth0`) |

---

## Módulos del Sistema

| Módulo | Función |
|---|---|
| `packet_sniffer.py` | Captura paquetes ARP/IP/DNS/HTTP con Scapy |
| `whitelist.py` | Valida IPs y MACs contra lista autorizada |
| `dns_monitor.py` | Extrae y registra dominios visitados |
| `alerts.py` | Envía correos con niveles de criticidad |
| `threat_intel.py` | Consulta AbuseIPDB con caché local |
| `forensic.py` | WHOIS + RDAP automático en amenazas |
| `database.py` | SQLite con 5 tablas especializadas |
| `utils.py` | Logger, validación IP/MAC, CSV, helpers |

---

## Niveles de Alerta

| Nivel | Trigger | Correo |
|---|---|---|
| `INFO` | Paquete normal | ❌ No |
| `WARNING` | IP/MAC no autorizada | ✅ Sí |
| `CRITICAL` | AbuseIPDB score > 50 | ✅ Sí (urgente) |
| `FORENSIC` | WHOIS/RDAP completado | ✅ Sí (con reporte) |

---

## Documentación

- 📖 [Manual de Usuario](docs/manual_usuario.md)
- 🏗️ [Arquitectura del Sistema](docs/arquitectura.md)
- ⚖️ [Análisis Legal (México)](docs/legal.md)
- 📚 [Bibliografía APA](docs/bibliografia.md)

---

## Aviso Legal

Este sistema está diseñado para uso académico y monitoreo de redes propias o con autorización explícita del administrador. El uso en redes sin autorización puede constituir una violación a la Ley Federal de Telecomunicaciones y Radiodifusión y otras normativas aplicables.

---

## Licencia

Proyecto académico — Todos los derechos reservados.

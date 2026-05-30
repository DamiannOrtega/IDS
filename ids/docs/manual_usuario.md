# NetSentinel IDS — Manual de Usuario
## Sistema Inteligente de Detección de Intrusiones con Automatización Forense

**Versión:** 1.0  
**Plataforma:** Kali Linux  
**Lenguaje:** Python 3.10+  
**Autor:** Proyecto Académico IDS  

---

## ÍNDICE

1. [Introducción](#1-introducción)
2. [Requisitos del Sistema](#2-requisitos-del-sistema)
3. [Instalación Paso a Paso](#3-instalación-paso-a-paso)
4. [Configuración](#4-configuración)
5. [Ejecución del IDS](#5-ejecución-del-ids)
6. [Gestión de la Lista Blanca](#6-gestión-de-la-lista-blanca)
7. [Cómo Interpretar las Alertas](#7-cómo-interpretar-las-alertas)
8. [Reportes y Logs](#8-reportes-y-logs)
9. [Comandos Disponibles](#9-comandos-disponibles)
10. [Troubleshooting](#10-troubleshooting)

---

## 1. Introducción

**NetSentinel IDS** es un sistema de detección de intrusiones de red (NIDS) que monitorea el tráfico de red en tiempo real. Opera en modo **pasivo**: analiza el tráfico sin modificarlo ni bloquearlo.

### ¿Qué hace NetSentinel IDS?

| Función | Descripción |
|---|---|
| 🔍 Whitelist Capa 2/3 | Detecta dispositivos no autorizados por IP y MAC |
| 🌐 Monitor DNS/HTTP | Registra todos los dominios visitados en la red |
| 🚨 Threat Intelligence | Consulta AbuseIPDB para identificar IPs maliciosas |
| 🔬 Análisis Forense | Ejecuta WHOIS + RDAP automáticamente ante amenazas |
| 📧 Alertas por Correo | Notifica por email con 4 niveles de criticidad |
| 📊 Reportes CSV | Genera reportes exportables de toda la actividad |

### Lo que NO hace

- **No bloquea** tráfico (es un IDS, no un IPS)
- **No descifra** tráfico HTTPS (solo captura metadata)
- **No modifica** paquetes de red

---

## 2. Requisitos del Sistema

### Sistema Operativo
- Kali Linux 2023.x o superior (recomendado)
- Cualquier distribución Linux con Python 3.10+

### Hardware Mínimo
| Componente | Mínimo | Recomendado |
|---|---|---|
| CPU | 1 core | 2+ cores |
| RAM | 512 MB | 2 GB |
| Disco | 500 MB libres | 2 GB libres |
| Red | 1 interfaz de red | 1+ interfaces |

### Software Requerido
| Software | Versión | Verificar con |
|---|---|---|
| Python | 3.10+ | `python3 --version` |
| pip3 | Cualquiera | `pip3 --version` |
| tshark | Cualquiera | `tshark --version` |
| whois | Cualquiera | `whois --version` |

### Privilegios
El IDS **requiere privilegios root** para capturar paquetes de red:
```bash
#1. Clonar el repositorio (si aún no lo has hecho en la VM)
git clone https://github.com/DamiannOrtega/IDS.git

#2. Entrar al directorio del proyecto
cd IDS/ids

#3. Verificar que estás en el lugar correcto
ls

#4. Verificar si eres root
whoami   # debe mostrar "root"

# O ejecutar con sudo si no eres root
sudo python3 src/main.py
```

---

## 3. Instalación Paso a Paso

### Paso 1: Actualizar el sistema
```bash
sudo apt update && sudo apt upgrade -y
```

### Paso 2: Instalar dependencias del sistema
```bash
sudo apt install -y \
    python3 \
    python3-pip \
    tshark \
    whois \
    arp-scan \
    net-tools
```

> **Nota sobre tshark:** Durante la instalación puede preguntar si usuarios no-root pueden capturar paquetes. Selecciona **No** (el IDS siempre usa sudo).

### Paso 3: Ir al directorio del proyecto
```bash
# Si clonaste desde Git:
cd ~/Desktop/IDS/ids

# Verificar que estás en el directorio correcto:
ls
# Debe mostrar: src/  config/  reports/  logs/  requirements.txt  .env.example
```

### Paso 4: Instalar dependencias Python
```bash
pip3 install -r requirements.txt
```

Salida esperada:
```
Successfully installed scapy-2.5.0 pyshark-0.6 python-dotenv-1.0.0
requests-2.31.0 rich-13.7.0 python-whois-0.9.4
```

### Paso 5: Verificar la instalación
```bash
python3 -c "
import sys; sys.path.insert(0, 'src')
from database import Database
from whitelist import WhitelistChecker
from alerts import AlertEngine
print('✅ Todos los módulos importados correctamente')
db = Database('test_verify.db')
print('✅ Base de datos:', db.get_summary_stats())
import os; os.remove('test_verify.db')
"
```

Si ves `✅ Todos los módulos importados correctamente`, la instalación fue exitosa.

### Paso 6: Configurar credenciales (ver Sección 4)

---

## 4. Configuración

### 4.1 Archivo .env — Variables de Entorno

```bash
# Copiar la plantilla
cp .env.example .env

# Editar con tu editor preferido
nano .env
```

#### Configuración SMTP (Gmail)

Para usar Gmail como servidor de alertas:

1. Ve a tu cuenta Google → **Seguridad**
2. Activa la **Verificación en 2 pasos** (requerida para contraseñas de app)
3. Ve a **Contraseñas de aplicación**
4. Crea una contraseña para "Correo" en "Otro dispositivo"
5. Copia los 16 caracteres generados

```bash
# En tu .env:
SMTP_SENDER=tu_correo@gmail.com
SMTP_PASSWORD=abcd efgh ijkl mnop    # Los 16 caracteres (sin espacios: abcdefghijklmnop)
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
ALERT_RECIPIENT=admin@ejemplo.com
```

> **⚠ IMPORTANTE:** Usa una **contraseña de aplicación**, NO tu contraseña principal de Gmail. Tu contraseña principal NO funcionará con SMTP.

#### Configuración de AbuseIPDB

1. Regístrate gratis en: https://www.abuseipdb.com/register
2. Ve a **Account → API Key**
3. Copia tu API key

```bash
# En tu .env:
ABUSEIPDB_API_KEY=tu_api_key_de_32_caracteres_aqui
```

El plan gratuito incluye **1,000 consultas por día**. El caché del IDS minimiza el uso.

#### Configuración de Red

```bash
# Ver interfaces disponibles:
ip link show

# Resultado típico:
# 1: lo: <LOOPBACK,...>
# 2: eth0: <BROADCAST,...>     ← Red cableada
# 3: wlan0: <BROADCAST,...>    ← WiFi

# En tu .env:
NETWORK_INTERFACE=eth0    # o wlan0 para WiFi
```

#### .env Completo de Ejemplo

```bash
# SMTP
SMTP_SENDER=netsentinel@gmail.com
SMTP_PASSWORD=abcdefghijklmnop
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
ALERT_RECIPIENT=admin@tuempresa.com

# AbuseIPDB
ABUSEIPDB_API_KEY=tu_api_key_aqui

# Red
NETWORK_INTERFACE=eth0
ABUSE_SCORE_THRESHOLD=50
ALERT_COOLDOWN_SECONDS=300
THREAT_CACHE_TTL=300
LOG_LEVEL=INFO

# Rutas
DB_PATH=ids.db
LOG_DIR=logs
REPORTS_DIR=reports
```

### 4.2 Whitelist — Dispositivos Autorizados

```bash
nano config/whitelist.json
```

#### Cómo obtener las IPs y MACs de tu red

```bash
# Ver dispositivos conectados a tu red:
sudo arp-scan --localnet

# Resultado ejemplo:
# 192.168.1.1     aa:bb:cc:dd:ee:ff    Router TP-Link
# 192.168.1.10    11:22:33:44:55:66    PC Administrador
# 192.168.1.20    de:ad:be:ef:ca:fe    Laptop Gerencia

# Ver tu propia IP y MAC:
ip addr show eth0
```

#### Formato de whitelist.json

```json
{
  "authorized_ips": [
    "192.168.1.1",
    "192.168.1.10",
    "192.168.1.20"
  ],
  "authorized_macs": [
    "aa:bb:cc:dd:ee:ff",
    "11:22:33:44:55:66",
    "de:ad:be:ef:ca:fe"
  ],
  "authorized_networks": [
    "192.168.1.0/24"
  ]
}
```

> **Consejo:** Si agregas toda la subred en `authorized_networks`, las IPs individuales son redundantes. Usa `authorized_networks` para redes donde confías en todos los dispositivos, e `authorized_ips` para control individual.

### 4.3 Blacklist — Dominios Bloqueados

```bash
nano config/blacklist.json
```

Agrega dominios que deben generar alerta inmediata si algún dispositivo los visita:

```json
{
  "blocked_domains": [
    "malware-site.com",
    "phishing-example.net"
  ],
  "blocked_ips": [
    "1.2.3.4"
  ],
  "suspicious_keywords": [
    "torrent",
    "warez",
    "crack"
  ]
}
```

---

## 5. Ejecución del IDS

### Inicio Básico

```bash
# Desde el directorio ids/
sudo python3 src/main.py
```

El IDS mostrará:
1. **Banner ASCII** de NetSentinel IDS
2. **Tabla de configuración** con el estado de todos los módulos
3. **Panel verde** confirmando que está activo
4. **Logs en tiempo real** del tráfico capturado

### Inicio con Opciones

```bash
# Especificar interfaz WiFi:
sudo python3 src/main.py --interface wlan0

# Modo verbose (más logs):
sudo python3 src/main.py --interface eth0 --verbose

# Umbral más estricto (IPs con score > 25 son críticas):
sudo python3 src/main.py --threshold 25

# Sin alertas por correo (solo logs locales):
sudo python3 src/main.py --no-email
```

### Detener el IDS

Presiona **CTRL+C** en cualquier momento. El IDS:
1. Detiene la captura de paquetes
2. Muestra las **estadísticas finales** de la sesión
3. Muestra el **Top 10 dominios** más visitados
4. **Exporta automáticamente** los reportes CSV
5. Cierra la base de datos limpiamente

---

## 6. Gestión de la Lista Blanca

### Ver dispositivos autorizados actuales

```bash
python3 src/main.py --show-whitelist
```

### Agregar un dispositivo nuevo

1. Detén el IDS (CTRL+C)
2. Edita el archivo:
   ```bash
   nano config/whitelist.json
   ```
3. Agrega la IP y/o MAC del dispositivo
4. Reinicia el IDS

> **Nota:** El IDS NO recarga la whitelist en caliente. Debe reiniciarse para aplicar cambios.

### Identificar dispositivos desconocidos

Cuando el IDS genera una alerta de `IP_NOT_AUTHORIZED`, para identificar el dispositivo:

```bash
# Ver tabla ARP del sistema:
arp -a

# Escanear la red:
sudo arp-scan --localnet

# Ver si el fabricante de la MAC es conocido:
# Los primeros 3 octetos identifican al fabricante
# Ej: aa:bb:cc (buscar en https://macvendors.com)
```

---

## 7. Cómo Interpretar las Alertas

### Niveles de Alerta

#### ⚠ WARNING — Dispositivo No Autorizado

**Trigger:** Una IP o MAC no está en la whitelist

**Correo recibido:**
```
Asunto: [NetSentinel IDS] ⚠ ALERTA: Dispositivo No Autorizado — 192.168.1.50

Motivo:         IP no registrada en la lista blanca
IP Origen:      192.168.1.50
MAC Origen:     ff:ee:dd:cc:bb:aa
IP Destino:     192.168.1.1
Protocolo:      ARP
Total Violaciones: 1
```

**Qué hacer:**
1. Identificar el dispositivo con `arp-scan --localnet`
2. Si es un dispositivo legítimo → agregarlo a `whitelist.json`
3. Si es desconocido → investigar quién se conectó a tu red
4. Si es sospechoso → revisar los logs completos en `logs/`

---

#### 🔴 CRITICAL — IP Maliciosa Detectada

**Trigger:** AbuseIPDB confirma que una IP tiene score ≥ 50

**Correo recibido:**
```
Asunto: [NetSentinel IDS] 🔴 CRÍTICO: IP Maliciosa Detectada — 1.2.3.4

IP Detectada:     1.2.3.4
Score AbuseIPDB:  85/100 🔴 ALTO RIESGO
País:             RU
ISP:              Evil-ISP LLC
Tipo de Uso:      Data Center/Web Hosting/Transit
Categorías:       Hacking, SSH Attack, Brute-Force
```

**Qué hacer:**
1. Esperar el segundo correo (🔬 FORENSE) que llegará en segundos
2. Identificar qué dispositivo de tu red se comunicó con esa IP
3. Revisar los logs: `cat logs/main.log | grep "1.2.3.4"`
4. Considerar agregar la IP a `blacklist.json`

---

#### 🔬 FORENSIC — Reporte Forense Completo

**Trigger:** WHOIS + RDAP completados para una IP crítica

**Correo recibido:**
```
Asunto: [NetSentinel IDS] 🔬 FORENSE: Análisis Completado — 1.2.3.4

IP Investigada:   1.2.3.4
Score AbuseIPDB:  85/100
Organización:     Evil Corp Ltd
ASN:              AS12345
País:             RU
Email de Abuso:   abuse@evil-isp.ru

[Extracto WHOIS completo...]
```

**Qué hacer:**
1. Reportar la IP al ISP usando el **Email de Abuso** indicado
2. Guardar el reporte: también está en `reports/forensic_*.txt`
3. Considerar contactar a tu proveedor de internet si los ataques persisten

---

#### ⚠ DOMINIO BLOQUEADO — Blacklist Hit

**Trigger:** Un dispositivo consultó un dominio en la blacklist

**Correo recibido:**
```
Asunto: [NetSentinel IDS] ⚠ DOMINIO BLOQUEADO: malware.example.com — 192.168.1.15

Dominio:          malware.example.com
IP Origen:        192.168.1.15
Tipo de Evento:   DNS
Motivo:           Dominio en blacklist
```

**Qué hacer:**
1. Identificar qué dispositivo es `192.168.1.15`
2. Revisar si fue un acceso intencional o automatizado (malware)
3. Escanear el dispositivo con antivirus si es sospechoso

---

## 8. Reportes y Logs

### Archivos de Log

Los logs se guardan en `logs/` y rotan automáticamente (máximo 10 MB, 5 backups):

```bash
# Ver el log principal en tiempo real:
tail -f logs/main.log

# Ver solo las alertas:
grep "WARNING\|CRITICAL" logs/main.log

# Ver violaciones de whitelist:
grep "NO AUTORIZADO" logs/main.log

# Ver IPs maliciosas:
grep "AMENAZA\|CRÍTICA" logs/threat_intel.log
```

### Reportes CSV

Se generan automáticamente al salir del IDS (CTRL+C) en `reports/`:

| Archivo | Contenido |
|---|---|
| `violations_*.csv` | IP/MAC no autorizadas detectadas |
| `dns_queries_*.csv` | Todos los dominios DNS consultados |
| `top_domains_*.csv` | Ranking de dominios más visitados |
| `http_requests_*.csv` | Peticiones HTTP capturadas |
| `ip_activity_*.csv` | Resumen de actividad por IP |
| `threat_events_*.csv` | IPs maliciosas detectadas |
| `forensic_*.txt` | Reportes WHOIS+RDAP completos |

### Exportar manualmente

```bash
# Sin necesidad de detener el IDS:
python3 src/main.py --export-csv
```

### Consultar la base de datos SQLite

```bash
# Abrir la DB directamente:
sqlite3 ids.db

# Comandos útiles dentro de sqlite3:
.tables                          -- ver todas las tablas
SELECT * FROM violations;        -- ver todas las violaciones
SELECT * FROM dns_queries LIMIT 20;  -- últimas consultas DNS
SELECT domain, COUNT(*) as c FROM dns_queries GROUP BY domain ORDER BY c DESC LIMIT 10;
.exit
```

---

## 9. Comandos Disponibles

```
Uso: sudo python3 src/main.py [opciones]

Opciones:
  -h, --help              Mostrar esta ayuda
  -i, --interface IFACE   Interfaz de red (default: valor en .env)
  --test-email            Enviar correo de prueba y salir
  --show-whitelist        Mostrar dispositivos autorizados y salir
  --export-csv            Exportar datos a CSV y salir
  -v, --verbose           Mostrar logs DEBUG detallados
  --no-email              Desactivar alertas por correo en esta sesión
  --threshold SCORE       Umbral AbuseIPDB 0-100 (default: 50)

Ejemplos:
  sudo python3 src/main.py
  sudo python3 src/main.py --interface wlan0
  sudo python3 src/main.py --test-email
  sudo python3 src/main.py --show-whitelist
  sudo python3 src/main.py --threshold 25 --verbose
  sudo python3 src/main.py --no-email --interface eth0
```

---

## 10. Troubleshooting

### ERROR: Permission denied / Operation not permitted

```
PermissionError: [Errno 1] Operation not permitted
```

**Causa:** El IDS no tiene privilegios root para capturar paquetes.

**Solución:**
```bash
# Siempre ejecutar con sudo:
sudo python3 src/main.py

# Verificar que eres root:
whoami   # debe mostrar "root"
```

---

### ERROR: Interface not found / No such device

```
OSError: [Errno 19] No such device: 'eth0'
```

**Causa:** La interfaz de red especificada no existe.

**Solución:**
```bash
# Ver interfaces disponibles:
ip link show
# o
ifconfig -a

# Usar el nombre correcto en .env o --interface:
# Ejemplos comunes: eth0, enp3s0, wlan0, wlp2s0, ens33

# Actualizar .env:
nano .env
NETWORK_INTERFACE=enp3s0   # reemplazar con el nombre correcto
```

---

### ERROR: ModuleNotFoundError

```
ModuleNotFoundError: No module named 'scapy'
```

**Causa:** Las dependencias no están instaladas.

**Solución:**
```bash
pip3 install -r requirements.txt

# Si hay problemas de permisos:
sudo pip3 install -r requirements.txt

# O instalar solo el módulo faltante:
pip3 install scapy
```

---

### ERROR: Correo no se envía / Error de autenticación SMTP

```
SMTPAuthenticationError: (535, b'5.7.8 Username and Password not accepted')
```

**Causa:** Contraseña incorrecta o no se usa contraseña de aplicación.

**Solución paso a paso:**

1. **NO uses tu contraseña normal de Gmail**
2. Ve a: https://myaccount.google.com/security
3. Activa **Verificación en dos pasos** (si no está activa)
4. Ve a: https://myaccount.google.com/apppasswords
5. Crea una contraseña de aplicación → "Correo" → "Otro"
6. Copia los 16 caracteres **sin espacios**
7. Actualiza `.env`:
   ```bash
   SMTP_PASSWORD=abcdefghijklmnop   # sin espacios
   ```
8. Prueba:
   ```bash
   python3 src/main.py --test-email
   ```

---

### PROBLEMA: Las alertas llegan a Spam

**Causa:** Gmail marca como spam correos de servidores no configurados.

**Solución:**
1. Abre el correo de alerta en tu bandeja de spam
2. Haz clic en **"No es spam"** o **"Mover a bandeja de entrada"**
3. Para Gmail: ve a Configuración → Filtros → Crear filtro:
   - De: `tu_correo@gmail.com`
   - Asunto contiene: `[NetSentinel IDS]`
   - Acción: **Nunca enviar a spam**

---

### PROBLEMA: Muchas alertas / Demasiados correos

**Causa:** El cooldown de alertas puede ser muy corto.

**Solución:**
```bash
# En .env, aumentar el tiempo entre alertas de la misma IP:
ALERT_COOLDOWN_SECONDS=600   # 10 minutos (default: 300 = 5 min)

# O desactivar email temporalmente:
sudo python3 src/main.py --no-email
```

---

### PROBLEMA: AbuseIPDB error 429 (límite de consultas)

```
Error 429 AbuseIPDB: Límite de consultas alcanzado.
```

**Causa:** El plan gratuito tiene 1,000 consultas/día.

**Solución:**
```bash
# En .env, aumentar el TTL del caché (menos consultas repetidas):
THREAT_CACHE_TTL=600    # 10 minutos (default: 300)

# Reducir el rate limit de requests por minuto:
THREAT_MAX_RPM=5        # 5 req/min (default: 10)

# El IDS se reactiva automáticamente después de 5 minutos
# Si persiste, el caché de mañana reanuda las consultas
```

---

### PROBLEMA: python-whois no funciona / Sin datos WHOIS

```
WARNING: python-whois no disponible.
```

**Causa:** python-whois no instalado o la IP no tiene datos WHOIS públicos.

**Solución:**
```bash
# Reinstalar:
pip3 install python-whois

# Verificar manualmente:
python3 -c "import whois; print(whois.whois('8.8.8.8'))"

# Si RDAP funciona, WHOIS es opcional (el reporte forense
# se completará solo con los datos RDAP)
```

---

### PROBLEMA: No se captura tráfico DNS / HTTP

**Causa posible 1:** El tráfico DNS va por otra interfaz.

**Solución:**
```bash
# Verificar en qué interfaz hay tráfico:
sudo tcpdump -i any port 53 -c 5

# Usar la interfaz correcta:
sudo python3 src/main.py --interface wlan0
```

**Causa posible 2:** DNS sobre HTTPS (DoH) — el tráfico DNS va cifrado por HTTPS.

**Nota:** Los navegadores modernos (Firefox, Chrome) pueden usar DoH (DNS over HTTPS), lo que hace que las consultas DNS vayan cifradas por el puerto 443 en lugar del puerto 53. En ese caso, el IDS solo capturará el SNI del TLS (no el dominio completo).

---

### PROBLEMA: La base de datos crece demasiado

**Solución:**
```bash
# Ver tamaño actual:
ls -lh ids.db

# Compactar la DB (VACUUM):
sqlite3 ids.db "VACUUM;"

# Eliminar registros antiguos (más de 30 días):
sqlite3 ids.db "DELETE FROM dns_queries WHERE datetime(timestamp) < datetime('now', '-30 days');"
sqlite3 ids.db "DELETE FROM http_requests WHERE datetime(timestamp) < datetime('now', '-30 days');"

# Reiniciar la DB completamente (borra todo):
rm ids.db
# El IDS creará una nueva DB vacía al iniciar
```

---

### PROBLEMA: Error al importar Scapy con sudo

```
ImportError: cannot import name 'sniff' from 'scapy.all'
```

**Causa:** Scapy no está instalado para el usuario root.

**Solución:**
```bash
# Instalar para root explícitamente:
sudo pip3 install scapy

# O usar sudo -E para preservar el entorno Python del usuario:
sudo -E python3 src/main.py

# O instalar en el entorno del sistema:
sudo pip3 install -r requirements.txt --break-system-packages
```

---

## Referencia Rápida

```bash
# Instalar todo:
sudo apt install -y python3 python3-pip tshark whois arp-scan
pip3 install -r requirements.txt
cp .env.example .env && nano .env
nano config/whitelist.json

# Verificar instalación:
python3 -c "import sys; sys.path.insert(0,'src'); from database import Database; print('OK')"

# Probar correo:
python3 src/main.py --test-email

# Ver whitelist:
python3 src/main.py --show-whitelist

# Iniciar el IDS:
sudo python3 src/main.py

# Ver logs en tiempo real (otra terminal):
tail -f logs/main.log

# Exportar reportes manualmente:
python3 src/main.py --export-csv

# Consultar la DB:
sqlite3 ids.db "SELECT * FROM violations ORDER BY timestamp DESC LIMIT 10;"
```

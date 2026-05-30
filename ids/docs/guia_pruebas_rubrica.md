# Guía de Pruebas de Verificación y Tolerancia a Fallos
## NetSentinel IDS 🛡️

Esta guía proporciona instrucciones paso a paso para preparar el sistema desde cero y demostrar el funcionamiento del sistema **NetSentinel IDS** basándose en la rúbrica de evaluación académica y en las pruebas de tolerancia a fallos.

---

## 🛠️ Fase de Preparación y Configuración Inicial

Antes de poder iniciar las pruebas de la rúbrica, debes realizar la preparación del sistema en tu máquina virtual de Kali Linux. Sigue estos tres pasos iniciales:

### 1️⃣ Paso 1: Descargar el Proyecto y Ubicarse en el Directorio
Si estás iniciando desde cero en la VM, descarga el repositorio y navega dentro del directorio principal del proyecto:
```bash
# Clonar el repositorio
git clone https://github.com/DamiannOrtega/IDS.git

# Entrar al directorio del proyecto
cd IDS/ids

# Verificar que estás en el lugar correcto (debe mostrar carpetas como src, config, etc.)
ls
```

### 2️⃣ Paso 2: Crear el Entorno Virtual e Instalar Dependencias
Para asegurar que las librerías del proyecto no entren en conflicto con las del sistema operativo de Kali Linux:
```bash
# Crear el entorno virtual (venv)
python3 -m venv venv

# Activar el entorno virtual (el prompt cambiará a mostrar '(venv)')
source venv/bin/activate

# Instalar los paquetes y librerías requeridas por el IDS
pip3 install -r requirements.txt
```

### 3️⃣ Paso 3: Configuración de Credenciales (.env) y Whitelist
Copia la plantilla de variables de entorno y edítala con tus datos reales, y añade los dispositivos conocidos a la lista blanca:
1. **Configurar el archivo `.env`:**
   ```bash
   cp .env.example .env
   nano .env
   ```
   *Configura la variable `NETWORK_INTERFACE=eth0`, tu `ABUSEIPDB_API_KEY`, tus datos SMTP (`SMTP_SENDER`, `SMTP_PASSWORD` como contraseña de aplicación de Gmail) y el correo destinatario `ALERT_RECIPIENT`.*

2. **Configurar el archivo `config/whitelist.json`:**
   ```bash
   nano config/whitelist.json
   ```
   *Autoriza tus IPs y MACs de la red virtual de VirtualBox (`10.0.2.15`, `10.0.2.2`, `10.0.2.3` y sus respectivas direcciones MAC).*

---

## 📌 Ejecución de las Pruebas de la Rúbrica

Una vez realizados los pasos 1, 2 y 3, ten **dos terminales abiertas** en tu VM (ambas posicionadas en `~/IDS/ids` y con el entorno virtual activo `(venv)`).

### 📊 Criterio 1: Módulo de Listas Blancas (Capa 2 y 3) — 15 pts

> [!NOTE]
> **Objetivo:** Demostrar que el IDS lee la lista blanca, permite tráfico de IPs/MACs autorizadas y bloquea/alerta de inmediato sobre IPs/MACs no autorizadas enviando un correo al administrador.

#### Paso A: Iniciar el IDS (Terminal 1)
```bash
sudo ./venv/bin/python3 src/main.py
```
*Comprueba que en pantalla muestre la inicialización exitosa de la Whitelist indicando el total de IPs y MACs cargadas.*

#### Paso B: Simular Intruso (Terminal 2)
1. **Prueba de MAC No Autorizada (Capa 2):**
   ```bash
   sudo ./venv/bin/python3 -c "from scapy.all import sendp, Ether, ARP; sendp(Ether(src='00:11:22:33:44:55')/ARP(op=1, psrc='10.0.2.99', pdst='10.0.2.15'), iface='eth0')"
   ```
2. **Prueba de IP No Autorizada (Capa 3):**
   ```bash
   sudo ./venv/bin/python3 -c "from scapy.all import sendp, Ether, IP, ICMP; sendp(Ether()/IP(src='1.1.1.99', dst='10.0.2.15')/ICMP(), iface='eth0')"
   ```

#### 📌 Resultados Esperados:
* **Terminal 1 (IDS):** Aparecerán alertas en color rojo:
  * `WARNING ⚠ MAC NO AUTORIZADA | MAC: 00:11:22:33:44:55`
  * `WARNING ⚠ IP NO AUTORIZADA | IP: 1.1.1.99`
* **Correo del Administrador:** Recibirás de inmediato correos con el asunto `[NetSentinel IDS] ⚠ ALERTA: Dispositivo No Autorizado` detallando la IP, la MAC del infractor y el número total de violaciones acumuladas.

---

### 📊 Criterio 2: Módulo de Monitoreo de Sitios (Reporte) — 10 pts

> [!NOTE]
> **Objetivo:** Demostrar que el IDS registra las consultas DNS en tiempo real y que genera un reporte final en formato CSV de las páginas visitadas.

#### Paso A: Generar tráfico web (Terminal 2)
Realiza consultas a diferentes dominios para simular actividad de usuario:
```bash
nslookup google.com
nslookup wikipedia.org
nslookup github.com
curl http://example.com
```

#### Paso B: Detener el IDS (Terminal 1)
Presiona **`Ctrl + C`** en la terminal donde corre el IDS.

#### 📌 Resultados Esperados:
* **Terminal 1 (IDS):** Al detenerse, imprimirá una tabla estructurada con el **Top 10 Dominios Más Consultados** con rango de medallas (`🥇 google.com`, `🥈 wikipedia.org`, etc.).
* **Reporte en Disco:** Confirmar la generación del reporte ejecutando `ls reports/`. Deberás ver archivos CSV generados.
* **Verificación de Datos:** Ejecuta `cat reports/dns_queries_*.csv` y demuestra que la bitácora contiene la estructura: `id, timestamp, src_ip, domain, query_type`.

---

### 📊 Criterio 3: Módulo de IPs Peligrosas (Threat Intelligence) — 15 pts

> [!NOTE]
> **Objetivo:** Demostrar que el IDS evalúa la reputación de IPs externas a través de Threat Intelligence (AbuseIPDB) y envía un correo de "Alerta de Emergencia" especificando los riesgos (DDoS, Malware, VPN, etc.) si el score supera el umbral configurado (ej. 50/100).

#### Paso A: Iniciar el IDS (Terminal 1)
```bash
sudo ./venv/bin/python3 src/main.py
```

#### Paso B: Simular conexión a IP Peligrosa (Terminal 2)
Envía un paquete ICMP (ping) a una IP que tenga reportes activos de abuso en internet (por ejemplo, el nodo de salida Tor `185.220.101.5`):
```bash
ping -c 1 185.220.101.5
```

#### 📌 Resultados Esperados:
* **Terminal 1 (IDS):** El IDS detectará la IP pública, consultará la API de AbuseIPDB y mostrará en rojo en la pantalla de la terminal:
  * `WARNING 🔴 AMENAZA | IP: 185.220.101.5 | Score: 100/100 | País: DE | Cats: Fraud Orders, DDoS Attack...`
  * `WARNING 🔴 IP CRÍTICA DETECTADA | IP: 185.220.101.5 ...`
* **Correo del Administrador:** Recibirás un correo con nivel de urgencia **`CRITICAL`** y asunto `[NetSentinel IDS] 🔴 CRÍTICO: IP Maliciosa Detectada — 185.220.101.5`, detallando el ISP, país, reputación (100/100) y las categorías específicas del riesgo (ej. Hacking, DDoS, VPN).

---

### 📊 Criterio 4: Módulo de Automatización Forense (Abuse/Whois) — 15 pts

> [!NOTE]
> **Objetivo:** Demostrar que, de forma automatizada y sin intervención del operador, el IDS realiza un análisis forense de la IP peligrosa consultando WHOIS/RDAP y envía un reporte forense completo al administrador incluyendo el correo del proveedor para reportar el abuso.

*Esta prueba se desencadena de forma inmediata y automática tras completar el **Criterio 3**.*

#### 📌 Resultados Esperados:
* **Terminal 1 (IDS):** Tras marcar la IP como crítica, verás el log:
  * `INFO 🔬 Iniciando análisis forense para: 185.220.101.5`
  * `INFO DNS | 10.0.2.15 → rdap.org (A) #nuevo`
* **Correo del Administrador:** Recibirás un correo posterior con nivel de urgencia **`FORENSIC`** y asunto `[NetSentinel IDS] 🔬 FORENSE: Análisis Completado — 185.220.101.5` que contendrá:
  * El bloque o rango de la red investigada.
  * El nombre de la organización dueña del hosting/servidor (`Artikel10 e.V.`).
  * El **correo electrónico de abuso** oficial (por ejemplo, `abuse@artikel10-association.org`) para que el administrador pueda reportar el host con un solo clic.
  * El volcado textual del registro WHOIS/RDAP de la IP.

---

## 3. Pruebas de Tolerancia a Fallos (Resiliencia)

### 🛡️ Caso 1: Ejecución sin permisos (Sudo)
* **Acción:** Detener el IDS y ejecutarlo de forma ordinaria:
  ```bash
  python3 src/main.py
  ```
* **Manejo del Error:** El sistema captura el error a nivel de socket de red y muestra en rojo de forma elegante:
  `[ERROR] ERROR: Permisos insuficientes. Ejecuta el IDS con: sudo python3 src/main.py`
  El programa se cierra limpiamente sin arrojar errores de stack trace de Python.

### 🛡️ Caso 2: Archivo de Whitelist corrupto (Error de Sintaxis)
* **Acción:** Abre `config/whitelist.json` con `nano`, borra una coma `,` o una llave `}` de modo que la estructura JSON se rompa, guarda e inicia el IDS con `sudo ./venv/bin/python3 src/main.py`.
* **Manejo del Error:** El parser detecta que el JSON es inválido, muestra en rojo el error detallado (`Error de sintaxis en whitelist.json`) y procede a iniciar el IDS de forma exitosa. Para proteger la red, aplica la regla de "falla segura" y considera temporalmente a todos los dispositivos como "no autorizados".

### 🛡️ Caso 3: API Key Incorrecta o Pérdida de Internet
* **Acción:** En tu archivo `.env`, modifica la variable `ABUSEIPDB_API_KEY` escribiendo cualquier texto incorrecto, inicia el IDS y haz un ping a la IP peligrosa (`ping -c 1 185.220.101.5`).
* **Manejo del Error:** El sistema enviará la consulta, recibirá un código HTTP `401 Unauthorized` de los servidores de AbuseIPDB, registrará en los logs de la terminal:
  `Error 401 AbuseIPDB: API Key inválida. Verifica ABUSEIPDB_API_KEY en .env`
  Y desactivará la consulta automática del motor de inteligencia de amenazas para no desperdiciar recursos ni causar lentitud, permitiendo que el sniffer siga funcionando normalmente en todo lo demás.

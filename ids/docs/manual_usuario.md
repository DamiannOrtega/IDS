# NetSentinel IDS — Manual de Usuario e Implementación

## Sistema Inteligente de Detección de Intrusiones con Automatización Forense

Este documento sirve como manual oficial de usuario e implementación de **NetSentinel IDS**. Ha sido estructurado de acuerdo con los requerimientos académicos para permitir una instalación, configuración y operación autónoma del sistema sin necesidad de recurrir al desarrollador.

---

## 💻 1. Especificación del Sistema Operativo Soportado

NetSentinel IDS es un sistema NIDS (Network-Based Intrusion Detection System) que realiza capturas y análisis de tráfico de red a nivel de sockets crudos (raw sockets).

* **Sistema Operativo Principal (Nativo):** **Kali Linux 2023.x o superior** (o cualquier distribución Linux basada en Debian/Ubuntu con Python 3.10+).
  * *Razón:* Kali Linux viene preconfigurado con herramientas de red críticas, facilidad para activar el modo promiscuo, herramientas de escaneo como `arp-scan` y utilidades de consulta como `whois`.
* **Sistemas Windows:** Aunque es un desarrollo principalmente orientado a entornos Linux/Kali, el sistema puede ser ejecutado en entornos **Windows 10/11** requiriendo la instalación manual de **Npcap** en modo de compatibilidad WinPcap, y utilizando la PowerShell con privilegios de Administrador.

---

## 🛠️ 2. Guía de Instalación y Requisitos

Esta sección explica de manera detallada los requisitos de software del sistema, librerías de captura de paquetes y la configuración del motor de alertas SMTP.

### A. Librerías de Captura de Paquetes (Libpcap / Npcap)
Para capturar paquetes de red directamente desde la tarjeta de red (NIC), el sistema depende de drivers de captura de bajo nivel:

1. **En Kali Linux / Debian / Ubuntu (Libpcap / TShark):**
   El IDS utiliza **Scapy** y **PyShark** bajo el capó. PyShark actúa como una interfaz para **TShark** (el motor de terminal de Wireshark), el cual utiliza la librería **Libpcap** para la captura de paquetes a nivel de kernel.
   Para instalar el entorno de captura de red en Linux, ejecute:
   ```bash
   sudo apt update
   sudo apt install -y tshark net-tools arp-scan whois
   ```
   > **Importante:** Durante la instalación de `tshark`, se abrirá un cuadro de diálogo preguntando si los usuarios que no son superusuarios deberían poder capturar paquetes. Seleccione **No**, ya que por motivos de seguridad el IDS siempre se ejecutará con privilegios de administrador (`sudo`).

2. **En Windows (Npcap):**
   Si se instala en Windows, se debe descargar e instalar **Npcap** (disponible en [https://npcap.com/](https://npcap.com/)).
   * Durante la instalación de Npcap, es obligatorio marcar la opción: **"Install Npcap with WinPcap API-compatible Mode"** para que Scapy y PyShark puedan enlazar las funciones del driver.

---

### B. Dependencias de Python
NetSentinel IDS requiere **Python 3.10 o superior**. Para configurar el entorno virtual e instalar las librerías necesarias, siga los siguientes pasos:

1. **Ubicarse en el directorio del proyecto:**
   ```bash
   cd ~/Desktop/IDS/ids
   ```
2. **Crear e instalar el entorno virtual (`venv`):**
   Esto previene conflictos de librerías con el Python del sistema:
   ```bash
   python3 -m venv venv
   source venv/bin/activate
   ```
3. **Instalar los paquetes requeridos:**
   ```bash
   pip3 install -r requirements.txt
   ```

El archivo `requirements.txt` incluye las siguientes dependencias clave:
* `scapy` (>= 2.5.0): Motor principal para snifear paquetes ARP y analizar tramas Ethernet.
* `pyshark` (>= 0.6): Analizador secundario para tramas DNS e HTTP de nivel superior.
* `python-dotenv` (>= 1.0.0): Carga de variables de entorno y credenciales de forma segura.
* `requests` (>= 2.31.0): Para realizar peticiones HTTP REST a la API de Threat Intelligence.
* `rich` (>= 13.0.0): Interfaz gráfica y formateo estético por consola.
* `python-whois` (>= 0.9.4): Módulo para realizar consultas Whois forenses automatizadas.

---

### C. Configuración del Servidor SMTP para Envío de Alertas por Correo
El sistema requiere una cuenta de correo emisor para notificar alertas críticas y reportes forenses. El proveedor recomendado es **Gmail**. Debido a las políticas de seguridad modernas de Google, no es posible usar la contraseña convencional del correo. Es obligatorio configurar una **Contraseña de Aplicación**.

#### Paso a Paso para configurar una Contraseña de Aplicación en Gmail:
1. Inicie sesión en su cuenta de Gmail y acceda a [Mi Cuenta Google](https://myaccount.google.com/).
2. En el menú izquierdo, seleccione **Seguridad**.
3. Asegúrese de que la **Verificación en 2 pasos** esté activada en la sección "Iniciar sesión en Google". Si no lo está, actívela.
4. En la barra de búsqueda superior de la cuenta de Google, busque: `"Contraseñas de aplicación"` (App passwords) y acceda.
5. Ingrese el nombre para identificar la aplicación (ejemplo: `NetSentinel IDS`) y haga clic en **Crear**.
6. Google generará un código único de **16 caracteres** (ej. `abcd efgh ijkl mnop`). Cópielo. Este código reemplazará su contraseña normal en el archivo de configuración.

#### Creación y Edición del Archivo `.env`:
Copie la plantilla de variables de entorno e inicialícela con sus datos:
```bash
cp .env.example .env
nano .env
```

Edite las siguientes variables con sus configuraciones de correo:
```env
# Configuración del servidor de correo SMTP (Gmail)
SMTP_SENDER=tu_correo_emisor@gmail.com
SMTP_PASSWORD=abcdefghijklmnop         # Código de 16 caracteres sin espacios
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587                         # Puerto seguro TLS para correo saliente
ALERT_RECIPIENT=correo_administrador@ejemplo.com

# Token de AbuseIPDB para Threat Intelligence
ABUSEIPDB_API_KEY=tu_token_de_abuseipdb_aqui

# Interfaz de red de captura (ej. eth0 para Kali Linux VM, wlan0 para WiFi)
NETWORK_INTERFACE=eth0
```

---

## ⚙️ 3. Instrucciones de Operación

Esta sección describe de forma gráfica y paso a paso cómo operar el sistema IDS, administrar la lista blanca, visualizar los reportes históricos y la base de datos, así como la interpretación correcta de las alertas de seguridad enviadas por correo.

### A. Gestión de la Lista Blanca (IP/MAC)
La lista blanca determina cuáles dispositivos están autorizados para comunicarse en la subred. Cualquier dispositivo cuya IP o dirección MAC física no esté explícitamente listada aquí será catalogado como un intruso potencial, lo que disparará alertas inmediatas de nivel `WARNING`.

#### Paso 1: Identificar las IP y MAC autorizadas en la red
Antes de arrancar el sistema, identifique las direcciones reales de los dispositivos válidos (por ejemplo, el Gateway, la máquina atacante legítima, la VM propia, etc.):
```bash
# Ver la configuración de la tarjeta de red propia
ip addr show eth0
```
`[📷 CAPTURA DE PANTALLA: Consola ejecutando "ip addr show eth0" mostrando la IP y MAC de la máquina local]`

```bash
# Escanear la red local para ver otros dispositivos legítimos
sudo arp-scan --localnet
```
`[📷 CAPTURA DE PANTALLA: Salida del comando "arp-scan --localnet" listando las IPs y direcciones MAC activas en la red virtual]`

#### Paso 2: Configurar la lista blanca en formato JSON
Abra y edite el archivo `config/whitelist.json`:
```bash
nano config/whitelist.json
```
Estructura del archivo:
```json
{
  "authorized_ips": [
    "10.0.2.15",
    "10.0.2.2",
    "10.0.2.3"
  ],
  "authorized_macs": [
    "08:00:27:85:c2:d9",
    "52:54:00:12:35:00",
    "52:54:00:12:35:02"
  ],
  "authorized_networks": [
    "10.0.2.0/24"
  ]
}
```
`[📷 CAPTURA DE PANTALLA: Editor de texto nano con el archivo "whitelist.json" configurado con direcciones IP y MAC autorizadas]`

*Nota:* Si desea autorizar un rango completo de red (por ejemplo, toda la subred local), agregue el bloque CIDR en la sección `"authorized_networks"`.

#### Paso 3: Visualizar la Whitelist cargada en el sistema
Para validar que el IDS cargue de forma correcta las reglas antes de iniciar la captura, ejecute:
```bash
python3 src/main.py --show-whitelist
```
`[📷 CAPTURA DE PANTALLA: Consola mostrando la tabla formateada en color verde con las IPs, MACs y Redes autorizadas importadas por el IDS]`

---

### B. Ejecución del IDS
Para arrancar el motor de captura y análisis de red, ejecute el script principal con privilegios `sudo`:
```bash
sudo ./venv/bin/python3 src/main.py
```
`[📷 CAPTURA DE PANTALLA: Terminal con el banner ASCII de NetSentinel IDS, la tabla de diagnóstico de inicialización de módulos en verde, y el inicio de la captura en tiempo real]`

El sistema imprimirá en consola en tiempo real los eventos detectados:
* `INFO` (verde): Consultas DNS normales, peticiones HTTP, etc.
* `WARNING` (amarillo/naranja): Dispositivos desconocidos (violación de whitelist), dominios bloqueados en blacklist.
* `CRITICAL` (rojo): Conexión con IPs externas maliciosas catalogadas en AbuseIPDB con score elevado.

---

### C. Visualización de Reportes y Base de Datos SQLite
NetSentinel almacena toda la actividad de red en una base de datos SQLite persistente (`ids.db`) y, al detenerse, exporta de forma automática reportes estructurados en formato CSV en el directorio `reports/`.

#### Consultar la base de datos persistente mediante consola SQLite:
```bash
# Abrir la base de datos
sqlite3 ids.db
```
Comandos útiles para verificar que el sistema guarda la información sin intervención externa:
```sql
-- Cambiar a formato de columnas legibles
.headers on
.mode column

-- Ver las violaciones de la lista blanca registradas
SELECT timestamp, src_ip, src_mac, protocol FROM violations LIMIT 5;

-- Consultar el top de dominios visitados
SELECT domain, COUNT(*) as visitas FROM dns_queries GROUP BY domain ORDER BY visitas DESC LIMIT 5;

-- Salir de la base de datos
.exit
```
`[📷 CAPTURA DE PANTALLA: Consola interactiva de sqlite3 mostrando consultas de base de datos con registros reales en la tabla "violations" y "dns_queries"]`

#### Visualización de Reportes CSV:
Al finalizar la ejecución del IDS (presionando `Ctrl + C` en la terminal), el sistema detiene los hilos de manera segura y guarda los reportes en el directorio `reports/`.
```bash
ls -l reports/
```
`[📷 CAPTURA DE PANTALLA: Listado de archivos en la carpeta reports/ mostrando los archivos CSV generados (violations, dns_queries, http_requests, etc.)]`

Para inspeccionar un reporte desde la consola:
```bash
cat reports/violations_*.csv
```
`[📷 CAPTURA DE PANTALLA: Contenido de un reporte CSV de violaciones a la lista blanca visualizado con el comando cat en terminal]`

---

### D. Interpretación de las Alertas por Correo
El motor de alertas envía correos electrónicos en tiempo real según el nivel de gravedad de los incidentes. El administrador debe saber interpretar cada correo para actuar rápidamente.

#### 1. Nivel WARNING: Dispositivo No Autorizado
* **Cuándo se genera:** Una IP o dirección MAC desconocida (no presente en `whitelist.json`) realiza una transmisión de red capturada por el sensor.
* **Información que contiene:** IP de origen, MAC del dispositivo infractor, protocolo utilizado y total de alertas acumuladas de esta misma IP.
* **Qué hacer:** Identificar si es un equipo nuevo en la oficina/red (y agregarlo a la lista blanca) o si se trata de un intruso que ha clonado la IP o accedido a la red cableada/inalámbrica sin permiso.
`[📷 CAPTURA DE PANTALLA: Correo electrónico recibido en Gmail con asunto "[NetSentinel IDS] ⚠ ALERTA: Dispositivo No Autorizado", mostrando los detalles de la IP/MAC no autorizada]`

#### 2. Nivel CRITICAL: IP Maliciosa Detectada
* **Cuándo se genera:** Un dispositivo interno de la red establece conexión con una dirección IP pública externa que tiene un score de abuso en AbuseIPDB de 50/100 o superior.
* **Información que contiene:** IP pública externa, ISP (Internet Service Provider) de esa IP, país de origen, puntuación de abuso (ej. 100/100), tipo de host (ej. Tor Exit Node, Malware Server) y categorías de ataques reportados (ej. SSH brute force, Port Scanning).
* **Qué hacer:** Identificar inmediatamente qué dispositivo local (IP de origen) se comunicó con esa IP externa. Aislar dicho dispositivo ya que podría estar infectado con malware, troyanos o estar siendo controlado de forma remota (C&C).
`[📷 CAPTURA DE PANTALLA: Correo de alerta crítica con asunto "[NetSentinel IDS] 🔴 CRÍTICO: IP Maliciosa Detectada", resaltando un score de abuso de 100% y categorías de ataque]`

#### 3. Nivel FORENSIC: Reporte Forense Completado
* **Cuándo se genera:** Inmediatamente después de una alerta `CRITICAL`. El IDS inicia automáticamente una consulta Whois y RDAP en segundo plano sin intervención humana.
* **Información que contiene:** Resumen del análisis de reputación, rango de red asignado a la IP maliciosa, organización dueña (ej. DigitalOcean, OVH), país de jurisdicción, y el **correo electrónico oficial para reportes de abuso** del proveedor de internet (abuse email).
* **Qué hacer:** Utilizar el correo de abuso proporcionado para enviar una denuncia técnica formal (Abuse Report) al hosting/proveedor que aloja la IP atacante, adjuntando la hora y tipo de conexión. El reporte forense guardado en `reports/forensic_*.txt` sirve como evidencia digital.
`[📷 CAPTURA DE PANTALLA: Correo de nivel FORENSIC con asunto "[NetSentinel IDS] 🔬 FORENSE: Análisis Completado", mostrando los datos de la red de origen y el correo de abuso para denuncias]`

---

## 🔍 4. Troubleshooting Básico (Resolución de Problemas)

Esta sección describe los errores más comunes al intentar desplegar y operar NetSentinel IDS y cómo solucionarlos rápidamente.

### ❌ Error 1: Permisos de Socket Denegados
* **Mensaje en terminal:** `PermissionError: [Errno 1] Operation not permitted` o `socket.error: [Errno 1] Operation not permitted`.
* **Causa:** Capturar tráfico de red requiere acceso directo a la tarjeta de red (modo promiscuo y raw sockets). Por seguridad, los sistemas operativos Unix/Linux no permiten a usuarios comunes realizar esta acción.
* **Solución:** Ejecute el IDS anteponiendo la palabra `sudo` para correrlo con privilegios de root:
  ```bash
  sudo ./venv/bin/python3 src/main.py
  ```

---

### ❌ Error 2: Nombre de Interfaz de Red Inválido
* **Mensaje en terminal:** `OSError: [Errno 19] No such device: 'eth0'` o similar.
* **Causa:** El archivo `.env` o el comando inicial especifica una interfaz de red (ej. `eth0`) que no existe en la máquina virtual o física actual.
* **Solución:**
  1. Ejecute `ip link show` o `ifconfig -a` para listar los nombres de sus tarjetas de red.
  2. Identifique el nombre de la tarjeta de red conectada a la red de pruebas (ejemplos comunes: `eth0`, `enp3s0`, `wlan0`, `ens33`).
  3. Edite su archivo `.env` y reemplace el valor:
     ```env
     NETWORK_INTERFACE=nombre_correcto_aqui
     ```
  4. Alternativamente, ejecute pasando la interfaz por parámetro:
     ```bash
     sudo ./venv/bin/python3 src/main.py --interface nombre_correcto_aqui
     ```

---

### ❌ Error 3: Módulos o Librerías No Encontradas
* **Mensaje en terminal:** `ModuleNotFoundError: No module named 'scapy'` o similar.
* **Causa:** No se han instalado las dependencias de Python o no se ha activado el entorno virtual (`venv`) antes de ejecutar el script.
* **Solución:**
  1. Asegúrese de activar el entorno virtual donde instaló los paquetes:
     ```bash
     source venv/bin/activate
     ```
  2. Si el error persiste, fuerce la reinstalación de requisitos:
     ```bash
     pip3 install -r requirements.txt
     ```
  3. Si está corriendo el IDS con `sudo`, a veces la configuración del sistema sudo borra las variables de entorno de Python. Ejecute indicando la ruta directa del ejecutable Python dentro de su entorno virtual:
     ```bash
     sudo ./venv/bin/python3 src/main.py
     ```

---

### ❌ Error 4: Error de Autenticación SMTP (Fallo al Enviar Alertas)
* **Mensaje en terminal:** `SMTPAuthenticationError: (535, b'5.7.8 Username and Password not accepted')`.
* **Causa:** La contraseña de Gmail en el archivo `.env` es incorrecta o se utilizó la contraseña principal de la cuenta de Google en lugar de una contraseña de aplicación de 16 caracteres.
* **Solución:**
  1. Revise los pasos descritos en la **Sección 2, Apartado C** de este manual.
  2. Cree una nueva contraseña de aplicación en su cuenta de Google.
  3. Edite el archivo `.env` con `nano .env` y pegue la clave de 16 caracteres **sin espacios intermedios** (ejemplo: `SMTP_PASSWORD=abcdefghijklmnop`).
  4. Pruebe la configuración del correo ejecutando la prueba de diagnóstico integrada:
     ```bash
     python3 src/main.py --test-email
     ```
     *(Verifique que reciba el correo de prueba en la bandeja del destinatario).*

---

### 📥 5. ¿Qué hacer si el correo de alerta llega a la carpeta de Spam?
Es un comportamiento común que servidores de correo electrónico estrictos (como Gmail, Outlook o Yahoo) clasifiquen los correos automáticos de alerta generados por scripts como spam o correo no deseado. Esto ocurre debido a la falta de firmas SPF/DKIM en correos de remitentes dinámicos o locales.

Para solucionar este problema de raíz y garantizar que las alertas críticas siempre aparezcan en la Bandeja de Entrada con notificaciones instantáneas, siga estos pasos:

#### Paso 1: Marcar como "No es Spam"
1. Inicie sesión en la cuenta del destinatario del correo (`ALERT_RECIPIENT`).
2. Diríjase a la carpeta de **Spam** o **Correo no deseado**.
3. Busque el correo con el asunto que comience con `[NetSentinel IDS]`.
4. Abra el correo electrónico.
5. En la parte superior, aparecerá un banner de advertencia gris o amarillo. Haga clic en el botón **"No es spam"** o **"Reportar como seguro"**.
   * Esto moverá el correo a la bandeja de entrada, pero correos futuros podrían seguir cayendo en spam. Por ello, realice el Paso 2.

#### Paso 2: Crear un Filtro Permanente de Exclusión (Ejemplo para Gmail)
Para asegurar que ningún correo del IDS sea interceptado por el filtro de spam, configure una regla permanente:
1. En Gmail, haga clic en el icono de **Engranaje** (Configuración) en la esquina superior derecha y seleccione **"Ver toda la configuración"**.
2. Vaya a la pestaña **"Filtros y direcciones bloqueadas"**.
3. Haga clic en el enlace **"Crear un nuevo filtro"** (en la parte inferior).
4. Configure los parámetros de búsqueda del filtro:
   * **De:** `tu_correo_emisor@gmail.com` (la dirección del `SMTP_SENDER`).
   * **Asunto:** `[NetSentinel IDS]` (el prefijo común a todas las alertas).
5. Haga clic en **"Crear filtro"**.
6. En la ventana de opciones de acción, marque las siguientes casillas:
   * ☑ **"No enviar nunca a spam"** *(Esta es la opción crítica).*
   * ☑ **"Marcar siempre como importante"** *(Opcional, para destacar las alertas).*
   * ☑ **"Aplicar la etiqueta..."** *(Opcional, para organizar alertas en una carpeta específica).*
7. Haga clic en el botón azul **"Crear filtro"**.
`[📷 CAPTURA DE PANTALLA: Ventana de creación de filtro en Gmail mostrando la configuración de asunto "[NetSentinel IDS]" y la opción activada de "No enviar nunca a spam"]`

Al completar esta configuración, cada vez que ocurra un evento crítico en la red analizada, la notificación de alerta se entregará directamente en la bandeja de entrada principal con su alerta de sonido correspondiente.

"""
alerts.py — Motor de Alertas por Correo Electrónico
====================================================
NetSentinel IDS

Responsabilidades:
  - Enviar alertas por correo via SMTP con TLS (puerto 587)
  - Soportar 4 niveles: WARNING, CRITICAL, FORENSIC, INFO
  - Construir cuerpos de correo estructurados con información del evento
  - Implementar cooldown para evitar spam de correos

Seguridad:
  - Las credenciales se leen EXCLUSIVAMENTE desde variables de entorno
  - Conexión cifrada con STARTTLS
  - Nunca hay contraseñas en el código

Uso:
  from alerts import AlertEngine
  alert = AlertEngine()
  alert.send_whitelist_violation(src_ip=..., src_mac=..., ...)
"""

import smtplib
import ssl
import os
import threading
from datetime import datetime
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart

from utils import setup_logger, get_timestamp

logger = setup_logger("alerts")


class AlertEngine:
    """
    Motor centralizado de alertas por correo electrónico.

    Todos los métodos públicos son thread-safe: el envío de correo
    se realiza en un hilo separado para no bloquear el sniffer.
    """

    def __init__(self):
        """
        Carga la configuración SMTP desde variables de entorno.
        No toma parámetros para evitar que las credenciales
        aparezcan en el código fuente o en los argumentos de llamada.
        """
        self.smtp_host     = os.environ.get("SMTP_HOST", "smtp.gmail.com")
        self.smtp_port     = int(os.environ.get("SMTP_PORT", "587"))
        self.smtp_sender   = os.environ.get("SMTP_SENDER", "")
        self.smtp_password = os.environ.get("SMTP_PASSWORD", "")
        self.recipient     = os.environ.get("ALERT_RECIPIENT", "")

        # Control anti-spam por nivel
        self._cooldown_seconds = int(
            os.environ.get("ALERT_COOLDOWN_SECONDS", "300")
        )
        self._last_sent: dict = {}   # {key: datetime}
        self._lock = threading.Lock()

        # Validación de configuración mínima
        if not all([self.smtp_sender, self.smtp_password, self.recipient]):
            logger.warning(
                "⚠ Configuración SMTP incompleta. "
                "Las alertas por correo estarán DESACTIVADAS. "
                "Configura SMTP_SENDER, SMTP_PASSWORD y ALERT_RECIPIENT en .env"
            )
            self._email_enabled = False
        else:
            self._email_enabled = True
            logger.info(
                f"AlertEngine listo | "
                f"Sender: {self.smtp_sender} | "
                f"Recipient: {self.recipient} | "
                f"SMTP: {self.smtp_host}:{self.smtp_port}"
            )

    # ------------------------------------------------------------------ #
    #  API pública — métodos de alerta por tipo                            #
    # ------------------------------------------------------------------ #

    def send_whitelist_violation(self, src_ip: str, src_mac: str,
                                  dst_ip: str, protocol: str,
                                  reason: str, violation_count: int = 1):
        """
        Alerta de nivel WARNING: dispositivo no autorizado detectado.

        Args:
            src_ip:          IP del dispositivo no autorizado
            src_mac:         MAC del dispositivo no autorizado
            dst_ip:          IP destino del paquete
            protocol:        Protocolo del paquete (ARP, IP, TCP, UDP...)
            reason:          'IP_NOT_AUTHORIZED' | 'MAC_NOT_AUTHORIZED'
            violation_count: Número de veces que esta IP ha violado la whitelist
        """
        cooldown_key = f"whitelist_{src_ip}"
        if self._in_cooldown(cooldown_key):
            return

        subject = f"[NetSentinel IDS] ⚠ ALERTA: Dispositivo No Autorizado — {src_ip}"

        body = self._build_header("WARNING", "Dispositivo No Autorizado Detectado")
        body += f"""
<table style="{self._TABLE_STYLE}">
  <tr><td style="{self._TD_LABEL}">Motivo</td>
      <td style="{self._TD_VALUE}">{self._reason_display(reason)}</td></tr>
  <tr><td style="{self._TD_LABEL}">IP Origen</td>
      <td style="{self._TD_VALUE}"><b>{src_ip}</b></td></tr>
  <tr><td style="{self._TD_LABEL}">MAC Origen</td>
      <td style="{self._TD_VALUE}">{src_mac}</td></tr>
  <tr><td style="{self._TD_LABEL}">IP Destino</td>
      <td style="{self._TD_VALUE}">{dst_ip}</td></tr>
  <tr><td style="{self._TD_LABEL}">Protocolo</td>
      <td style="{self._TD_VALUE}">{protocol}</td></tr>
  <tr><td style="{self._TD_LABEL}">Total Violaciones</td>
      <td style="{self._TD_VALUE}">{violation_count}</td></tr>
  <tr><td style="{self._TD_LABEL}">Timestamp</td>
      <td style="{self._TD_VALUE}">{get_timestamp()}</td></tr>
</table>

<p style="color:#e67e22;font-weight:bold;">
  ⚠ Acción recomendada: Verificar si este dispositivo debe ser agregado
  a la whitelist en <code>config/whitelist.json</code>, o investigar
  si se trata de un acceso no autorizado.
</p>
"""
        body += self._build_footer()
        self._send_async(subject, body, cooldown_key)

    def send_threat_critical(self, ip: str, abuse_score: int,
                              country: str, isp: str,
                              categories: list, usage_type: str = ""):
        """
        Alerta de nivel CRITICAL: IP maliciosa detectada por AbuseIPDB.

        Args:
            ip:          IP maliciosa detectada
            abuse_score: Puntaje AbuseIPDB (0-100)
            country:     Código de país (ej: 'RU', 'CN')
            isp:         Proveedor de internet
            categories:  Lista de categorías de abuso (ej: ['Hacking', 'SSH'])
            usage_type:  Tipo de uso de la IP
        """
        cooldown_key = f"threat_{ip}"
        if self._in_cooldown(cooldown_key):
            return

        subject = f"[NetSentinel IDS] 🔴 CRÍTICO: IP Maliciosa Detectada — {ip}"
        categories_str = ", ".join(categories) if categories else "No especificadas"

        body = self._build_header("CRITICAL", "IP Maliciosa Confirmada por AbuseIPDB")
        body += f"""
<table style="{self._TABLE_STYLE}">
  <tr><td style="{self._TD_LABEL}">IP Detectada</td>
      <td style="{self._TD_VALUE}"><b style="color:#e74c3c;">{ip}</b></td></tr>
  <tr><td style="{self._TD_LABEL}">Score AbuseIPDB</td>
      <td style="{self._TD_VALUE}">
        <b style="color:#e74c3c;">{abuse_score}/100</b>
        {'🔴 ALTO RIESGO' if abuse_score >= 75 else '🟠 RIESGO MODERADO'}
      </td></tr>
  <tr><td style="{self._TD_LABEL}">País</td>
      <td style="{self._TD_VALUE}">{country}</td></tr>
  <tr><td style="{self._TD_LABEL}">ISP</td>
      <td style="{self._TD_VALUE}">{isp}</td></tr>
  <tr><td style="{self._TD_LABEL}">Tipo de Uso</td>
      <td style="{self._TD_VALUE}">{usage_type}</td></tr>
  <tr><td style="{self._TD_LABEL}">Categorías de Abuso</td>
      <td style="{self._TD_VALUE}">{categories_str}</td></tr>
  <tr><td style="{self._TD_LABEL}">Timestamp</td>
      <td style="{self._TD_VALUE}">{get_timestamp()}</td></tr>
</table>

<p style="color:#e74c3c;font-weight:bold;">
  🔴 Acción recomendada: Se ha iniciado análisis forense automático (WHOIS/RDAP).
  Recibirá un segundo correo con el reporte forense completo.
</p>
<p>
  🔗 Verificar en AbuseIPDB:
  <a href="https://www.abuseipdb.com/check/{ip}">
    https://www.abuseipdb.com/check/{ip}
  </a>
</p>
"""
        body += self._build_footer()
        self._send_async(subject, body, cooldown_key)

    def send_forensic_report(self, ip: str, abuse_score: int,
                              org: str, asn: str, country: str,
                              abuse_email: str, whois_summary: str):
        """
        Alerta de nivel FORENSIC: resultado de análisis WHOIS + RDAP.

        Args:
            ip:            IP investigada
            abuse_score:   Puntaje AbuseIPDB
            org:           Organización propietaria de la IP
            asn:           Número de sistema autónomo
            country:       País de origen
            abuse_email:   Email de contacto de abuso del ISP
            whois_summary: Resumen del WHOIS (primeras líneas)
        """
        cooldown_key = f"forensic_{ip}"
        if self._in_cooldown(cooldown_key):
            return

        subject = f"[NetSentinel IDS] 🔬 FORENSE: Análisis Completado — {ip}"

        body = self._build_header("FORENSIC", "Reporte de Análisis Forense Automático")
        body += f"""
<table style="{self._TABLE_STYLE}">
  <tr><td style="{self._TD_LABEL}">IP Investigada</td>
      <td style="{self._TD_VALUE}"><b>{ip}</b></td></tr>
  <tr><td style="{self._TD_LABEL}">Score AbuseIPDB</td>
      <td style="{self._TD_VALUE}">{abuse_score}/100</td></tr>
  <tr><td style="{self._TD_LABEL}">Organización</td>
      <td style="{self._TD_VALUE}">{org}</td></tr>
  <tr><td style="{self._TD_LABEL}">ASN</td>
      <td style="{self._TD_VALUE}">{asn}</td></tr>
  <tr><td style="{self._TD_LABEL}">País</td>
      <td style="{self._TD_VALUE}">{country}</td></tr>
  <tr><td style="{self._TD_LABEL}">Email de Abuso ISP</td>
      <td style="{self._TD_VALUE}">
        <a href="mailto:{abuse_email}">{abuse_email}</a>
      </td></tr>
  <tr><td style="{self._TD_LABEL}">Timestamp</td>
      <td style="{self._TD_VALUE}">{get_timestamp()}</td></tr>
</table>

<h3 style="color:#8e44ad;border-bottom:2px solid #8e44ad;padding-bottom:5px;">
  📄 Extracto WHOIS
</h3>
<pre style="background:#1a1a2e;color:#e0e0e0;padding:15px;
            border-radius:5px;font-size:12px;overflow-x:auto;">
{whois_summary[:2000] if whois_summary else 'No disponible'}
</pre>

<p style="color:#8e44ad;font-weight:bold;">
  🔬 Se recomienda reportar esta IP al ISP usando el email de abuso indicado
  y considerar bloquearla en el firewall local.
</p>
"""
        body += self._build_footer()
        self._send_async(subject, body, cooldown_key)

    def send_test_email(self) -> bool:
        """
        Envía un correo de prueba para verificar la configuración SMTP.

        Returns:
            True si el correo fue enviado correctamente
        """
        subject = "[NetSentinel IDS] ✅ Correo de Prueba — Configuración Correcta"
        body = self._build_header("INFO", "Prueba de Configuración SMTP")
        body += """
<p>Este correo confirma que la configuración SMTP de NetSentinel IDS
es correcta y las alertas serán entregadas exitosamente.</p>

<table style="width:100%;border-collapse:collapse;">
  <tr><td style="padding:8px;font-weight:bold;">Sistema</td>
      <td style="padding:8px;">NetSentinel IDS v1.0</td></tr>
  <tr style="background:#f9f9f9;">
      <td style="padding:8px;font-weight:bold;">Estado</td>
      <td style="padding:8px;color:#27ae60;">✅ Operacional</td></tr>
</table>
"""
        body += self._build_footer()

        return self._send_email(subject, body)

    # ------------------------------------------------------------------ #
    #  Envío asíncrono (hilo separado)                                     #
    # ------------------------------------------------------------------ #

    def _send_async(self, subject: str, body: str, cooldown_key: str):
        """
        Envía el correo en un hilo separado para no bloquear el sniffer.
        Actualiza el cooldown al iniciar el envío.

        Args:
            subject:      Asunto del correo
            body:         Cuerpo HTML del correo
            cooldown_key: Clave para el control de cooldown
        """
        self._update_cooldown(cooldown_key)
        thread = threading.Thread(
            target=self._send_email,
            args=(subject, body),
            daemon=True,
            name=f"AlertThread-{cooldown_key}"
        )
        thread.start()

    def _send_email(self, subject: str, body: str) -> bool:
        """
        Envía el correo SMTP con TLS. Método síncrono interno.

        Args:
            subject: Asunto del correo
            body:    Cuerpo HTML del correo

        Returns:
            True si el envío fue exitoso
        """
        if not self._email_enabled:
            logger.debug(f"Email desactivado. Alerta no enviada: {subject}")
            return False

        try:
            # Construir mensaje MIME
            msg = MIMEMultipart("alternative")
            msg["Subject"] = subject
            msg["From"]    = f"NetSentinel IDS <{self.smtp_sender}>"
            msg["To"]      = self.recipient
            msg["X-Mailer"] = "NetSentinel-IDS/1.0"

            # Parte HTML
            html_part = MIMEText(body, "html", "utf-8")
            msg.attach(html_part)

            # Conexión SMTP con STARTTLS
            context = ssl.create_default_context()
            with smtplib.SMTP(self.smtp_host, self.smtp_port, timeout=15) as server:
                server.ehlo()
                server.starttls(context=context)
                server.ehlo()
                server.login(self.smtp_sender, self.smtp_password)
                server.sendmail(
                    self.smtp_sender,
                    self.recipient,
                    msg.as_string()
                )

            logger.info(f"✉ Correo enviado: {subject[:60]}...")
            return True

        except smtplib.SMTPAuthenticationError:
            logger.error(
                "Error de autenticación SMTP. "
                "Verifica SMTP_SENDER y SMTP_PASSWORD en .env. "
                "Para Gmail: usa una 'Contraseña de aplicación', no tu contraseña principal."
            )
        except smtplib.SMTPException as e:
            logger.error(f"Error SMTP enviando correo: {e}")
        except TimeoutError:
            logger.error(
                f"Timeout conectando a {self.smtp_host}:{self.smtp_port}. "
                "Verifica conexión a internet y configuración del firewall."
            )
        except Exception as e:
            logger.error(f"Error inesperado enviando correo: {e}")

        return False

    # ------------------------------------------------------------------ #
    #  Control de cooldown                                                 #
    # ------------------------------------------------------------------ #

    def _in_cooldown(self, key: str) -> bool:
        """Verifica si una clave de alerta tiene cooldown activo."""
        with self._lock:
            if key not in self._last_sent:
                return False
            elapsed = (datetime.now() - self._last_sent[key]).total_seconds()
            return elapsed < self._cooldown_seconds

    def _update_cooldown(self, key: str):
        """Registra el momento de envío para el cooldown."""
        with self._lock:
            self._last_sent[key] = datetime.now()

    # ------------------------------------------------------------------ #
    #  Construcción de templates HTML                                       #
    # ------------------------------------------------------------------ #

    # Estilos reutilizables
    _TABLE_STYLE = (
        "width:100%;border-collapse:collapse;margin:15px 0;"
        "font-family:Arial,sans-serif;font-size:14px;"
    )
    _TD_LABEL = (
        "padding:10px;background:#2c3e50;color:#ecf0f1;"
        "font-weight:bold;width:35%;border:1px solid #34495e;"
    )
    _TD_VALUE = (
        "padding:10px;background:#f8f9fa;color:#2c3e50;"
        "border:1px solid #dee2e6;"
    )

    # Colores por nivel de alerta
    _LEVEL_COLORS = {
        "WARNING":  ("#f39c12", "#fef9e7"),
        "CRITICAL": ("#e74c3c", "#fdedec"),
        "FORENSIC": ("#8e44ad", "#f5eef8"),
        "INFO":     ("#27ae60", "#eafaf1"),
    }

    def _build_header(self, level: str, title: str) -> str:
        """Construye el encabezado HTML del correo."""
        color, bg = self._LEVEL_COLORS.get(level, ("#2c3e50", "#ecf0f1"))
        emoji = {"WARNING": "⚠", "CRITICAL": "🔴", "FORENSIC": "🔬", "INFO": "ℹ"}.get(level, "📧")

        return f"""
<!DOCTYPE html>
<html>
<head><meta charset="UTF-8"></head>
<body style="font-family:Arial,sans-serif;max-width:700px;margin:0 auto;background:#f0f0f0;">

<div style="background:{color};color:white;padding:20px;border-radius:8px 8px 0 0;">
  <h1 style="margin:0;font-size:22px;">
    {emoji} NetSentinel IDS
  </h1>
  <p style="margin:5px 0 0 0;opacity:0.9;font-size:14px;">
    Sistema Inteligente de Detección de Intrusiones
  </p>
</div>

<div style="background:white;padding:25px;border:1px solid #ddd;">
  <h2 style="color:{color};border-bottom:2px solid {color};padding-bottom:10px;">
    {title}
  </h2>
"""

    def _build_footer(self) -> str:
        """Construye el pie de página HTML del correo."""
        return f"""
</div>

<div style="background:#2c3e50;color:#bdc3c7;padding:15px;
            border-radius:0 0 8px 8px;font-size:12px;text-align:center;">
  <p style="margin:0;">
    📡 NetSentinel IDS v1.0 — Reporte automático generado el {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
  </p>
  <p style="margin:5px 0 0 0;opacity:0.7;">
    Este es un correo automático. No responder a este mensaje.
  </p>
</div>

</body>
</html>
"""

    @staticmethod
    def _reason_display(reason: str) -> str:
        """Convierte el código de razón a texto descriptivo."""
        return {
            "IP_NOT_AUTHORIZED":  "🔓 IP no registrada en la lista blanca",
            "MAC_NOT_AUTHORIZED": "🔓 Dirección MAC no registrada en la lista blanca",
        }.get(reason, reason)

    def get_status(self) -> dict:
        """Retorna el estado del motor de alertas."""
        return {
            "email_enabled":  self._email_enabled,
            "smtp_host":      self.smtp_host,
            "smtp_port":      self.smtp_port,
            "sender":         self.smtp_sender,
            "recipient":      self.recipient,
            "cooldown_secs":  self._cooldown_seconds,
            "active_cooldowns": len(self._last_sent),
        }

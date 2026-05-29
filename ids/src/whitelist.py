"""
whitelist.py — Control de Acceso Capa 2 y Capa 3
==================================================
NetSentinel IDS

Responsabilidades:
  - Cargar y mantener la lista blanca de IPs y MACs autorizadas
  - Validar cada paquete capturado contra la whitelist
  - Registrar violaciones en la base de datos
  - Disparar alertas cuando se detecta un dispositivo no autorizado

Conceptos de seguridad implementados:
  - Identificación:  cada dispositivo tiene IP y/o MAC registrada
  - Autenticación:   comparación exacta contra la lista blanca
  - Autorización:    solo dispositivos en whitelist son permitidos

Uso:
  from whitelist import WhitelistChecker
  checker = WhitelistChecker(db=db, config_path="config/whitelist.json")
  checker.check_packet(src_ip, src_mac, dst_ip, protocol)
"""

import json
import threading
from pathlib import Path
from typing import Optional

from utils import (
    setup_logger,
    normalize_mac,
    is_private_ip,
    is_broadcast_ip,
    is_broadcast_mac,
    is_multicast_ip,
    is_multicast_mac,
    is_valid_ip,
    ip_in_network,
    get_timestamp,
    sanitize_for_log,
)

logger = setup_logger("whitelist")


class WhitelistChecker:
    """
    Motor de validación de dispositivos contra la lista blanca.

    Valida en dos capas:
      - Capa 2 (Enlace): Dirección MAC (obtenida de paquetes ARP)
      - Capa 3 (Red):    Dirección IP  (obtenida de paquetes IP/TCP/UDP)

    El constructor recibe la base de datos y el gestor de alertas como
    dependencias inyectadas (se asignan después de construir para evitar
    importaciones circulares).
    """

    def __init__(self, config_path: str = "config/whitelist.json"):
        """
        Inicializa el checker y carga la whitelist desde el archivo JSON.

        Args:
            config_path: Ruta al archivo whitelist.json
        """
        self.config_path = Path(config_path)
        self._lock = threading.Lock()

        # Dependencias inyectadas externamente (se setean desde main.py)
        self.db = None          # Instancia de Database
        self.alert_engine = None  # Instancia de AlertEngine

        # Conjuntos para búsqueda O(1)
        self._authorized_ips: set = set()
        self._authorized_macs: set = set()
        self._authorized_networks: list = []

        # Control anti-spam: diccionario {ip: timestamp_ultima_alerta}
        self._alerted_recently: dict = {}
        self._alert_cooldown_seconds: int = 300  # 5 minutos por defecto

        # Cargar la configuración inicial
        self.reload()

    # ------------------------------------------------------------------ #
    #  Carga y recarga de whitelist                                        #
    # ------------------------------------------------------------------ #

    def reload(self) -> bool:
        """
        Carga (o recarga) la whitelist desde el archivo JSON.
        Es thread-safe: puede llamarse mientras el sniffer está activo.

        Returns:
            True si se cargó correctamente, False si hubo error.
        """
        try:
            if not self.config_path.exists():
                logger.warning(
                    f"Archivo whitelist no encontrado: {self.config_path}. "
                    "Todos los dispositivos serán marcados como no autorizados."
                )
                return False

            with open(self.config_path, "r", encoding="utf-8") as f:
                data = json.load(f)

            # Construir conjuntos normalizados
            new_ips = set()
            new_macs = set()
            new_networks = []

            for ip in data.get("authorized_ips", []):
                if is_valid_ip(str(ip)):
                    new_ips.add(str(ip).strip())

            for mac in data.get("authorized_macs", []):
                new_macs.add(normalize_mac(str(mac)))

            for network in data.get("authorized_networks", []):
                new_networks.append(str(network).strip())

            # Actualizar atómicamente con lock
            with self._lock:
                self._authorized_ips = new_ips
                self._authorized_macs = new_macs
                self._authorized_networks = new_networks

            logger.info(
                f"Whitelist cargada: "
                f"{len(new_ips)} IPs | "
                f"{len(new_macs)} MACs | "
                f"{len(new_networks)} redes CIDR"
            )
            return True

        except json.JSONDecodeError as e:
            logger.error(f"Error de sintaxis en whitelist.json: {e}")
            return False
        except Exception as e:
            logger.error(f"Error inesperado cargando whitelist: {e}")
            return False

    # ------------------------------------------------------------------ #
    #  Métodos de validación                                               #
    # ------------------------------------------------------------------ #

    def is_ip_authorized(self, ip: str) -> bool:
        """
        Verifica si una IP está autorizada.

        Autoriza automáticamente:
          - IPs de broadcast (255.255.255.255)
          - IPs multicast (224.0.0.0/4)

        Args:
            ip: Dirección IPv4 a verificar

        Returns:
            True si está autorizada o es broadcast/multicast
        """
        if not ip or not is_valid_ip(ip):
            return True   # Ignorar IPs inválidas

        # Broadcast y multicast son tráfico normal de red
        if is_broadcast_ip(ip) or is_multicast_ip(ip):
            return True

        with self._lock:
            # Verificar en lista directa
            if ip in self._authorized_ips:
                return True

            # Verificar en redes CIDR autorizadas
            for network in self._authorized_networks:
                if ip_in_network(ip, network):
                    return True

        return False

    def is_mac_authorized(self, mac: str) -> bool:
        """
        Verifica si una MAC está autorizada.

        Autoriza automáticamente:
          - MACs de broadcast (ff:ff:ff:ff:ff:ff)
          - MACs de multicast

        Args:
            mac: Dirección MAC en cualquier formato

        Returns:
            True si está autorizada, es broadcast o multicast
        """
        if not mac:
            return True   # Sin MAC: ignorar (paquete IP puro)

        normalized = normalize_mac(mac)

        # Broadcast y multicast son tráfico normal
        if is_broadcast_mac(normalized) or is_multicast_mac(normalized):
            return True

        with self._lock:
            return normalized in self._authorized_macs

    # ------------------------------------------------------------------ #
    #  Verificación de paquete completo                                    #
    # ------------------------------------------------------------------ #

    def check_packet(self, src_ip: str, src_mac: str,
                     dst_ip: str, protocol: str,
                     raw_info: dict = None) -> bool:
        """
        Punto de entrada principal: verifica un paquete contra la whitelist.
        Si detecta una violación, la registra y genera una alerta.

        Args:
            src_ip:   IP origen del paquete
            src_mac:  MAC origen del paquete (puede ser None para paquetes IP)
            dst_ip:   IP destino del paquete
            protocol: Protocolo ('ARP', 'IP', 'TCP', 'UDP', 'DNS', 'HTTP')
            raw_info: Dict con información adicional del paquete (opcional)

        Returns:
            True  si el paquete es de una fuente autorizada
            False si detectó una violación
        """
        violations = []

        # -- Verificar IP origen --
        if src_ip and not self.is_ip_authorized(src_ip):
            violations.append(("IP_NOT_AUTHORIZED", src_ip, src_mac))
            logger.warning(
                f"[red]⚠ IP NO AUTORIZADA[/red] | "
                f"IP: {sanitize_for_log(src_ip)} | "
                f"MAC: {sanitize_for_log(src_mac or 'N/A')} | "
                f"Proto: {protocol}"
            )

        # -- Verificar MAC origen (solo si viene en el paquete) --
        if src_mac and not self.is_mac_authorized(src_mac):
            # Evitar duplicar si la IP ya generó alerta
            already_reported = any(r[0] == "MAC_NOT_AUTHORIZED" for r in violations)
            if not already_reported:
                violations.append(("MAC_NOT_AUTHORIZED", src_ip, src_mac))
                logger.warning(
                    f"[red]⚠ MAC NO AUTORIZADA[/red] | "
                    f"MAC: {sanitize_for_log(src_mac)} | "
                    f"IP: {sanitize_for_log(src_ip or 'N/A')} | "
                    f"Proto: {protocol}"
                )

        # Sin violaciones → paquete legítimo
        if not violations:
            return True

        # -- Procesar cada violación detectada --
        for reason, v_ip, v_mac in violations:
            self._handle_violation(
                src_ip=v_ip,
                src_mac=v_mac,
                dst_ip=dst_ip,
                protocol=protocol,
                reason=reason,
                raw_info=raw_info
            )

        return False

    # ------------------------------------------------------------------ #
    #  Manejo de violaciones                                               #
    # ------------------------------------------------------------------ #

    def _handle_violation(self, src_ip: str, src_mac: str,
                          dst_ip: str, protocol: str,
                          reason: str, raw_info: dict = None):
        """
        Registra una violación en la DB y dispara alerta por correo.
        Aplica cooldown para evitar spam de alertas por la misma IP.

        Args:
            src_ip:   IP del infractor
            src_mac:  MAC del infractor
            dst_ip:   Destino del paquete
            protocol: Protocolo del paquete
            reason:   'IP_NOT_AUTHORIZED' | 'MAC_NOT_AUTHORIZED'
            raw_info: Info adicional del paquete
        """
        # -- Guardar en base de datos --
        violation_id = None
        if self.db:
            violation_id = self.db.insert_violation(
                src_ip=src_ip,
                src_mac=src_mac or "",
                dst_ip=dst_ip or "",
                protocol=protocol,
                reason=reason,
                raw_info=raw_info
            )

        # -- Verificar cooldown antes de enviar correo --
        if self._is_in_cooldown(src_ip):
            logger.debug(
                f"Cooldown activo para {src_ip}: no se envía correo duplicado."
            )
            return

        # -- Registrar timestamp de alerta --
        self._update_cooldown(src_ip)

        # -- Marcar como alertada en DB --
        if self.db and violation_id:
            self.db.mark_violation_alerted(violation_id)

        # -- Disparar alerta por correo --
        if self.alert_engine:
            count = self.db.count_violations_by_ip(src_ip) if self.db else 1
            self.alert_engine.send_whitelist_violation(
                src_ip=src_ip,
                src_mac=src_mac or "N/A",
                dst_ip=dst_ip or "N/A",
                protocol=protocol,
                reason=reason,
                violation_count=count
            )

    # ------------------------------------------------------------------ #
    #  Control de cooldown (anti-spam)                                     #
    # ------------------------------------------------------------------ #

    def _is_in_cooldown(self, ip: str) -> bool:
        """
        Verifica si una IP recibió alerta recientemente (cooldown activo).

        Returns:
            True si el cooldown está activo (NO enviar otro correo)
        """
        from datetime import datetime
        if ip not in self._alerted_recently:
            return False
        last_alert = self._alerted_recently[ip]
        elapsed = (datetime.now() - last_alert).total_seconds()
        return elapsed < self._alert_cooldown_seconds

    def _update_cooldown(self, ip: str):
        """Actualiza el timestamp de última alerta para una IP."""
        from datetime import datetime
        self._alerted_recently[ip] = datetime.now()

    def set_cooldown(self, seconds: int):
        """Permite configurar el tiempo de cooldown externamente."""
        self._alert_cooldown_seconds = max(0, seconds)

    # ------------------------------------------------------------------ #
    #  Gestión de la whitelist en tiempo de ejecución                      #
    # ------------------------------------------------------------------ #

    def add_ip(self, ip: str) -> bool:
        """
        Agrega una IP a la whitelist en tiempo de ejecución.
        (No persiste en el archivo JSON, solo en memoria)

        Returns:
            True si se agregó correctamente
        """
        if not is_valid_ip(ip):
            logger.error(f"IP inválida, no se puede agregar: {ip}")
            return False
        with self._lock:
            self._authorized_ips.add(ip)
        logger.info(f"IP agregada a whitelist (memoria): {ip}")
        return True

    def add_mac(self, mac: str) -> bool:
        """
        Agrega una MAC a la whitelist en tiempo de ejecución.

        Returns:
            True si se agregó correctamente
        """
        normalized = normalize_mac(mac)
        if not normalized:
            return False
        with self._lock:
            self._authorized_macs.add(normalized)
        logger.info(f"MAC agregada a whitelist (memoria): {normalized}")
        return True

    # ------------------------------------------------------------------ #
    #  Información de estado                                               #
    # ------------------------------------------------------------------ #

    def get_status(self) -> dict:
        """
        Retorna el estado actual de la whitelist para mostrar en el dashboard.

        Returns:
            Dict con conteos y ejemplos de entradas autorizadas
        """
        with self._lock:
            return {
                "authorized_ips_count":      len(self._authorized_ips),
                "authorized_macs_count":     len(self._authorized_macs),
                "authorized_networks_count": len(self._authorized_networks),
                "cooldown_seconds":          self._alert_cooldown_seconds,
                "active_cooldowns":          len(self._alerted_recently),
            }

    def __repr__(self) -> str:
        s = self.get_status()
        return (
            f"<WhitelistChecker IPs={s['authorized_ips_count']} "
            f"MACs={s['authorized_macs_count']} "
            f"Networks={s['authorized_networks_count']}>"
        )

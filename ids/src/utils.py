"""
utils.py — Módulo de Utilidades Compartidas
============================================
NetSentinel IDS

Responsabilidades:
  - Configurar sistema de logging con Rich + archivos rotativos
  - Validar IPs (privadas, públicas, broadcast)
  - Normalizar MACs
  - Generar timestamps ISO 8601
  - Cargar variables de entorno
  - Exportar datos a CSV

Todos los demás módulos importan de aquí las herramientas comunes.
"""

import os
import re
import csv
import json
import logging
import ipaddress
from datetime import datetime
from logging.handlers import RotatingFileHandler
from pathlib import Path

# Rich se usa para logging en consola con colores
from rich.logging import RichHandler
from rich.console import Console
from dotenv import load_dotenv

# Consola Rich global (compartida entre módulos)
console = Console()

# ------------------------------------------------------------------ #
#  Carga de variables de entorno                                       #
# ------------------------------------------------------------------ #

def load_env(env_path: str = None):
    """
    Carga las variables de entorno desde el archivo .env.

    Busca el .env en el directorio del proyecto (un nivel arriba de src/).
    Si ya existen variables de entorno del sistema, las respeta.

    Args:
        env_path: Ruta explícita al .env (opcional)
    """
    if env_path:
        load_dotenv(dotenv_path=env_path, override=False)
    else:
        # Busca .env en ids/ (directorio padre de src/)
        project_root = Path(__file__).parent.parent
        dotenv_file = project_root / ".env"
        if dotenv_file.exists():
            load_dotenv(dotenv_path=str(dotenv_file), override=False)
        else:
            console.print(
                f"[yellow]⚠ ADVERTENCIA:[/yellow] No se encontró .env en {project_root}. "
                "Copia .env.example a .env y configura tus credenciales.",
                style="yellow"
            )


def get_env(key: str, default=None, required: bool = False):
    """
    Obtiene una variable de entorno con validación opcional.

    Args:
        key:      Nombre de la variable de entorno
        default:  Valor por defecto si no existe
        required: Si True, lanza ValueError cuando no existe

    Returns:
        Valor de la variable de entorno como string
    """
    value = os.environ.get(key, default)
    if required and (value is None or value == ""):
        raise ValueError(
            f"Variable de entorno requerida no configurada: '{key}'. "
            f"Verifica tu archivo .env"
        )
    return value


# ------------------------------------------------------------------ #
#  Sistema de Logging                                                  #
# ------------------------------------------------------------------ #

# Registro de loggers ya creados (evita duplicados)
_loggers: dict = {}


def setup_logger(name: str, log_dir: str = "logs",
                 level: str = None) -> logging.Logger:
    """
    Crea un logger configurado con:
      - Salida en consola via Rich (con colores y formato)
      - Archivo rotativo en logs/{name}.log (máx 10MB, 5 backups)

    Args:
        name:    Nombre del logger (generalmente __name__ del módulo)
        log_dir: Directorio donde guardar archivos de log
        level:   Nivel de log (DEBUG/INFO/WARNING/ERROR/CRITICAL)
                 Si None, usa la variable LOG_LEVEL del .env o INFO por defecto

    Returns:
        Instancia de logging.Logger configurada
    """
    # Evitar duplicar handlers en el mismo logger
    if name in _loggers:
        return _loggers[name]

    # Determinar nivel de log
    if level is None:
        level = os.environ.get("LOG_LEVEL", "INFO").upper()

    numeric_level = getattr(logging, level, logging.INFO)

    # Crear directorio de logs si no existe
    log_path = Path(log_dir)
    log_path.mkdir(parents=True, exist_ok=True)

    # Crear logger
    logger = logging.getLogger(name)
    logger.setLevel(numeric_level)
    logger.propagate = False  # Evitar duplicados con el root logger

    # -- Handler 1: Consola con Rich (colores automáticos) --
    rich_handler = RichHandler(
        console=console,
        rich_tracebacks=True,
        tracebacks_show_locals=False,
        show_time=True,
        show_level=True,
        show_path=False,
        markup=True
    )
    rich_handler.setLevel(numeric_level)

    # -- Handler 2: Archivo rotativo --
    log_file = log_path / f"{name.replace('.', '_')}.log"
    file_handler = RotatingFileHandler(
        filename=str(log_file),
        maxBytes=10 * 1024 * 1024,  # 10 MB
        backupCount=5,
        encoding="utf-8"
    )
    file_handler.setLevel(numeric_level)
    file_formatter = logging.Formatter(
        fmt="%(asctime)s | %(levelname)-8s | %(name)-25s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S"
    )
    file_handler.setFormatter(file_formatter)

    logger.addHandler(rich_handler)
    logger.addHandler(file_handler)

    _loggers[name] = logger
    return logger


# ------------------------------------------------------------------ #
#  Validación y manipulación de IPs                                    #
# ------------------------------------------------------------------ #

# Rangos privados según RFC 1918, RFC 5735 y RFC 3927
_PRIVATE_NETWORKS = [
    ipaddress.ip_network("10.0.0.0/8"),       # Clase A privada
    ipaddress.ip_network("172.16.0.0/12"),     # Clase B privada
    ipaddress.ip_network("192.168.0.0/16"),    # Clase C privada
    ipaddress.ip_network("127.0.0.0/8"),       # Loopback
    ipaddress.ip_network("169.254.0.0/16"),    # Link-local (APIPA)
    ipaddress.ip_network("0.0.0.0/8"),         # Bloque reservado
]


def is_private_ip(ip: str) -> bool:
    """
    Determina si una IP es privada/reservada (no debe consultarse en APIs externas).

    Args:
        ip: Dirección IPv4 como string

    Returns:
        True si es privada, de loopback, link-local o reservada
    """
    try:
        addr = ipaddress.ip_address(ip)
        return any(addr in network for network in _PRIVATE_NETWORKS)
    except ValueError:
        return True  # Si no se puede parsear, tratar como privada


def is_valid_ip(ip: str) -> bool:
    """
    Valida si un string es una dirección IPv4 válida.

    Args:
        ip: String a validar

    Returns:
        True si es una IPv4 válida
    """
    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False


def is_broadcast_ip(ip: str) -> bool:
    """
    Determina si es una IP de broadcast.

    Returns:
        True si es 255.255.255.255 o termina en .255
    """
    try:
        addr = ipaddress.ip_address(ip)
        return addr == ipaddress.ip_address("255.255.255.255")
    except ValueError:
        return False


def is_multicast_ip(ip: str) -> bool:
    """
    Determina si es una IP de multicast (224.0.0.0/4).

    Returns:
        True si está en el rango multicast
    """
    try:
        addr = ipaddress.ip_address(ip)
        return addr.is_multicast
    except ValueError:
        return False


def ip_in_network(ip: str, network_cidr: str) -> bool:
    """
    Verifica si una IP pertenece a una red CIDR.

    Args:
        ip:           IP a verificar (ej: '192.168.1.50')
        network_cidr: Red en notación CIDR (ej: '192.168.1.0/24')

    Returns:
        True si la IP está dentro de la red
    """
    try:
        return ipaddress.ip_address(ip) in ipaddress.ip_network(network_cidr, strict=False)
    except ValueError:
        return False


# ------------------------------------------------------------------ #
#  Normalización de MACs                                               #
# ------------------------------------------------------------------ #

def normalize_mac(mac: str) -> str:
    """
    Normaliza una dirección MAC al formato XX:XX:XX:XX:XX:XX en minúsculas.

    Acepta formatos:
      - AA:BB:CC:DD:EE:FF
      - AA-BB-CC-DD-EE-FF
      - AABBCCDDEEFF

    Args:
        mac: Dirección MAC en cualquier formato

    Returns:
        MAC normalizada en formato XX:XX:XX:XX:XX:XX (minúsculas)
        o el string original si no se puede normalizar
    """
    if not mac:
        return ""
    # Eliminar separadores comunes
    clean = re.sub(r"[:\-\.]", "", mac).lower()
    if len(clean) == 12 and all(c in "0123456789abcdef" for c in clean):
        return ":".join(clean[i:i+2] for i in range(0, 12, 2))
    return mac.lower()


def is_broadcast_mac(mac: str) -> bool:
    """
    Determina si es la MAC de broadcast (ff:ff:ff:ff:ff:ff).
    """
    return normalize_mac(mac) == "ff:ff:ff:ff:ff:ff"


def is_multicast_mac(mac: str) -> bool:
    """
    Determina si es una MAC de multicast.
    El bit menos significativo del primer octeto es 1 en MACs multicast.
    """
    try:
        first_byte = int(normalize_mac(mac).split(":")[0], 16)
        return bool(first_byte & 0x01)
    except (ValueError, IndexError):
        return False


# ------------------------------------------------------------------ #
#  Timestamps                                                          #
# ------------------------------------------------------------------ #

def get_timestamp() -> str:
    """
    Retorna el timestamp actual en formato ISO 8601 con precisión de microsegundos.

    Returns:
        String: '2025-01-15T14:30:25.123456'
    """
    return datetime.now().isoformat()


def get_timestamp_for_filename() -> str:
    """
    Retorna timestamp seguro para usar en nombres de archivo.

    Returns:
        String: '2025-01-15_14-30-25'
    """
    return datetime.now().strftime("%Y-%m-%d_%H-%M-%S")


def get_date_str() -> str:
    """
    Retorna la fecha actual como string.

    Returns:
        String: '2025-01-15'
    """
    return datetime.now().strftime("%Y-%m-%d")


# ------------------------------------------------------------------ #
#  Exportación CSV                                                     #
# ------------------------------------------------------------------ #

def generate_csv(data: list, filepath: str, delimiter: str = ",") -> bool:
    """
    Escribe una lista de diccionarios a un archivo CSV.

    Args:
        data:      Lista de dicts con los datos (cada dict = una fila)
        filepath:  Ruta completa del archivo CSV a crear/sobreescribir
        delimiter: Delimitador CSV (default: coma)

    Returns:
        True si se generó correctamente, False si hubo error

    Ejemplo:
        data = [{"ip": "1.2.3.4", "domain": "example.com"}]
        generate_csv(data, "reports/dns_report.csv")
    """
    if not data:
        return False

    try:
        # Crear directorio si no existe
        Path(filepath).parent.mkdir(parents=True, exist_ok=True)

        with open(filepath, "w", newline="", encoding="utf-8") as f:
            fieldnames = data[0].keys()
            writer = csv.DictWriter(f, fieldnames=fieldnames, delimiter=delimiter)
            writer.writeheader()
            writer.writerows(data)
        return True
    except IOError as e:
        logging.getLogger("utils").error(f"Error generando CSV {filepath}: {e}")
        return False


# ------------------------------------------------------------------ #
#  Carga de configuración JSON                                         #
# ------------------------------------------------------------------ #

def load_json_config(filepath: str) -> dict:
    """
    Carga un archivo de configuración JSON.

    Ignora las claves que comienzan con '_' (usadas para comentarios).

    Args:
        filepath: Ruta al archivo JSON

    Returns:
        Diccionario con la configuración.
        Retorna {} si el archivo no existe o tiene error de sintaxis.
    """
    try:
        with open(filepath, "r", encoding="utf-8") as f:
            data = json.load(f)
        # Filtrar claves de comentario (prefijo _)
        return {k: v for k, v in data.items() if not k.startswith("_")}
    except FileNotFoundError:
        logging.getLogger("utils").warning(f"Archivo de config no encontrado: {filepath}")
        return {}
    except json.JSONDecodeError as e:
        logging.getLogger("utils").error(f"Error de sintaxis en {filepath}: {e}")
        return {}


# ------------------------------------------------------------------ #
#  Formato de bytes para display                                        #
# ------------------------------------------------------------------ #

def format_bytes(size_bytes: int) -> str:
    """
    Convierte bytes a formato legible (KB, MB, GB...).

    Args:
        size_bytes: Tamaño en bytes

    Returns:
        String formateado: '1.42 MB'
    """
    for unit in ["B", "KB", "MB", "GB", "TB"]:
        if size_bytes < 1024.0:
            return f"{size_bytes:.2f} {unit}"
        size_bytes /= 1024.0
    return f"{size_bytes:.2f} PB"


# ------------------------------------------------------------------ #
#  Obtener dirección IP local                                           #
# ------------------------------------------------------------------ #

def get_local_ip() -> str:
    """
    Obtiene la IP local de la máquina (la que sale hacia internet).

    Returns:
        IP local como string, o '127.0.0.1' si no se puede determinar
    """
    import socket
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
    except Exception:
        return "127.0.0.1"


# ------------------------------------------------------------------ #
#  Sanitización de strings para logs                                   #
# ------------------------------------------------------------------ #

def sanitize_for_log(value: str, max_length: int = 200) -> str:
    """
    Limpia un string para uso seguro en logs.
    Elimina caracteres de control y trunca si es muy largo.

    Args:
        value:      String a sanitizar
        max_length: Longitud máxima permitida

    Returns:
        String sanitizado y truncado si es necesario
    """
    if not value:
        return ""
    # Eliminar caracteres de control excepto newline y tab
    clean = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", str(value))
    if len(clean) > max_length:
        clean = clean[:max_length] + "...[truncado]"
    return clean

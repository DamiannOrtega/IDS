# NetSentinel IDS — Marco Legal
## Análisis de Aplicabilidad Legal en México

**Versión:** 1.0  
**Fecha:** 2025  
**Jurisdicción:** México  

---

## 1. Introducción

El despliegue de un Sistema de Detección de Intrusiones (IDS) implica la captura, análisis y almacenamiento de datos de red. En México, esta actividad está regulada por un conjunto de leyes que protegen la privacidad de las comunicaciones y los datos personales. El presente análisis identifica el marco normativo aplicable y las medidas de cumplimiento que NetSentinel IDS implementa.

**Principio fundamental:** Un IDS puede operar legalmente en México siempre que:
1. El operador sea propietario o tenga autorización sobre la red
2. Los usuarios de la red sean informados del monitoreo
3. Los datos capturados se usen exclusivamente para seguridad

---

## 2. Marco Legal Aplicable

### 2.1 Ley Federal de Protección de Datos Personales en Posesión de los Particulares (LFPDPPP)

**Publicada:** 5 de julio de 2010, DOF  
**Reglamento:** 21 de diciembre de 2011  
**Autoridad:** Instituto Nacional de Transparencia, Acceso a la Información y Protección de Datos Personales (INAI)

#### Principios relevantes (Art. 6)

| Principio | Requisito | Implementación en NetSentinel |
|---|---|---|
| **Licitud** | Datos obtenidos con consentimiento o base legal | Monitoreo en red propia con aviso a usuarios |
| **Consentimiento** | El titular debe saber que sus datos se procesan | Aviso de privacidad obligatorio |
| **Información** | Informar qué datos se recopilan y para qué | Política de uso publicada |
| **Calidad** | Los datos deben ser exactos y actualizados | Solo se almacenan datos capturados directamente |
| **Finalidad** | Solo usarse para el fin declarado (seguridad) | IDS con fines exclusivos de seguridad de red |
| **Lealtad** | No engañar al titular | Uso transparente y documentado |
| **Proporcionalidad** | Solo recopilar lo estrictamente necesario | IPs, MACs y dominios; NO contenido de comunicaciones |
| **Responsabilidad** | Garantizar la protección de los datos | Base de datos local, sin envío a terceros |

#### Datos que captura NetSentinel IDS y su clasificación

| Dato capturado | ¿Es dato personal? | Fundamento |
|---|---|---|
| Dirección IP origen/destino | **Sí** (identificador) | Art. 3 LFPDPPP + criterio INAI |
| Dirección MAC | **Sí** (identificador de dispositivo) | Vinculable a persona física |
| Dominios consultados (DNS) | **Sí** (dato de navegación) | Revela hábitos e intereses |
| Método HTTP (GET/POST) | **Sí** (dato de comportamiento) | Sin contenido, solo metadata |
| Payload de paquetes | **NO** captura contenido | NetSentinel no almacena payloads |
| Tráfico HTTPS descifrado | **NO** aplica | No descifra TLS |

#### Aviso de Privacidad Simplificado Recomendado

> **AVISO DE PRIVACIDAD**
>
> La red de [NOMBRE DE LA ORGANIZACIÓN] es monitoreada con fines de seguridad informática mediante el sistema NetSentinel IDS. Se capturan exclusivamente metadatos de red (direcciones IP, MAC y consultas DNS). Los datos se almacenan localmente y no se comparten con terceros. Son eliminados conforme al periodo de retención establecido. El monitoreo se realiza en cumplimiento del Artículo 76-A de la Ley Federal de Telecomunicaciones y Radiodifusión. Para ejercer derechos ARCO: [contacto responsable].

---

### 2.2 Código Penal Federal — Delitos Informáticos

**Relevante:** Artículos 211 bis 1 al 211 bis 7 (Acceso ilícito a sistemas informáticos)

#### Lo que está PROHIBIDO

```
Art. 211 bis 1: Quien sin autorización modifique, destruya o provoque
pérdida de información contenida en sistemas informáticos protegidos.
Pena: 6 meses a 2 años de prisión.

Art. 211 bis 2: Quien sin autorización conozca o copie información
contenida en sistemas informáticos protegidos.
Pena: 3 meses a 1 año de prisión.
```

**Aplicación:** Un IDS que capture tráfico en una red ajena sin autorización incurre en estos delitos.

#### Lo que está PERMITIDO (y que hace NetSentinel)

| Acción | Legal | Fundamento |
|---|---|---|
| Monitorear red propia | ✅ Sí | El propietario tiene derecho sobre su infraestructura |
| Capturar metadatos de red | ✅ Sí | Con aviso a usuarios |
| Guardar logs de seguridad | ✅ Sí | Finalidad legítima de seguridad |
| Consultar WHOIS/RDAP públicos | ✅ Sí | Datos públicos por naturaleza |
| Consultar AbuseIPDB | ✅ Sí | API pública de threat intelligence |
| Capturar tráfico en red ajena | ❌ No | Requiere autorización expresa |
| Descifrar comunicaciones privadas | ❌ No | Violación de privacidad |
| Usar datos para fines distintos a seguridad | ❌ No | Violación al principio de finalidad |

---

### 2.3 Ley Federal de Telecomunicaciones y Radiodifusión (LFTYR)

**Relevante:** Artículos 189-192 (Confidencialidad de comunicaciones)

**Art. 190 LFTYR:** Las concesionarias de telecomunicaciones deben garantizar la confidencialidad de las comunicaciones privadas de sus usuarios.

**Aplicación para NetSentinel IDS:**
- El IDS opera en redes **privadas internas** (LAN), no en infraestructura de telecomunicaciones pública
- El monitoreo de una red empresarial o doméstica propia **no está sujeto** a las obligaciones del Art. 190 (que aplica a concesionarias)
- Sin embargo, el principio de confidencialidad refuerza la prohibición de capturar **contenido** de comunicaciones privadas

**NetSentinel IDS solo captura metadata, NO contenido:**
```
✅ Captura: src_ip, dst_ip, dst_port, domain (DNS query name)
❌ NO captura: payload de TCP/UDP, cuerpo de peticiones HTTP/HTTPS,
              contenido de correos, mensajes de chat
```

---

### 2.4 Ley de Seguridad Nacional

**Relevante:** En el contexto de sistemas críticos y monitoreo de infraestructura

**ESTRATEGIA NACIONAL DE CIBERSEGURIDAD (2017):** El gobierno de México reconoce la necesidad de herramientas de monitoreo de seguridad en infraestructuras críticas. Los IDS son explícitamente mencionados como controles de seguridad recomendados.

---

### 2.5 Normas Técnicas

#### NOM-151-SCFI-2016
Requisitos que deben observarse para la conservación de mensajes de datos.

**Aplicación:** Los logs de seguridad generados por NetSentinel IDS, cuando se usen como evidencia, deben cumplir los requisitos de integridad e inalterabilidad que establece esta norma.

#### ISO/IEC 27001:2022
Aunque no es ley mexicana, es el estándar internacional de gestión de seguridad de la información adoptado por la industria en México.

**Relevancia:** Los IDS son un control técnico de la familia **A.8 — Controles de activos** y **A.12 — Seguridad en las operaciones** de ISO 27001. Su uso está alineado con las mejores prácticas internacionales.

---

## 3. Derechos ARCO

Los usuarios de la red tienen derecho a ejercer los derechos ARCO (Art. 28 LFPDPPP):

| Derecho | Descripción | Aplicación en NetSentinel |
|---|---|---|
| **Acceso** | Conocer qué datos se tienen | Consultar la DB: `sqlite3 ids.db` |
| **Rectificación** | Corregir datos inexactos | N/A (datos de red no son susceptibles de rectificación) |
| **Cancelación** | Solicitar eliminación de datos | `DELETE FROM tabla WHERE src_ip = '...'` |
| **Oposición** | Oponerse al tratamiento | Solo aplicable si no hay base legal para el monitoreo |

**Plazo de respuesta:** 20 días hábiles (Art. 32 LFPDPPP)

---

## 4. Periodo de Retención de Datos

La LFPDPPP establece que los datos deben eliminarse cuando ya no sean necesarios para la finalidad declarada.

**Recomendación para NetSentinel IDS:**

| Tipo de dato | Retención recomendada | Justificación |
|---|---|---|
| Violaciones whitelist | 90 días | Investigación de incidentes activos |
| Consultas DNS/HTTP | 30 días | Análisis de tendencias de navegación |
| Eventos Threat Intel | 1 año | Evidencia de ataques persistentes |
| Reportes forenses | Permanente | Posible evidencia legal |
| Logs del sistema | 60 días | Depuración y auditoría |

**Script de limpieza manual:**
```bash
# Eliminar datos de más de 30 días:
sqlite3 ids.db <<EOF
DELETE FROM dns_queries WHERE datetime(timestamp) < datetime('now', '-30 days');
DELETE FROM http_requests WHERE datetime(timestamp) < datetime('now', '-30 days');
DELETE FROM violations WHERE datetime(timestamp) < datetime('now', '-90 days');
VACUUM;
EOF
```

---

## 5. Responsabilidad del Operador

El administrador que despliega NetSentinel IDS asume las siguientes responsabilidades:

### 5.1 Obligaciones legales
1. **Informar** a los usuarios de la red sobre el monitoreo (Aviso de Privacidad)
2. **Limitarse** a la red de su propiedad o que administra con autorización
3. **Proteger** los datos capturados (cifrado, acceso restringido)
4. **No compartir** los datos con terceros sin base legal
5. **Eliminar** los datos conforme al periodo de retención

### 5.2 Lo que NetSentinel IDS NO debe usarse para
- Monitorear comunicaciones personales de empleados más allá de la seguridad de red
- Espiar a usuarios en redes ajenas
- Recopilar datos para fines comerciales o publicitarios
- Compartir información de IPs y dominios con terceros no autorizados

---

## 6. Contexto Académico

Este proyecto es desarrollado con **fines exclusivamente académicos** en el marco de una evaluación universitaria. El sistema:

- Se ejecuta en un entorno de laboratorio o red doméstica controlada
- No captura datos de terceros sin autorización
- No se desplegará en producción sin las medidas de cumplimiento legal descritas
- Sirve para demostrar la aplicación práctica de conceptos de ciberseguridad

**En este contexto académico, el uso del sistema cumple plenamente con la legislación mexicana vigente**, ya que:
- Opera en red propia (laboratorio/domicilio)
- No captura contenido de comunicaciones privadas
- Los datos se usan exclusivamente para fines educativos y de análisis técnico
- No se almacenan datos de personas ajenas al proyecto

---

## 7. Resumen de Cumplimiento

| Requisito Legal | Estado | Implementación |
|---|---|---|
| Aviso de Privacidad | ✅ Recomendado | Plantilla incluida en sección 2.1 |
| Finalidad de seguridad | ✅ Cumplido | IDS opera solo para detección |
| No captura de contenido | ✅ Cumplido | Solo metadata de red |
| Proporcionalidad | ✅ Cumplido | Solo datos estrictamente necesarios |
| Seguridad de datos | ✅ Cumplido | SQLite local, sin envío externo |
| Retención limitada | ✅ Recomendado | Script de limpieza incluido |
| Derechos ARCO | ✅ Aplicable | Acceso directo a SQLite |
| Prohibición red ajena | ✅ Cumplido | Opera en red del operador |

---

*Este análisis tiene carácter informativo académico y no constituye asesoría legal. Para un despliegue en entorno productivo, se recomienda consultar a un abogado especializado en protección de datos personales y derecho informático en México.*

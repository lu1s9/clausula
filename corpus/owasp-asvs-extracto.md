---
docId: owasp-asvs-extracto
title: "OWASP ASVS 4.0.3 — Controles Seleccionados de Arquitectura y Seguridad"
framework: OWASP-ASVS
version: "4.0.3"
status: active
effectiveDate: "2021-10-01"
classification: public
allowedRoles:
  - empleado
  - auditor
  - ciso
---

# OWASP ASVS 4.0.3 — Controles Seleccionados

## V2: Verificación de Autenticación

### V2.1.1: Longitud Mínima de Contraseñas
Verificar que las contraseñas establecidas por el usuario tengan al menos 12 caracteres de longitud (recomendado 14+ en cuentas corporativas). Se deben permitir contraseñas de hasta al menos 64 caracteres y aceptar caracteres Unicode y espacios para fomentar frases de paso (passphrases).

### V2.1.7: Verificación contra Contraseñas Filtradas
Verificar que las contraseñas enviadas durante el registro, inicio de sesión o cambio de contraseña se validen contra un conjunto de contraseñas comprometidas (breached passwords). Si la contraseña aparece en una filtración conocida, la aplicación debe rechazarla y guiar al usuario para elegir una distinta.

## V4: Verificación de Control de Acceso

### V4.1.1: Control de Acceso en Capa Confiable (Servidor)
Verificar que la aplicación haga cumplir las reglas de control de acceso en una capa confiable del lado del servidor, donde el atacante no pueda modificar las verificaciones ni los metadatos de permisos. Nunca se debe confiar en filtros del cliente ni en instrucciones probabilísticas de un LLM como mecanismo de autorización.

### V4.1.3: Principio de Mínimo Privilegio y Prevención de BOLA / IDOR
Verificar que exista el principio de mínimo privilegio: los usuarios solo deben poder acceder a funciones, archivos de datos, URLs, controladores, servicios y otros recursos para los que posean autorización específica. En consultas a bases de datos o sistemas RAG, el filtro de pertenencia o rol (Document-Level ACL) debe aplicarse dentro de la consulta antes de recuperar los registros.

## V6 y V7: Criptografía y Registro de Eventos (Logging)

### V6.2.1: Cifrado en Tránsito y en Reposo
Verificar que todos los módulos criptográficos fallen de forma segura (fail securely) y que los errores se manejen correctamente. Los datos sensibles deben cifrarse en tránsito mediante TLS 1.2+ (preferentemente TLS 1.3) y en reposo con algoritmos estándar aprobados (AES-256-GCM).

### V7.1.1: Protección de Datos Sensibles en Logs
Verificar que la aplicación no registre credenciales, tokens de sesión, llaves privadas ni datos personales innecesarios (PII) en los archivos de log o sistemas de telemetría. En aplicaciones de IA generativa, los prompts que contengan información confidencial deben redactarse o anonimizarse antes de persistir trazas de observabilidad.

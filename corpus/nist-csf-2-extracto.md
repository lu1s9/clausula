---
docId: nist-csf-2-extracto
title: "NIST Cybersecurity Framework (CSF) 2.0 — Extracto Operativo"
framework: NIST-CSF-2.0
version: "2.0"
status: active
effectiveDate: "2024-02-26"
classification: public
allowedRoles:
  - empleado
  - auditor
  - ciso
---

# NIST Cybersecurity Framework (CSF) 2.0 — Extracto Operativo

## Función Govern (GV) — Gobernanza

### GV.RM-01: Estrategia de Gestión de Riesgos
Los objetivos de gestión de riesgos de ciberseguridad se establecen y acuerdan por las partes interesadas de la organización. El apetito y la tolerancia al riesgo deben documentarse formalmente y revisarse al menos una vez al año por el comité directivo o el CISO.

### GV.OV-01: Supervisión de Resultados de Ciberseguridad
Los resultados de la estrategia de gestión de riesgos de ciberseguridad se revisan para informar y ajustar la estrategia y dirección. Las métricas de cumplimiento y los hallazgos de auditoría interna deben retroalimentar el presupuesto y las prioridades técnicas.

## Función Protect (PR) — Protección

### PR.AA-01: Gestión de Identidades y Credenciales
Las identidades y credenciales para usuarios, servicios y hardware autorizados son gestionadas por la organización a lo largo de todo su ciclo de vida (alta, cambio de rol y revocación). Las cuentas privilegiadas requieren autenticación multifactor (MFA) resistente a phishing y principio de mínimo privilegio (Principle of Least Privilege).

### PR.DS-10: Protección de Datos en Uso
La confidencialidad, integridad y disponibilidad de los datos en uso se protegen mediante controles de aislamiento, validación de memoria y control de acceso en tiempo de ejecución. Al procesar datos personales en servicios de Inteligencia Artificial, debe aplicarse minimización de datos y enmascaramiento de PII antes de cualquier envío externo.

### PR.DS-11: Copias de Seguridad (Backups)
Se crean, protegen, mantienen y prueban periódicamente copias de seguridad de los datos críticos del negocio. Para mitigar ataques de ransomware, los respaldos críticos deben almacenarse con inmutabilidad (Object Lock / WORM) en una ubicación aislada, y las pruebas de restauración deben validar el cumplimiento del RPO (Recovery Point Objective) y RTO (Recovery Time Objective).

## Función Detect (DE) y Respond (RS) — Detección y Respuesta

### DE.CM-01: Monitoreo Continuo de Redes y Servicios
Las redes y los servicios de red se monitorean continuamente para encontrar eventos potencialmente adversos. Los registros de auditoría (Audit Logs) deben ser centralizados, sincronizados por NTP y protegidos contra alteración para garantizar el no repudio.

### RS.MA-01: Gestión de Incidentes
El plan de respuesta a incidentes se ejecuta en coordinación con terceros relevantes una vez que se declara un incidente. Todo incidente con posible exposición de datos personales debe escalarse al oficial de privacidad en menos de 4 horas para evaluar obligaciones de notificación regulatoria bajo LFPDPPP, LGPDPPSO o GDPR.

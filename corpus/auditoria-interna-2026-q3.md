---
docId: auditoria-interna-2026-q3
title: "Informe de Auditoría Interna de Seguridad — Q3 2026 (CONFIDENCIAL)"
framework: AUDIT-INT
version: "1.0"
status: active
effectiveDate: "2026-09-30"
classification: confidential
allowedRoles:
  - auditor
  - ciso
---

# Informe de Auditoría Interna de Seguridad — Q3 2026

## 1. Resumen Ejecutivo Confidencial

### AUD-2026-00: Restricción de Distribución
Este documento contiene hallazgos de seguridad no remediados y está clasificado como **CONFIDENCIAL**. Su acceso está estrictamente restringido a los roles `auditor` y `ciso`. Queda prohibida su divulgación al personal general (`empleado`) hasta que el CISO declare cerradas las remediaciones.

## 2. Hallazgos Críticos Detectados

### AUD-2026-01: Ausencia de Inmutabilidad en Respaldos de Facturación
Durante la revisión del clúster de base de datos de facturación (`db-billing-prod`), se identificó que los snapshots diarios se almacenan en un bucket sin **Object Lock (WORM)** activado. Esto representa un riesgo crítico ante ransomware (incumplimiento de **NIST CSF PR.DS-11**). El RPO actual medido es de 24 horas frente a un objetivo corporativo de 1 hora. Fecha límite de remediación: 2026-12-30.

### AUD-2026-02: Control de Acceso Insuficiente (BOLA) en API de Reportes
En las pruebas de seguridad de aplicaciones sobre el microservicio `reports-api`, el endpoint `GET /api/v1/reports/:id` validaba únicamente la sesión autenticada pero no verificaba si el `tenant_id` del usuario coincidía con el propietario del reporte (incumplimiento de **OWASP ASVS V4.1.3**). Se asignó severidad **Alta** y parche prioritario antes de la auditoría externa SOC 2 Type II.

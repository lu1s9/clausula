---
docId: politica-contrasenas
title: "Política Corporativa de Contraseñas y Autenticación"
framework: POL-CORP
version: "2.0"
status: active
effectiveDate: "2025-03-01"
classification: internal
allowedRoles:
  - empleado
  - auditor
  - ciso
---

# Política Corporativa de Contraseñas y Autenticación (v2.0 — Vigente)

## 1. Alcance y Alineación Normativa

### POL-PWD-1.1: Alcance y Estándar de Referencia
Esta política es de cumplimiento obligatorio para todo el personal, proveedores y cuentas de servicio. Está alineada con **NIST SP 800-63B** y **OWASP ASVS V2**, sustituyendo completamente a la versión 1.0.

## 2. Requisitos Técnicos de Credenciales

### POL-PWD-2.1: Longitud Mínima y Frases de Paso
La longitud mínima obligatoria es de **14 caracteres** para cuentas estándar y **20 caracteres** para cuentas administrativas (almacenadas en un gestor corporativo de contraseñas). Se prioriza la longitud (passphrases) sobre reglas arbitrarias de composición de símbolos.

### POL-PWD-2.2: Fin de la Rotación Arbitraria y Bloqueo por Filtración
Se **prohíbe exigir rotación periódica de contraseñas** (como el antiguo esquema de cada 90 días), ya que incentiva patrones predecibles. El cambio de contraseña solo se forzará de inmediato ante evidencia o sospecha de compromiso, o si la credencial aparece en una lista de contraseñas filtradas (breached passwords).

### POL-PWD-2.3: Autenticación Multifactor (MFA)
La autenticación multifactor (MFA) es obligatoria para el 100% del acceso remoto (VPN, correo, SSO, paneles administrativos y repositorios Git). Para administradores y personal con acceso a datos confidenciales, se exige MFA resistente a phishing (FIDO2 / WebAuthn / Passkeys), prohibiendo SMS como segundo factor.

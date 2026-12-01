# 🛡️ PyME Security QuickCheck — Auditor Pasivo de Correo, Dominio y Web

Herramienta de diagnóstico rápido de ciberseguridad para **PyMEs y empresas en parques industriales**, enfocada en detectar riesgos críticos de **suplantación de correo (fraude de facturas/CLABEs)**, cifrado web y cabeceras de seguridad — generando un **reporte ejecutivo en lenguaje de negocio** listo para imprimir en PDF.

🔗 **Herramienta Web en vivo (DNS-over-HTTPS):** https://triskel-sec.github.io/pyme-security-quickcheck/

---

## 🔍 Qué evalúa (100% pasivo y no intrusivo)
| Control | Qué detecta | Riesgo de negocio que previene |
|---|---|---|
| **MX** | Proveedor de correo (M365, Google Workspace, hosting) | Identifica plataforma para blindaje 2FA/MFA |
| **SPF** | Existencia y rigor (`-all` vs `~all` vs `+all`) | Envío de correos falsos desde servidores externos |
| **DMARC** | Política `reject` / `quarantine` / `none` | Suplantación de marca y fraude BEC (cambio de CLABE) |
| **DKIM** | Firma criptográfica en selectores estándar | Alteración de correos y caída a Spam |
| **TLS/SSL** *(PowerShell)* | Vigencia, emisor y días por vencer | Bloqueo de sitio web y tráfico sin cifrar |
| **Cabeceras HTTP** *(PowerShell)* | HSTS, CSP, X-Frame-Options, nosniff, Referrer-Policy | Clickjacking y ataques XSS |

---

## 💻 Uso del script completo en Windows (cero dependencias)

No requiere instalar Python ni módulos externos:

```powershell
.\Audit-PymeDomain.ps1 -Domain "ejemplo.com.mx" -ConsultantName "Triskel"
```

Genera automáticamente en `.\reportes\`:
- `reporte-ejemplo.com.mx.html` — Reporte ejecutivo con puntaje `0-100`, semáforo de riesgo y acciones priorizadas.
- `reporte-ejemplo.com.mx.json` — Salida estructurada para seguimiento histórico.

---

## ⚖️ Aviso legal y uso ético
Esta herramienta realiza **exclusivamente consultas pasivas de información pública** (DNS, certificado TLS y cabeceras HTTP). Antes de realizar evaluaciones activas o remediaciones sobre la infraestructura de una empresa, obtén siempre autorización escrita del propietario.

---

## 📄 Licencia
MIT — Desarrollado por **Triskel**.

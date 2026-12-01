<#
.SYNOPSIS
  Auditor pasivo de seguridad de correo, dominio y web para PyMEs.
.DESCRIPTION
  Evalúa en segundos la postura pública (100% pasiva y no intrusiva) de un dominio corporativo:
    - SPF, DMARC, DKIM y proveedor de correo (MX)
    - Redirección HTTPS y validez/vigencia del certificado TLS/SSL
    - Cabeceras HTTP de seguridad (HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy)
  Genera un reporte ejecutivo HTML listo para imprimir/guardar como PDF + respaldo JSON.
.EXAMPLE
  .\Audit-PymeDomain.ps1 -Domain "ejemplo.com" -ConsultantName "Triskel"
#>

[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)]
  [string]$Domain,

  [string]$ConsultantName = "Triskel — Consultoría TI y Ciberseguridad PyME",
  [string]$OutputDir = ".\reportes"
)

$ErrorActionPreference = "SilentlyContinue"
$Domain = $Domain.Trim().ToLower() -replace '^https?://', '' -replace '/.*$', ''

if (-not $Domain -or $Domain -notmatch '^[a-z0-9.-]+\.[a-z]{2,}$') {
  Write-Error "Dominio inválido: '$Domain'. Ejemplo válido: empresa.com.mx"
  exit 1
}

if (-not (Test-Path $OutputDir)) {
  New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null
}

Write-Host "`n============================================================" -ForegroundColor Cyan
Write-Host "  PYME SECURITY QUICKCHECK — Auditoría Pasiva: $Domain" -ForegroundColor Cyan
Write-Host "============================================================`n" -ForegroundColor Cyan

$checks = New-Object System.Collections.ArrayList

function Add-Check {
  param(
    [string]$Category,
    [string]$Name,
    [ValidateSet("OK","WARN","FAIL")][string]$Status,
    [int]$Points,
    [int]$MaxPoints,
    [string]$Summary,
    [string]$Evidence,
    [string]$BusinessImpact,
    [string]$Recommendation
  )
  [void]$checks.Add([PSCustomObject]@{
    Category       = $Category
    Name           = $Name
    Status         = $Status
    Points         = $Points
    MaxPoints      = $MaxPoints
    Summary        = $Summary
    Evidence       = $Evidence
    BusinessImpact = $BusinessImpact
    Recommendation = $Recommendation
  })
  $color = switch ($Status) { "OK" { "Green" } "WARN" { "Yellow" } default { "Red" } }
  Write-Host ("[{0,-4}] {1}: {2}" -f $Status, $Name, $Summary) -ForegroundColor $color
}

# ----------------------------------------------------------------------------
# 1. MX / PROVEEDOR DE CORREO
# ----------------------------------------------------------------------------
$mxRecords = Resolve-DnsName -Name $Domain -Type MX -ErrorAction SilentlyContinue | Where-Object { $_.QueryType -eq 'MX' }
$mxList = ($mxRecords | Sort-Object Preference | ForEach-Object { $_.NameExchange }) -join ", "
$provider = "No detectado"
if ($mxList -match "google\.com|googlemail\.com") { $provider = "Google Workspace" }
elseif ($mxList -match "protection\.outlook\.com") { $provider = "Microsoft 365" }
elseif ($mxList -match "zoho\.com") { $provider = "Zoho Mail" }
elseif ($mxList -match "mimecast|proofpoint|barracuda") { $provider = "Gateway de Seguridad Empresarial" }
elseif ($mxList) { $provider = "Servidor propio / Hosting compartido ($($mxRecords[0].NameExchange))" }

if ($mxList) {
  Add-Check -Category "Correo Corporativo" -Name "Registros MX" -Status "OK" -Points 5 -MaxPoints 5 `
    -Summary "Proveedor detectado: $provider" -Evidence $mxList `
    -BusinessImpact "Permite identificar qué plataforma gestiona los correos de la empresa." `
    -Recommendation "Asegurar que todos los buzones en $provider tengan autenticación en dos pasos (2FA/MFA) obligatoria."
} else {
  Add-Check -Category "Correo Corporativo" -Name "Registros MX" -Status "WARN" -Points 2 -MaxPoints 5 `
    -Summary "No se encontraron registros MX públicos" -Evidence "(vacío)" `
    -BusinessImpact "Si el dominio no envía correo, aun así debe blindarse contra suplantación con SPF/DMARC." `
    -Recommendation "Si no se usa correo en este dominio, publicar SPF 'v=spf1 -all' y DMARC 'p=reject'."
}

# ----------------------------------------------------------------------------
# 2. SPF
# ----------------------------------------------------------------------------
$txtRecords = Resolve-DnsName -Name $Domain -Type TXT -ErrorAction SilentlyContinue | Where-Object { $_.QueryType -eq 'TXT' }
$spf = ($txtRecords | ForEach-Object { ($_.Strings -join '') } | Where-Object { $_ -match '^v=spf1\b' } | Select-Object -First 1)

if (-not $spf) {
  Add-Check -Category "Correo Corporativo" -Name "Registro SPF" -Status "FAIL" -Points 0 -MaxPoints 20 `
    -Summary "No existe registro SPF publicado" -Evidence "Sin registro v=spf1" `
    -BusinessImpact "Cualquier atacante puede enviar correos falsos fingiendo ser de @$Domain (estafas de facturas/CLABEs)." `
    -Recommendation "Publicar un registro TXT SPF en el DNS autorizando únicamente los servidores oficiales de correo y cerrando con '-all'."
} elseif ($spf -match '\+all|\?all') {
  Add-Check -Category "Correo Corporativo" -Name "Registro SPF" -Status "FAIL" -Points 4 -MaxPoints 20 `
    -Summary "SPF permisivo detectado (+all / ?all)" -Evidence $spf `
    -BusinessImpact "El SPF actual no bloquea remitentes no autorizados, dejando abierta la suplantación." `
    -Recommendation "Cambiar el mecanismo final del SPF a '~all' (transición) o '-all' (estricto)."
} elseif ($spf -match '~all') {
  Add-Check -Category "Correo Corporativo" -Name "Registro SPF" -Status "WARN" -Points 14 -MaxPoints 20 `
    -Summary "SPF presente con política suave (~all)" -Evidence $spf `
    -BusinessImpact "Marca correos falsos como sospechosos, pero muchos receptores aún los entregan." `
    -Recommendation "Validar todos los servicios legítimos de envío y endurecer a '-all' junto con DMARC."
} elseif ($spf -match '-all') {
  Add-Check -Category "Correo Corporativo" -Name "Registro SPF" -Status "OK" -Points 20 -MaxPoints 20 `
    -Summary "SPF estricto configurado (-all)" -Evidence $spf `
    -BusinessImpact "Protección sólida contra envíos desde servidores no autorizados." `
    -Recommendation "Revisar cada 6 meses que no supere el límite de 10 búsquedas DNS."
} else {
  Add-Check -Category "Correo Corporativo" -Name "Registro SPF" -Status "WARN" -Points 10 -MaxPoints 20 `
    -Summary "SPF encontrado sin cierre explícito (-all)" -Evidence $spf `
    -BusinessImpact "Falta directiva de rechazo explícita para servidores desconocidos." `
    -Recommendation "Completar el registro SPF con '-all' al final."
}

# ----------------------------------------------------------------------------
# 3. DMARC
# ----------------------------------------------------------------------------
$dmarcRaw = Resolve-DnsName -Name "_dmarc.$Domain" -Type TXT -ErrorAction SilentlyContinue | Where-Object { $_.QueryType -eq 'TXT' }
$dmarc = ($dmarcRaw | ForEach-Object { ($_.Strings -join '') } | Where-Object { $_ -match '^v=DMARC1\b' } | Select-Object -First 1)

if (-not $dmarc) {
  Add-Check -Category "Correo Corporativo" -Name "Política DMARC" -Status "FAIL" -Points 0 -MaxPoints 25 `
    -Summary "Sin política DMARC publicada" -Evidence "No existe _dmarc.$Domain" `
    -BusinessImpact "RIESGO ALTO: Proveedores como Gmail/Outlook no reciben instrucciones para rechazar correos fraudulentos que suplantan tu dominio." `
    -Recommendation "Publicar _dmarc.$Domain iniciando con 'v=DMARC1; p=quarantine; rua=mailto:seguridad@$Domain' y avanzar a 'p=reject'."
} elseif ($dmarc -match 'p=reject') {
  Add-Check -Category "Correo Corporativo" -Name "Política DMARC" -Status "OK" -Points 25 -MaxPoints 25 `
    -Summary "DMARC en modo estricto (p=reject)" -Evidence $dmarc `
    -BusinessImpact "Máxima protección anti-suplantación: los correos falsificados se rechazan automáticamente." `
    -Recommendation "Mantener monitoreo periódico de reportes RUA."
} elseif ($dmarc -match 'p=quarantine') {
  Add-Check -Category "Correo Corporativo" -Name "Política DMARC" -Status "OK" -Points 20 -MaxPoints 25 `
    -Summary "DMARC en cuarentena (p=quarantine)" -Evidence $dmarc `
    -BusinessImpact "Buena protección: los correos no autenticados se envían a Spam." `
    -Recommendation "Tras validar reportes durante 2-4 semanas, subir a 'p=reject'."
} else {
  Add-Check -Category "Correo Corporativo" -Name "Política DMARC" -Status "WARN" -Points 10 -MaxPoints 25 `
    -Summary "DMARC en modo solo monitoreo (p=none)" -Evidence $dmarc `
    -BusinessImpact "Actualmente NO bloquea ni envía a spam correos falsos; solo observa." `
    -Recommendation "Migrar progresivamente de 'p=none' a 'p=quarantine' y después 'p=reject'."
}

# ----------------------------------------------------------------------------
# 4. DKIM (SELECTORES COMUNES)
# ----------------------------------------------------------------------------
$selectors = @("google", "selector1", "selector2", "default", "k1", "mail", "dkim", "s1")
$dkimFound = @()
foreach ($sel in $selectors) {
  $res = Resolve-DnsName -Name "$sel._domainkey.$Domain" -Type TXT -ErrorAction SilentlyContinue | Where-Object { $_.QueryType -eq 'TXT' -or $_.QueryType -eq 'CNAME' }
  if ($res) { $dkimFound += $sel }
}

if ($dkimFound.Count -gt 0) {
  Add-Check -Category "Correo Corporativo" -Name "Firma DKIM" -Status "OK" -Points 10 -MaxPoints 10 `
    -Summary "DKIM detectado (selector: $($dkimFound -join ', '))" -Evidence ($dkimFound -join ', ') `
    -BusinessImpact "Los correos salientes llevan firma criptográfica que valida autenticidad e integridad." `
    -Recommendation "Rotar llaves DKIM periódicamente y usar llaves de 2048 bits."
} else {
  Add-Check -Category "Correo Corporativo" -Name "Firma DKIM" -Status "WARN" -Points 3 -MaxPoints 10 `
    -Summary "No se detectaron selectores DKIM comunes" -Evidence "Revisados: $($selectors -join ', ')" `
    -BusinessImpact "Sin firma DKIM es más fácil que correos legítimos caigan en Spam y debilita DMARC." `
    -Recommendation "Verificar en el panel de $provider que la firma DKIM esté activada."
}

# ----------------------------------------------------------------------------
# 5. CERTIFICADO TLS / SSL
# ----------------------------------------------------------------------------
$sslOk = $false
$sslEvidence = ""
$daysLeft = -1
try {
  $tcp = New-Object System.Net.Sockets.TcpClient
  $iar = $tcp.BeginConnect($Domain, 443, $null, $null)
  if ($iar.AsyncWaitHandle.WaitOne(5000, $false)) {
    $tcp.EndConnect($iar)
    $sslStream = New-Object System.Net.Security.SslStream($tcp.GetStream(), $false, ({ $true }))
    $sslStream.AuthenticateAsClient($Domain)
    $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($sslStream.RemoteCertificate)
    $daysLeft = [math]::Floor(($cert.NotAfter - (Get-Date)).TotalDays)
    $sslEvidence = "Emisor: $($cert.Issuer) | Vence: $($cert.NotAfter.ToString('yyyy-MM-dd')) ($daysLeft días)"
    $sslOk = $true
    $sslStream.Close()
  }
  $tcp.Close()
} catch {
  $sslEvidence = "No se pudo establecer conexión HTTPS en puerto 443 ($($_.Exception.Message))"
}

if ($sslOk -and $daysLeft -ge 20) {
  Add-Check -Category "Web y Cifrado" -Name "Certificado SSL/TLS" -Status "OK" -Points 15 -MaxPoints 15 `
    -Summary "Certificado válido ($daysLeft días restantes)" -Evidence $sslEvidence `
    -BusinessImpact "El tráfico web viaja cifrado y genera confianza en clientes." `
    -Recommendation "Mantener renovación automática activa."
} elseif ($sslOk -and $daysLeft -ge 0) {
  Add-Check -Category "Web y Cifrado" -Name "Certificado SSL/TLS" -Status "WARN" -Points 8 -MaxPoints 15 `
    -Summary "Certificado próximo a vencer ($daysLeft días)" -Evidence $sslEvidence `
    -BusinessImpact "Si expira, los navegadores mostrarán una alerta roja bloqueando el sitio." `
    -Recommendation "Renovar de inmediato y habilitar auto-renovación."
} else {
  Add-Check -Category "Web y Cifrado" -Name "Certificado SSL/TLS" -Status "FAIL" -Points 0 -MaxPoints 15 `
    -Summary "Sin HTTPS válido en el dominio raíz" -Evidence $sslEvidence `
    -BusinessImpact "Datos y formularios pueden viajar sin cifrado; navegadores marcan el sitio como 'No seguro'." `
    -Recommendation "Instalar certificado SSL/TLS gratuito (Let's Encrypt / Cloudflare) y forzar redirección HTTPS."
}

# ----------------------------------------------------------------------------
# 6. CABECERAS HTTP DE SEGURIDAD
# ----------------------------------------------------------------------------
$headers = $null
try {
  $resp = Invoke-WebRequest -Uri "https://$Domain" -Method Head -TimeoutSec 8 -UseBasicParsing -MaximumRedirection 5 -ErrorAction Stop
  $headers = $resp.Headers
} catch {
  try {
    $resp = Invoke-WebRequest -Uri "https://$Domain" -Method Get -TimeoutSec 8 -UseBasicParsing -MaximumRedirection 5 -ErrorAction Stop
    $headers = $resp.Headers
  } catch {}
}

$secHeaders = @(
  @{ Key = "Strict-Transport-Security"; Label = "HSTS (Forzar HTTPS)"; Pts = 5 },
  @{ Key = "Content-Security-Policy"; Label = "CSP (Anti-inyección XSS)"; Pts = 5 },
  @{ Key = "X-Frame-Options"; Label = "Anti-Clickjacking (X-Frame-Options)"; Pts = 5 },
  @{ Key = "X-Content-Type-Options"; Label = "X-Content-Type-Options (nosniff)"; Pts = 5 },
  @{ Key = "Referrer-Policy"; Label = "Referrer-Policy"; Pts = 5 }
)

if ($headers) {
  $present = @()
  $missing = @()
  $ptsHdr = 0
  foreach ($sh in $secHeaders) {
    if ($headers[$sh.Key]) {
      $present += $sh.Key
      $ptsHdr += $sh.Pts
    } else {
      $missing += $sh.Key
    }
  }
  $hdrStatus = if ($ptsHdr -ge 20) { "OK" } elseif ($ptsHdr -ge 10) { "WARN" } else { "FAIL" }
  Add-Check -Category "Web y Cifrado" -Name "Cabeceras HTTP de Seguridad" -Status $hdrStatus -Points $ptsHdr -MaxPoints 25 `
    -Summary "$($present.Count) de 5 cabeceras presentes" `
    -Evidence ("Presentes: " + ($(if ($present.Count) { $present -join ', ' } else { 'Ninguna' })) + " | Faltantes: " + ($(if ($missing.Count) { $missing -join ', ' } else { 'Ninguna' }))) `
    -BusinessImpact "Sin cabeceras de seguridad, el sitio es más vulnerable a secuestro de sesión, clickjacking e inyección de scripts." `
    -Recommendation "Agregar las cabeceras faltantes en el servidor web, CDN o Cloudflare."
} else {
  Add-Check -Category "Web y Cifrado" -Name "Cabeceras HTTP de Seguridad" -Status "WARN" -Points 0 -MaxPoints 25 `
    -Summary "No fue posible consultar cabeceras HTTPS" -Evidence "Sin respuesta HTTP/HTTPS" `
    -BusinessImpact "No se pudo evaluar la protección del sitio web corporativo." `
    -Recommendation "Verificar si el sitio web responde bajo www.$Domain o si está protegido por WAF."
}

# ----------------------------------------------------------------------------
# PUNTAJE TOTAL Y GENERACIÓN DE REPORTE HTML EJECUTIVO
# ----------------------------------------------------------------------------
$totalPts = ($checks | Measure-Object -Property Points -Sum).Sum
$maxPts   = ($checks | Measure-Object -Property MaxPoints -Sum).Sum
$score    = [math]::Round(($totalPts / [math]::Max(1, $maxPts)) * 100)

$gradeLabel = if ($score -ge 80) { "BUENA POSTURA" } elseif ($score -ge 50) { "RIESGO MODERADO" } else { "RIESGO CRÍTICO" }
$gradeColor = if ($score -ge 80) { "#15803D" } elseif ($score -ge 50) { "#B45309" } else { "#DC2626" }
$fechaReporte = (Get-Date).ToString("yyyy-MM-dd HH:mm")

function HtmlEsc($s) {
  return [System.Net.WebUtility]::HtmlEncode([string]$s)
}

$rowsHtml = ($checks | ForEach-Object {
  $badgeBg = switch ($_.Status) { "OK" { "#DCFCE7;color:#166534" } "WARN" { "#FEF3C7;color:#92400E" } default { "#FEE2E2;color:#B91C1C" } }
  $badgeTxt = switch ($_.Status) { "OK" { "APROBADO" } "WARN" { "ATENCIÓN" } default { "CRÍTICO" } }
  @"
  <div class="check-card">
    <div class="check-top">
      <div>
        <div class="check-cat">$(HtmlEsc $_.Category)</div>
        <div class="check-name">$(HtmlEsc $_.Name)</div>
      </div>
      <span class="badge" style="background:$badgeBg;">$badgeTxt ($($_.Points)/$($_.MaxPoints))</span>
    </div>
    <p class="check-summary"><strong>Resultado:</strong> $(HtmlEsc $_.Summary)</p>
    <p class="check-impact"><strong>Impacto de negocio:</strong> $(HtmlEsc $_.BusinessImpact)</p>
    <p class="check-rec"><strong>Acción recomendada:</strong> $(HtmlEsc $_.Recommendation)</p>
    <div class="check-ev">Evidencia técnica: $(HtmlEsc $_.Evidence)</div>
  </div>
"@
}) -join "`n"

$html = @"
<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="UTF-8">
  <title>Diagnóstico de Seguridad — $(HtmlEsc $Domain)</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Arial, sans-serif; background:#F8FAFC; color:#0F172A; margin:0; padding:24px; }
    .wrap { max-width:900px; margin:0 auto; }
    .hero { background:#0F172A; color:#fff; border-radius:18px; padding:28px; display:flex; justify-content:space-between; align-items:center; gap:20px; flex-wrap:wrap; }
    .score-box { background:#fff; color:$gradeColor; border-radius:16px; padding:16px 24px; text-align:center; min-width:170px; }
    .score-num { font-size:44px; font-weight:900; line-height:1; }
    .score-lbl { font-size:13px; font-weight:800; margin-top:6px; }
    .check-card { background:#fff; border:1px solid #E2E8F0; border-radius:14px; padding:18px; margin-top:14px; }
    .check-top { display:flex; justify-content:space-between; align-items:flex-start; gap:12px; flex-wrap:wrap; }
    .check-cat { font-size:12px; font-weight:700; color:#64748B; text-transform:uppercase; }
    .check-name { font-size:19px; font-weight:800; }
    .badge { padding:5px 12px; border-radius:999px; font-size:12px; font-weight:800; }
    .check-summary, .check-impact, .check-rec { margin:8px 0; font-size:15px; line-height:1.45; }
    .check-ev { margin-top:10px; background:#F1F5F9; padding:8px 12px; border-radius:8px; font-family:Consolas, monospace; font-size:12.5px; color:#334155; word-break:break-all; }
    .footer { margin-top:24px; text-align:center; font-size:13px; color:#64748B; }
    @media print { body { background:#fff; padding:0; } }
  </style>
</head>
<body>
  <div class="wrap">
    <div class="hero">
      <div>
        <div style="font-size:13px; opacity:0.8; text-transform:uppercase; letter-spacing:1px;">Diagnóstico Express de Seguridad Externa</div>
        <h1 style="margin:6px 0; font-size:30px;">$(HtmlEsc $Domain)</h1>
        <div style="font-size:14px; opacity:0.9;">Fecha: $fechaReporte • $(HtmlEsc $ConsultantName)</div>
      </div>
      <div class="score-box">
        <div class="score-num">$score/100</div>
        <div class="score-lbl">$gradeLabel</div>
      </div>
    </div>
    $rowsHtml
    <div class="footer">
      Evaluación pasiva de registros públicos DNS/TLS/HTTP. No intrusiva. Generado con PyME Security QuickCheck.
    </div>
  </div>
</body>
</html>
"@

$safeName = $Domain -replace '[^a-z0-9.-]', '_'
$htmlPath = Join-Path $OutputDir "reporte-$safeName.html"
$jsonPath = Join-Path $OutputDir "reporte-$safeName.json"

$html | Set-Content -Path $htmlPath -Encoding UTF8
[PSCustomObject]@{
  domain     = $Domain
  date       = $fechaReporte
  score      = $score
  grade      = $gradeLabel
  consultant = $ConsultantName
  checks     = $checks
} | ConvertTo-Json -Depth 5 | Set-Content -Path $jsonPath -Encoding UTF8

Write-Host "`n------------------------------------------------------------" -ForegroundColor Cyan
Write-Host "  PUNTAJE FINAL: $score / 100 ($gradeLabel)" -ForegroundColor White
Write-Host "  Reporte HTML:  $htmlPath" -ForegroundColor Green
Write-Host "  Respaldo JSON: $jsonPath" -ForegroundColor Green
Write-Host "------------------------------------------------------------`n" -ForegroundColor Cyan

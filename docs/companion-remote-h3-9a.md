# H3.9a — entrada remota experimental Core con mTLS E2E

[BRAIN #65](https://github.com/Montara-Projects/MONTARA-BRAIN/issues/65), WORK-005-PRE, ADR #415. Base main 0ceb9b3f6ecf71ca3f2f8c85a9c3d3804a117ad0. Sólo laboratorio aislado. No endpoint público, despliegue, cambio H2 ni PKI productiva.

## Composición y autoridad

El factory histórico `create_channel_server(core,certfile,keyfile,cafile,port=0,authority=...)` conserva loopback, sincronía, Host literal y contrato previo. Nueva entrada explícita:

```python
from montara_core.bootstrap.channel import create_remote_channel_server, RemoteLimits
server = create_remote_channel_server(core, certfile, keyfile, cafile,
    service_name="companion.montara.test", service_port=443,
    bind_host="127.0.0.1", port=0, limits=RemoteLimits())
# server.server_address, serve_forever(), shutdown(), server_close(), snapshot()
```

Core debe ser lifecycle+pairing opt-in aislado, schema9, sin pilot. TLS >=1.2, CERT_REQUIRED; certificado servidor debe incluir DNS SAN exacto del nombre, SNI exacto, sin confianza por CN ni wildcard; clave de Core sólo en Core, CA laboratorio privada. El cliente debe verificar CA, nombre y SAN exactos (no confiar en header ni instalar CA global). El nombre lógico y puerto HTTPS no son el endpoint físico: directo y relay TCP opaco pueden cambiar IP/puerto de dial sin cambiar service_name/port/CA/cert/vínculo. Nombre DNS ASCII minúscula canónica con >=2 labels; sin IP, wildcard, punto final, URI, usuario/contraseña ni puerto embebido. Host único name o name:443 si service_port=443; en otro puerto sólo name:port decimal canónico. Bind 127.0.0.1 por defecto; RFC1918 numérico explícito sólo en red aislada controlada por harness, no DNS ni wildcard, no 443 real por defecto. El bind privado no acredita aislamiento de red por sí mismo.

El relay no termina TLS ni presenta identidad; sólo transporta bytes. TLS socket Core deriva fingerprint SHA256 DER y conserva el flujo existente: pairing, OIDC/N1, owner/project/device, assignment/ref/generation, nonce, grant, receipt. No cambiar scope, envelope, schema, pines, medios o política de stop. No certificados, tokens, cookies, actor o rutas en cabeceras; no redirección ni fallback HTTP. Nueva entrada acepta sólo cabeceras Host, Content-Type, Content-Length, Accept, Accept-Encoding, Connection; Host ajeno/ambiguo 403, sintaxis/normalización ambigua 400, método/path ajeno 405/404, header block >8KiB 431, request line <=2048 tras parser stdlib, JSON de 1..65536 bytes, respuesta <=65536, no chunked ni pipelining, una petición por conexión; errores saneados. Ningún efecto de dominio antes de verificar mTLS y admisión.

## Admisión y límites iniciales

RemoteLimits: max_connections=16, handshake_timeout=2s, request_timeout=10s absoluto desde inicio del worker (incluye handshake/lectura/escritura), accept_rate=32/s, accept_burst=32, peer_rate=4/s, peer_burst=12, max_peers=1024, peer_idle_seconds=60s, max_dispatch=1. Valores de ingeniería configurables con guardas, no SLA. Concurrencia acotada antes de TLS: cierre TCP si cap/tasa global agotados; negociación no bloquea el accept loop. Rate/cupo posterior por huella del certificado TLS CA-validado, incluso no enrolado; respuesta 429 admission_limit antes de despacho/nonce si agotado. Ledger de admisión sólo memoria acotada; expulsa buckets inactivos que ya se habrían rellenado, no es autoridad ni historial de replay. Se reinicia al reiniciar listener; registro/nonce/grant/receipt persistentes intactos. Sin cuota IP detrás de relay (no confiar en X-Forwarded-For); protección de volumen WAN, equidad multi-tenant, certificados de invitación y admisión en red siguen pendientes.

No cola de despacho; 503 admission_busy si semáforo lleno o deadline vencido antes de comenzar. Cliente interpreta 429/503/cierre como indisponibilidad transitoria, no extiende lease/grant ni reintenta commit automáticamente. Deadline absoluto cierra socket aun con slow trickle; NO cancela o revierte una transacción ya admitida. SQLite conserva timeout de conexión y autoridad transaccional; si respuesta perdida, status/receipt existentes. No prometer que el deadline detiene toda ejecución de dominio, ni que throughput sea suficiente para WAN. Cierre server_close espera workers, no deja hilos de petición en background.

`snapshot()` sólo contadores agregados: accepted, pre_tls_rejected, active, peak_active, tls_attempts, tls_successes, tls_failures, peer_rejected, dispatch_started, dispatch_busy, dispatch_finished, dispatch_seconds, deadline_expired, tracked_peers. dispatch_seconds incluye trabajo de aplicación/SQLite, no mide espera de escritura aislada; Efrain mide ésta mediante hook de harness autorizado si necesario. Sin log de IP, huellas, ruta, request, token o traceback sensible.

## Evidencia y límites del incremento

Gate propio metadata-only: mTLS real con OIDC/N1 sintético y dos vínculos, servicio DNS/SAN/Host 443 y 8443, cliente privado congelado y recibo idéntico, aislamiento/revocación, negativos CA/cert/SNI/Host/header/longitud, concurrencia pre-TLS, slow trickle autenticado, cupos por certificado, despacho ocupado sin consumir nonce, recuperación. No AV ni repetición de matrices. Relay, perfil de cliente Compi, medición de carga y latencia conjunto se ejecutan una sola vez sobre candidato pinneado por Alfred/QA. El laboratorio no acredita DNS/WAN, CA comercial, DDoS, SLO ni custodia de claves. H3.9b emitirá/rotará certificados mediante invitación/CSR/consentimiento, sin implementar PKI antes del gate. No modificación piloto H2 ni proveedores.

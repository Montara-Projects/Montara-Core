# H3.3 — canal Core–Companion autenticado (Linux aislado)

BRAIN #43, ADR #415. Protocolo lógico H3.1/H3.2 conservado. No elección de PKI, topología, UI de pairing ni despliegue productivo. Sólo laboratorio local; no servicio público ni acceso al piloto.

## Composición y enrolamiento

`build_core(config, enable_companion=True, enable_channel=True)` requiere DB aislada y ausencia de pilot/OIDC. Schema5 normal, schema6 in-process intactos; schema7 añade registro de dispositivos, credenciales, asignaciones y nonces en el mismo SQLite. Migración aditiva explícita; no abrir schema7 sin opt-in ni migrar DB viva. No adoptar entregas H3.2 ya creadas sin un contrato de migración. Los métodos in-process de grants/commit/read de H3.2 quedan bloqueados en schema7 sin peer autenticado.

Operador de fixture **de confianza**, fuera del HTTP: provisiona cuenta/proyecto y catálogo mediante servicios existentes; verifica huella SHA256 del certificado DER, obtiene consentimiento explícito de propietario y asigna un dispositivo UUID4 a proyecto/owner/origin/env exactos. `core.channel.enroll(actor,project,device_id,origin,environment,certificate_sha256,expires_at,consent=True)` (expiry Unix entero, hasta 30 días). Certificado y clave los crea el laboratorio; nunca envía la clave al Core. El operador representa autorización humana, no OIDC ni UI de pairing real. `rotate(actor,device_id,certificate_sha256,expires_at,consent=True)` conserva device ID, retira certificado y grants anteriores, impide reutilizar huellas retiradas; `revoke(actor,device_id)` terminal. El propietario puede renovar lectura después de rotación con nueva credencial activa. Crear Job y claim con core.companion como H3.2; `core.channel.assign(actor,ref,device_id,request_id)` fija una entrega del intento vigente al dispositivo, idempotente exacta, no reasigna intento ni permite al dispositivo elegirlo. Retry usa nueva generación/asignación, no modifica snapshot.

`from montara_core.bootstrap.channel import create_channel_server`; `server=create_channel_server(core,certfile,keyfile,cafile,port=0)`, `server.server_port`, `serve_forever()`, `shutdown()`, `server_close()`. Bind fijo 127.0.0.1, TLS >=1.2, CERT_REQUIRED, CA laboratorio, huella cert cliente de socket verificado. El cliente debe usar SSLContext de verificación servidor con CA, check_hostname=True, CERT_REQUIRED y cert/key propio; conexión a 127.0.0.1 con SAN IP exacta. No desactivar verificación, no redirect ni proxy de identidad. Origin de alcance lógico es el origen registrado del editor, no header HTTP ni autenticación. Host obligatorio exactamente 127.0.0.1:port; Origin/Cookie/Authorization/Referer/Forwarded/Transfer-Encoding/Expect/Sec-Fetch-Site prohibidos, no CORS ni browser. Sólo POST JSON, Content-Type application/json exacto, Content-Length único 1..65536, respuesta JSON acotada, cierre por petición, sin logs de secretos. No paths ni medios, no endpoints de actor, now, claim, cancel o enrolamiento remoto.

## Mensajes

POST /companion/v1/{operación}. Todos llevan nonce UUID4 nuevo por petición; el nonce consumido no se reutiliza incluso si hay error de negocio o pérdida de ACK. Persistencia por huella, máximo 4096/credencial, fail closed y rotación explícita al agotar. No se promete exactly-once físico. TLS protege el canal; replay de mensaje lógico se rechaza incluso con mismo certificado. Retry usa nonce nuevo y misma entrega/manifest; nunca rerender automático. Reloj Core Unix, grant 120s. No acepta reloj del cliente.

| Operación | Campos además de nonce | Respuesta 200 |
|---|---|---|
| hello | protocol_min, protocol_max, capabilities | protocol, capabilities, scope |
| issue-execution | protocol, capabilities, ref, request_id | grant, envelope |
| authorize-execution | protocol, capabilities, ref, grant, envelope_sha256 | envelope |
| commit | protocol, capabilities, ref, grant, envelope_sha256, candidate_manifest, location_id | receipt |
| issue-receipt | protocol, capabilities, ref, request_id | grant |
| read-receipt | protocol, capabilities, ref, grant | receipt |

ref = {job_id,id,generation,task_id}, UUID4 exactos, generation entero. protocol=1; capabilities array acotado de tokens, opcionales desconocidos ignorados. Export exige export.stage-engineering-v0 + relink.sha256.v1; receipt exige receipt.v1 sin export. hello negocia intersección; cada operación revalida versión/capacidades sin sesión de negociación adicional. Envelope/receipt y digest idénticos a H3.2. Scope derivado {owner,device,project,origin,environment}. No claims cliente. Manifest schema2 exacto, candidate bytes no enviados; Core valida metadata y autorización, no verifica calidad física remota. Revalidación credencial/asignación/owner y binding exacto dentro de la transacción H3.2 antes de efectos; el reloj del grant se toma tras adquirir la transacción, no al recibir HTTP; rotación/revoca se serializa con commit, no sólo preflight HTTP. Grant copiado no basta con otro certificado. Error JSON {error:...}: 400 invalid_request, 403 transport_denied/authority_denied, 409 replay/transition_denied/storage_rejected, 404 not_found, 405 method_denied, 413 body_limit. TLS falla antes de HTTP si CA/cert/hostname inválidos. No detalle sensible.

## Evidencia y límites

Pruebas de red HTTPS con procesos separados, CA/certs sintéticos, dos owners/dispositivos y otro mismo owner; replay, expiración, revocación, rotación, campos prohibidos, credencial copiada, negociación y recibo recuperado tras restart. Sin Engine en tests de Archi; gate AV integrado único de Compi, no repetir si no aporta evidencia. No certificar seguridad productiva: enrolamiento nativo con OIDC/consentimiento real, custodia de claves OS, PKI/renovación y revocación CA productiva, rate/DoS externo, despliegue, cuotas, stop físico, journal/crash y Win/Mac siguen pendientes. TLS autentica peer y protege metadata, no demuestra integridad de un cliente comprometido ni calidad de MP4. No transferir originales/MP4.

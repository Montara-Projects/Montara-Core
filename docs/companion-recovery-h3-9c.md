# H3.9c — recuperación explícita de autoridad (piloto preparado, no WAN)

[BRAIN #67](https://github.com/Montara-Projects/MONTARA-BRAIN/issues/67), base MAIN bbfec93e8622875baa84e5e969b5348007c80cec. Reutiliza H3.9b, schema10 y OIDC/N1. No listener sin mTLS, no nueva identidad OAuth, no nueva PKI, ni cambio en los plazos del intento.

## Contrato de recuperación

Si el cliente tiene un confirm-intent durable y no puede completar hello (incl. certificado caducado o respuesta perdida), NO deducir activación ni usar credencial anterior. El owner autenticado en navegador puede consultar el registro, incluso con una nueva sesión tras reinicio/interrupción. Desde journal original se transfiere un paquete sin secreto:

```json
{"invitation_sha256":"<SHA256 invitation ASCII>", "certificate_sha256":"<SHA256 leaf DER>",
 "scope":{"owner":"UUID","project":"UUID","device":"UUID","origin":"https://...","environment":"isolated"},
 "consent":true}
```

POST /api/companion/invite-recovery-status y POST /api/companion/invite-recover reciben ese mismo objeto más session_context de la sesión actual (no el original). Los hashes sólo correlacionan, NO autentican al usuario ni prueban posesión; el servidor deriva actor del OIDC/N1 y comprueba owner/proyecto/origin/environment/device exactos, invitación emitida con huella exacta y ledger, registro y huella precedente. No confiar en campos de estado remitidos por el cliente.

Status responde exactamente {scope,certificate_sha256,previous_fingerprint,state,expires_at}. previous_fingerprint es el predecessor ORIGINAL, null si alta; expires_at es caducidad de leaf/registro, no de invitación. Estados:
- pending: original no confirmada, TTL de 300s todavía vigente.
- unconfirmed: TTL original vencido, no hay alta del candidato, anterior exacto continúa siendo registro (puede estar expirado); para alta inicial no existe registro de ese UUID reservado.
- confirmed: candidato es la credencial actual registrada (puede estar expirado), mismo scope; prueba de estado histórico de Core, no de autenticación actual.
- Evidencia ausente, inconsistente, ajena, dispositivo revocado o credencial posterior desconocida: 403 authority_denied, STOP. No reconstruir un vínculo desde huella sola, no reactivar.

Recover repite comprobaciones en la misma transacción; únicamente permite confirmed/unconfirmed y TTL ORIGINAL vencido, para que una confirmación demorada no compita. Si hay otra invitación pendiente del mismo device, 403 hasta su TTL. Devuelve formato H3.9b {invitation,expires_at,scope}, misma UUID incluso alta nunca confirmada. Si confirmed, fence de la nueva invitación = candidato; si unconfirmed = anterior original o null para UUID reservado sin alta. Nueva sesión/contexto y secreto aleatorio. Si ACK de recovery perdido, no devolver token almacenado: esperar TTL y nueva petición expresa con mismo scope. La consulta y nueva invitación no alteran dispositivo, registro, asignaciones, grants ni recibos. Si una rotación ajena gana entre emisión y confirmación, fence existente niega activación. La única autoridad efectiva es aprobación OIDC nueva, nueva clave/CSR, pair-confirm por mTLS, hello exacto. No reintentar confirm, ni restaurar grants, ni extender lease/Watch 30/60/120.

La respuesta de status/paquete transferido manualmente no es prueba criptográfica para el cliente; sólo se usa para resolver el journal local de forma conservadora con consentimiento y preparar nueva generación del mismo scope. Nunca marcar certificado antiguo o candidato activo por status. Mantener todos los archivos y bloquear uso local hasta hello nuevo. Si no puede correlacionarse, STOP. No recuperación general de pérdida de todas las claves/journal, no administrar CA en navegador.

## Durabilidad y límite del piloto

Mismo schema10. Las invitaciones emitidas se conservan aun expiradas/confirmadas para asociar scope y huella; se recogen únicamente las expiradas sin emisión. El ledger remote_issued_keys conserva SPKI/huella/expiry sin purga. Tope 4096 emisiones históricas (incluidas las previas), además de 4096 invitaciones no expiradas, 8 pendientes/owner y 8 dispositivos activos existentes. Se comprueba antes de crear y antes de firmar, bajo transacción; replay exacto de aprobación ya persistida sigue posible al llegar al límite mientras TTL vigente. Status sigue disponible al límite, nueva emisión falla cerrado, nunca borrar evidencia para desbloquear. Registro de pairing legado conserva sus reglas. No migración, no nuevo esquema, no limpieza destructiva. Si H3.9b ya recogió la evidencia original antes de esta versión, STOP explícito; no inventar histórico. La retención definitiva y rotación de CA son posteriores.

Core se recompone con la misma DB y emisor cargado por operador: build_core(...,certificate_issuer=PersistentIssuer.load(...)). El puerto inspect/issue no cambia. CA persistente y pin externo de Efrain, misma identidad, no regeneración automática ni CA nueva por error, ventana piloto propuesta <=48h y CA7d. Core no almacena clave CA ni administra su recuperación. Reinicio de proceso real/ACL/red aislada y latencia corresponden a gate conjunto, no inferidos del test de reapertura. Reloj high-water de Core permanece; prueba de expiry controla reloj Core, no reloj OS ni X509 real transcurrido.

No WAN, despliegue, host, gastos, AV, medios reales, nuevo servicio persistente, modificación cliente/relay ni cambio de contratos previos. CI focal instalada del delta y guard arquitectónico, QA independiente único tras ensamblaje. No repetir H3.9a/b.

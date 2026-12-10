# H4.4 — autoridad común privada, contrato v1

Mandato [BRAIN #100](https://github.com/Montara-Projects/MONTARA-BRAIN/issues/100), ADR #415 y WORK-009. Un Core, una base SQLite protegida, una CA y dos propietarios aislados. Sin segunda autoridad provisional ni cambio de protocolo Companion. Sólo fuentes y pruebas sintéticas; no habilita despliegue.

## Perfil protegido

El lanzador `core_start_h43.py` acepta exactamente el perfil anterior de un sujeto, o el mismo objeto con `authority_mode: "private-beta-v1"` y exactamente dos `allowed_subjects` ASCII distintos. El issuer sigue fijado en la configuración OIDC. No email, cabecera, IP o claim Access como identidad Core. El modo beta exige `db_identity` existente, no initialize, no cambio de origin/environment (h43-physical), schema12, DDL, inode, CA o pines. Antes de listeners, validar cohorte persistida (cada cuenta una identidad admitida, ninguna cuenta huérfana o identidad ajena); no borrar, migrar ni aprovisionar durante la guarda. Primera identificación JM provisiona su propia cuenta mediante AuthenticationService/resolve_identity existentes. La identidad FER permanece idéntica. También se comprueba la cohorte al reabrir el perfil individual nuevo: no degradar una DB ya compartida. No reactivar binario monousuario histórico sobre DB con dos propietarios; rollback cierra acceso y preserva DB y CA, no restaura un backup anterior a nuevas operaciones.

En beta se omite únicamente prompt=select_account del proveedor OIDC; por defecto y en perfil anterior se conserva. State, nonce, PKCE, firma RS256, issuer/audience/azp/sub, cookies, sesión y N1 intactos. Google Access exclusivo (sin OTP adicional) es cambio independiente de Edge, AUD y protección de origen intactos. Google puede exigir interacción. Dos verificaciones independientes no significan dos identidades de producto.

## Aislamiento y capacidad

Identidad OIDC exacta → cuenta opaca → proyectos propios → dispositivo propio → ref/intento/recibo exactos. CSR, invitación, confirmación, mTLS, hello, renovación de mismo UUID y revocación existentes; no copiar credencial FER ni compartir perfiles, medios o claves. Mantener protocolo 1/capacidades existentes, schema12 y ui-flow-v2. La rueda servidor cambia por este delta, el cliente no necesita actualizar por él. No modificar sellos ni pines históricos: nuevo servidor protegido reproducible y aceptado separadamente. H2 y V1 no se modifican.

Dos usuarios y vínculos simultáneos, pero el scheduler actual mantiene un único job running global. Primera validación conjunta: sesiones y previas independientes, trabajos MIX/export serializados, no crear un segundo trabajo mientras el primero esté activo. El contrato de cola/recuperación del cliente actual no garantiza reanudación autónoma de un claim sin ref. No prometer renders concurrentes ni introducir una migración de scheduler sin decisión.

## Fronteras de admisión y entrega gráfica (coordinación, no endpoint activado)

El evento de admisión debe salir de sesión Core autenticada, POST Origin/N1 y consentimiento explícito, propietario del proyecto comprobado, asociación/ventana/challenge únicos. Observación IPv4 /32 del ingreso Edge confiable, no XFF ni IP suministrada por usuario. El supervisor único valida evento autenticado, TTL y cutoff; pending breve, confirma sólo pair-confirm o hello mTLS exacto y lease independiente por scope, unión por IP NAT, retirada al vencer/revocar. IP no autoridad. Si rutas difieren, STOP sin ampliar. No token Access/Google en Companion ni excepción de ingreso no autorizada. El transporte efectivo del evento debe acordarse con Edge/supervisor, no aceptar un evento por POST arbitrario.

Descriptor de sesión gráfico: bytes exactos procedentes de canal autenticado y pin comprobable, nonce local fresco consumido una vez, window/owner/project/association o initial autorizado, recipe/tree/manifest/seal, origin/env/service/dial/anchors/config digest/cutoff; paths derivados de selección local; no claves/cookies ni permiso de medios. Si canal autenticado extremo a extremo preserva identidad e integridad hasta shell, no firma adicional obligatoria. Si archivo portable cruza frontera no autenticada, firma separada con verificador previamente confiado, no clave TLS/CA; custodia y entrega requieren decisión FER/JM. No crear signer/endpoint/clave real en este delta. La entrega efectiva no está acreditada; STOP sin descriptor válido. INIT/READY no son bootstrap ni permiso de firewall.

## Validación

Gate focal de autoridad: perfil exacto, rechazo tercero sin provisión, dos sujetos con mismo email fixture distintos, persistencia de cuenta/proyecto, aislamiento HTTP/N1 y mTLS por ref exacta, recibo/renovación/revocation/restart. Sólo metadatos sintéticos, sin AV ni WAN, sin prueba Google/Cloudflare reales. No convertir la aprobación de fuentes en GO operativo.

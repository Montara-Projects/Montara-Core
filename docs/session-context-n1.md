# N1 — Contexto de sesión HTTP

BRAIN #37, WORK-002 N1. Cada sesión Core recibe un contexto aleatorio independiente de su cookie HttpOnly. /api/me devuelve cuenta y contexto; las respuestas autenticadas incluyen X-Montara-Session-Context de la misma sesión que autorizó la operación. El edge existente conserva cabeceras de respuesta; no cambia su contrato de entrada.

Todo POST autenticado, incluso logout, requiere session_context en JSON. La comprobación central precede al despacho, a los límites por actor y a cualquier mutación de dominio/FS. 401 cookie inválida/expirada u Origin inválido; 409 session_changed contexto ausente, inválido u obsoleto; no sustituye autorización owner ni idempotencia. El servidor HTTP actual procesa solicitudes en serie; no se introduce servidor concurrente. No se cambia OIDC, SQLite, worker ni infraestructura. No autorizar por el contexto sin cookie.

La UI descarta respuestas de otro contexto y revalida /api/me antes de mostrar datos, invalida selección, nombre, resumen y clave idempotente tras cambio, y no reenvía acciones. Foco, pageshow y visibilitychange son ayudas, no controles de autoridad. Descargar sigue requiriendo owner efectivo; no se modifica el contrato MP4.

Pruebas: regresión instalada HTTP (incluye todos los POST, expiración, rotación, owner y descarga); prueba Chromium de dos pestañas con IdP/TLS sintético y sin Engine. El gate audiovisual existente se conserva. PR21 queda separada; al combinar ambas revisar POST fixture y sus tests con el contexto obligatorio, antes de FS. No despliegue ni merge autorizados.

— Archi-002

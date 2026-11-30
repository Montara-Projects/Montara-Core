# WORK-004 — desenlace local de timeout del renderer

BRAIN [#57](https://github.com/Montara-Projects/MONTARA-BRAIN/issues/57) y [#58](https://github.com/Montara-Projects/MONTARA-BRAIN/issues/58). Base 8099e4aa. Sin cambio de protocolo, grants, scheduler, Core, PKI ni presupuesto de 180 s.

| Desenlace | Journal/acción existente |
|---|---|
| Sin inicio acreditado | .pre-engine sin .engine-started; resolución previa existente |
| Árbol drenado | EngineStopped: .stopped engine-drained; EngineTimeoutDrained: .stopped engine-timeout-drained |
| Árbol incierto o fallo genérico sin prueba | Sin .stopped, sin reejecución, reserva retenida aunque Core resuelva |
| Candidato verificado | .verified e intent; revalidar autoridad antes de commit, no reejecutar |
| Recibo confirmado | Publicación local exclusiva/idempotente y liberación existente |

EngineTimeoutDrained es subtipo de EngineStopped, sólo para renderer supervisado con drenaje acreditado; no inferir por texto, timeout de probe o TimeoutExpired genérico. El journal conserva causa fija, nunca argv, rutas ni excepción. En reinicio se exige ref/request_id exactos y estado terminal failed/cancelled/interrupted/superseded antes de reconciliar el stop y limpiar el workspace exclusivo; no commit/receipt tardío. Si no hay confirmación de drenaje, incluso con Core terminal no se limpia ni se admite B. El retiro local consentido de QA-H36-01 conserva bytes, no equivale a resolución Core ni autorización de B por Core; .parked sigue irreversible. No forzar downgrade a lector anterior que no reconozca esta causa; cliente de canal anterior y contrato wire intactos, consumidor nuevo con Engine anterior conserva EngineStopped. No nuevo render ni garantía frente a pérdida eléctrica o supervisor hostil.

La prueba unitaria sustituye únicamente la clase de excepción para comprobar consumidor con Engine anterior. La prueba conjunta usa el helper real de Eugenia, un hijo barato, dos vínculos y Core OIDC/mTLS sintético; no acredita calidad audiovisual.

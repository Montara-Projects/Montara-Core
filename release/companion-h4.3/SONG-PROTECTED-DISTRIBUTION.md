# Distribución protegida integrada — full-song / 24/7 / 7d

Preparación fuente Compi-006, BRAIN #110 (Alfred-010 7817889744 y Efrain-007 7818212515).
**NO BUILD / NO INSTALL / NO WAN / NO ACTIVATION.** No se materializan hashes de artefactos futuros.
La base fuente aprobada de producto es PR84 HEAD 1b94aec7597eadcb2f406371d2870e8bbeeb52cc,
árbol 7885b287993d96f05d68f582da62a2c1f2797663; el commit/tree de MAIN real
serán aportados por Alfred tras integración y comprobados antes de admitir el candidato.

## Una sola procedencia, cierres independientes

Efrain produce/acepta, sólo en el posterior GO de construcción, el manifiesto protegido
original `format=1`, `scope=h43-physical-synthetic-attended`, `python=3.12.12`,
`core_commit/core_tree/files`. Se copia **sin regenerar** a
`updates/<recipe_commit>/song-core-provenance.json`; digest SHA256 externo del manifiesto
crudo, no inferido del archivo, para ambos clientes. La misma rueda pura Core (si se acepta
por separado) se custodia exclusivamente en `updates/<recipe_commit>/core-wheel/montara_core-0.1.0-py3-none-any.whl`.
La fila de tamaño/SHA del manifiesto se proyecta a la fila cliente version/file/bytes/SHA.
No sustituir ruedas en `root/wheels`, no fallback histórico, no download ni rebuild.
Verificación del árbol src aprobado, pyproject, ascendencia, igualdad src/pyproject/README
respecto de receta, bytes de cada miembro de src, RECORD íntegro, METADATA y WHEEL puro.
Win: 26 dependencias reutilizadas (22 históricas + 4 delta) + Core; Mac: 25 dependencias
(arm64/universales) + Core. No se repinan deps nativas ni proveedores. Los documentos
`protected_release.py`, `protected-bundle-manifest.json` y `wheel-plan.json` siguen históricos.

## Windows: sucesor incremental (sin reinstalación)

Conservar H3 y H43 históricos y verificar además manifiesto y sello exactos del slot08
aceptado, su inventario completo, wheel y procedencia históricos. Usa el mismo intérprete
privado H3 y bloqueo permanente, estado/experiment/wan-profiles/h43-trust/maintenance
sin mutación durante build; ubicación inédita por hash del nuevo manifiesto y recibo
inmutable bajo updates. No sustituir selectores, vínculos o almacenes. Preservar originales
y exportaciones sin leerlos ni copiarlos. No activar ni borrar slot08. La closure externa
sólo para posterior GO build es schema 2 y exige scope/status anteriores, recipe_commit,
recipe_tree, core_commit, core_tree, core_manifest_sha256, baseline_manifest_sha256
(slot08) y baseline_seal_sha256 (slot08). Sin todos los pines no se puede proceder.
`update.ps1` recibe `-CoreManifestSha256`; Plan/Build/Verify siguen el circuito
protegido. El nuevo modo Maintenance llama al launcher sellado existente con
FER_APPROVED_H44_LEAF_7D_MAINTENANCE y plan/digest independiente, sin config
ordinary ni AV, sin crear otra CA. Sólo más tarde, tras renovación efectiva y recibo
acreditado, se habilita ordinary por su config y autorización aparte.

## Mac: primera entrega privada gráfica

Se conserva el perfil arm64 y el ensamblador existentes, sin sesión adicional ni
nueva autoridad. Seed autenticado externamente y closure schema 2 con los mismos
pins Core, perfil Mac, baseline_manifest_sha256=null y baseline_seal_sha256=null.
Sólo se admite primera entrega sobre root nuevo: si hay instalación o staging parcial
existente se conserva y se detiene, nunca reinstalar por rutina. No existe aún baseline
física Mac aceptada; un sucesor de una instalación posteriormente acreditada exigirá
sus propios pines, no extrapolar slot08 Windows. Los dos ensambladores comparten el
inventario/guardas de procedencia, no se modifica firma, ticket, medios, sesión,
autoridad ni política de distribución; entrega QA sigue autenticación externa.

## Comprobaciones y límite

Fixture sintético exclusivo de la nueva procedencia (sin build real) y análisis AST.
La igualdad real de la rueda, los inventarios efectivos, native preflight, validación
de GUI y los sellos nuevos quedarán para las intervenciones autorizadas. No se repite
AV, instalación pasada, prueba de asociación ni QA del producto. No interpretar el
manifiesto de transporte de formato histórico como avance físico ni autorización.

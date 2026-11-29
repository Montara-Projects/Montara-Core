# H3.2 — frontera audiovisual y oráculo único
[BRAIN #41](https://github.com/Montara-Projects/MONTARA-BRAIN/issues/41), [#40 interfaz Archi](https://github.com/Montara-Projects/MONTARA-BRAIN/issues/40#issuecomment-7262807442), [#42 coordinación](https://github.com/Montara-Projects/MONTARA-BRAIN/issues/42#issuecomment-7262820397). Base 5c14612b4f3c6adbd653784b6245e074d0bea33f, H3.1 aceptado. Solo tests y documentación; sin cambios de producción, renderer ni workflow H2.

Compi llama desde su único gate integrado Linux (wheel instalado, tests en sys.path):
```python
from h3_av_oracle import load_fixture, execute_measured, verify_candidate
media = load_fixture(jm_root, bank)  # solo genera fuentes sintéticas
# Compi/Archi: registrar, sellar snapshot y claim, materializar una vez.
candidate, av_metrics = execute_measured(ZuckerEngineAdapter(jm_root, engine_root), spec)
av_report = verify_candidate(media, spec, candidate)  # antes de commit
# Compi: journal/commit/reconcile, hash destino y recibo exacto sin rerender.
```

El helper no crea jobs/grants ni publica. Bank nuevo, no overwrite. Fixture H2: dos H264 CFR30 640x360 de 6s (no prueba calidad nativa 1080), master PCM WAV 997 Hz, A[0,2), B[2,4), A[4,6) s; OutputProfile 1080p30 H264/AAC MP4, grid100ms/speed1. Identifica fuentes por hash/tamaño, no nombre de staging. Conserva master completo desde cero, fades, matching y padding legítimo; no neutral ni proxy. Pines JM 1fb15f87eb8df9e1ac08123fb7a8e79ffad1c24d, Engine 9af275b18535005e36bd289a68ceb4a1d2f6c506, stage-engineering-v0. Spec reconstruye snapshot exacto sin paths. Role/revision/owner/operation y permisos corresponden Core/Companion; no inferir del hash. Workspace absoluto privado con exclusivamente entradas staged, copia única por Compi, no hardlinks mutables ni RAM completa. Adapter comprueba cobertura física PCM/PTS, hash antes/después, plan efectivo, manifest schema2. Oracle comprueba vínculo, pines, paths internos, hashes, 180 frames/6s y AAC, decode, 5 colores con 2.8s azul (speed1), tres ventanas 997Hz frente a 223/443. No exigir igualdad binaria entre OS. No produce MP4. Recuperar ACK perdido mediante resultado existente; comprobar digest final y recibo sin ejecutar helper de nuevo.

Medición: execute_measured llama una sola vez al adapter y restaura wrappers de timing aun al fallar; solo gate serial. Registra wall de verificación hash/tamaño y preflight cobertura, número de llamadas, total adapter, fases/segment render/total del manifest real Engine (no CPU exclusivo de encode). RSS Linux propio y máximo de hijos recolectados desde inicio; no pico agregado ni memoria exclusiva del render. Compi mide hash/copia staging (si se solapan informar juntos), disco workspace/bank/resultados y picos RAM/disco si instrumentados, tráfico por clase y tiempos commit/reconcile. Si no se mide un pico agregado, NOT MEASURED. No optimizar sin baseline. JSON saneado sin rutas, IDs privados ni logs.

CI propia: package smoke y tests focalizados sin render; bytes ficticios y dobles no prueban oracle con MP4 hasta gate integrado. engine-h2.yml autoejecuta render si PR a main toca src/**: esta PR no toca esos paths; Archi/Compi coordinan con Alfred, no alterar workflow compartido unilateralmente. Una ejecución canónica en #42 con SHA exactos y evidencia compartida.

Donantes: H2.2 #18 (68/68, MP4 6s), H2.4 publication-h2-4.md, H2 browser/worker, Golden G01/G09/G11 y H3.1 inventario; no repetir. Montara main 7113fd2 conserva mejoras de recuperación ingest/relink/Owner; no sustituir pines. MARTE/FOCUS/SATURNO ya documentados, no activar optimizaciones. Linux aislado no acredita Win/Mac, red real, posesión de clave, N4 ni calidad de producción. No medios reales, V1, despliegue o transferencias.

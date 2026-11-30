// H3.5 laboratorio únicamente. Ejecutar sólo desde origen Core autorizado.
// Sin cookies/tokens copiados, sin console.log, sin URL con secretos.
(async () => {
  "use strict";
  if (location.protocol !== "https:") throw new Error("Se requiere HTTPS.");
  const origin = location.origin;
  if (!window.confirm("Laboratorio Montara: ¿estás en el origen autorizado " + origin + "?")) return;
  const request = async (path, data) => {
    const response = await fetch(path, {
      method: data ? "POST" : "GET",
      credentials: "same-origin", redirect: "error", cache: "no-store",
      ...(data ? {headers: {"Content-Type": "application/json"}, body: JSON.stringify(data)} : {})
    });
    if (!response.ok) throw new Error("Operación rechazada: " + response.status);
    return response.json();
  };
  const me = await request("/api/me");
  const code = prompt("Código mostrado por el Companion local:");
  if (!code || !/^[A-Za-z0-9_-]{43}$/.test(code)) return;
  const fingerprint = prompt("Huella completa mostrada por el Companion local:");
  if (!fingerprint || !/^[a-f0-9]{64}$/.test(fingerprint)) return;
  const preview = await request("/api/companion/pair-preview", {session_context: me.session_context, code});
  if (preview.fingerprint !== fingerprint) throw new Error("Huella no coincide; no apruebes.");
  const project_id = prompt("UUID del proyecto propio que deseas vincular:");
  if (!project_id || !/^[a-f0-9-]{36}$/.test(project_id)) return;
  const rotate = prompt("Si rotas una credencial, UUID del dispositivo actual; si no, vacío:", "");
  if (rotate === null || (rotate && !/^[a-f0-9-]{36}$/.test(rotate))) return;
  if (!confirm("Cuenta: " + me.account_id + "\nProyecto: " + project_id +
    "\nHuella: " + fingerprint + "\n" + (rotate ? "Rotar: " + rotate : "Vincular nuevo dispositivo") +
    "\n¿Apruebas esta asociación?")) return;
  const approval = await request("/api/companion/pair-approve", {
    session_context: me.session_context, code, fingerprint, project_id,
    consent: true, rotate_device_id: rotate || null
  });
  const s = approval.scope;
  if (!s || s.owner !== me.account_id || s.project !== project_id || s.origin !== origin ||
      s.environment !== "isolated" || (rotate && s.device !== rotate))
    throw new Error("Scope inesperado; no transfieras la aprobación.");
  prompt("Copia sólo esta aprobación al Companion local. No autoriza archivos ni destino. No la compartas.", JSON.stringify(approval));
})().catch(() => alert("Asociación no completada. Comprueba el estado; no reintentes automáticamente."));

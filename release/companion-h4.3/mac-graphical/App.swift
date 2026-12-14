import AppKit
import Foundation
import Security
import Darwin

// A small native entry point, not another Editor, lifecycle or AV runtime.
// Production signing and the exact authenticated seed are external release
// gates. A source build without them cannot stage or start Companion.
func command(_ executable: String, _ args: [String], home: URL,
             working: URL? = nil, progress: ((String) -> Void)? = nil) throws -> (Int32, Set<String>) {
    let p = Process()
    p.executableURL = URL(fileURLWithPath: executable)
    p.arguments = args
    p.currentDirectoryURL = working ?? home
    p.environment = safeEnvironment(home: home)
    p.standardInput = FileHandle.nullDevice
    p.standardError = FileHandle.nullDevice
    let pipe = Pipe()
    p.standardOutput = pipe
    try p.run()
    // Never return to an apparently idle UI while the owned launcher is
    // still running, even if its output pipe fails.
    defer { try? pipe.fileHandleForReading.close(); p.waitUntilExit() }
    var buf = Data(); var markers = Set<String>(); var discard = false
    // Drain output without logging sensitive argv, paths, identifiers or raw
    // subprocess errors. Only the ordinary recipe's bounded public markers.
    func consume(_ data: Data) {
        guard let line = String(data: data, encoding: .utf8) else { return }
        let allowed = [
            "H43_MAC_CANDIDATE_PREPARED=PASS", "H43_MAC_CANDIDATE_VERIFY=PASS",
            "H43_LOCAL_READY", "H43_LOCAL_RESULT=PASS", "H43_MAC_STOP=",
            "H43_STOP_PHASE=", "MAC_PROBE=PASS_READ_ONLY",
            "MAC_PRIVATE_MEDIA=PASS_LOCAL", "MAC_PRIVATE_MEDIA=PASS_PROVIDER", "MAC_PRIVATE_MEDIA=STOP"
        ]
        if let m = allowed.first(where: { line.hasPrefix($0) }) {
            markers.insert(m)
            progress?(m)
        }
    }
    while let chunk = try pipe.fileHandleForReading.read(upToCount: 8192), !chunk.isEmpty {
        for b in chunk {
            if b == 10 {
                if !discard { consume(buf) }
                buf.removeAll(keepingCapacity: true); discard = false
            } else if !discard {
                if buf.count == 4096 { buf.removeAll(); discard = true }
                else { buf.append(b) }
            }
        }
    }
    if !discard && !buf.isEmpty { consume(buf) }
    p.waitUntilExit()
    return (p.terminationStatus, markers)
}
func authenticatedRelease(bundle: Bundle, home: URL) throws -> (Release, URL) {
    guard let resources = bundle.resourceURL else { throw Refusal.invalidRelease }
    let descriptor = resources.appendingPathComponent("release.json")
    let st = try info(descriptor)
    guard st.st_mode & S_IFMT == S_IFREG, st.st_size > 0, st.st_size <= 32 * 1024 * 1024 else { throw Refusal.invalidRelease }
    let raw = try Data(contentsOf: descriptor)
    guard raw.count == Int(st.st_size) else { throw Refusal.invalidRelease }
    let release = try JSONDecoder().decode(Release.self, from: raw)
    try release.validate()
    let bundleURL = bundle.bundleURL
    var code: SecStaticCode?
    guard SecStaticCodeCreateWithPath(bundleURL as CFURL, SecCSFlags(), &code) == errSecSuccess,
          let code = code else { throw Refusal.invalidRelease }
    #if MONTARA_PRIVATE_QA
    // Strict local integrity, NOT publisher authentication or Gatekeeper approval.
    // The operator must independently authenticate the artifact before execution.
    try privateCodeIntegrity(code)
    #else
    var requirement: SecRequirement?
    // Developer ID Application; not ad-hoc, development or self-signed.
    let rule = "anchor apple generic and certificate leaf[subject.OU] = \"\(release.team_id)\" and certificate leaf[field.1.2.840.113635.100.6.1.13] exists"
    guard SecRequirementCreateWithString(rule as CFString, SecCSFlags(), &requirement) == errSecSuccess,
          let requirement = requirement,
          SecStaticCodeCheckValidity(code, SecCSFlags(rawValue: UInt32(kSecCSStrictValidate | kSecCSCheckNestedCode | kSecCSCheckAllArchitectures)), requirement) == errSecSuccess else {
        throw Refusal.invalidRelease
    }
    let assessment = try command("/usr/sbin/spctl", ["--assess", "--type", "execute", bundleURL.path], home: home)
    guard assessment.0 == 0 else { throw Refusal.invalidRelease }
    #endif
    let seed = resources.appendingPathComponent("seed", isDirectory: true)
    try checkDir(seed, privateMode: false)
    return (release, seed)
}
func copySeed(_ release: Release, seed: URL, root: URL) throws {
    #if MONTARA_PRIVATE_QA
    let omitted = Set(privateMediaRows.keys)
    #else
    let omitted = Set<String>()
    #endif
    let expected = SeedInventory(files: Set(release.files.keys).subtracting(omitted), directories: Set(release.directories))
    guard try seedInventory(seed, privateMode: false) == expected else { throw Refusal.integrity }
    // Never merge or repair a prior installation; preserve a partial root.
    let free = try FileManager.default.attributesOfFileSystem(forPath: root.deletingLastPathComponent().path)[.systemFreeSize] as? NSNumber
    guard let free = free, free.uint64Value >= release.seedBytes + release.build_headroom_bytes else { throw Refusal.incompatible }
    try createPrivateDirectory(root)
    try stageDirectories(release.directories, under: root)
    for (rel, row) in release.files.sorted(by: { $0.key < $1.key }) {
        if omitted.contains(rel) { continue }
        let remaining = try FileManager.default.attributesOfFileSystem(forPath: root.path)[.systemFreeSize] as? NSNumber
        guard let remaining = remaining, remaining.uint64Value >= release.build_headroom_bytes + row.bytes else { throw Refusal.incompatible }
        try checkDir(root.appendingPathComponent(rel).deletingLastPathComponent(), privateMode: true)
        let src = seed.appendingPathComponent(rel)
        let dst = root.appendingPathComponent(rel)
        try verifyFile(src, row, privateMode: false)
        guard !exists(dst) else { throw Refusal.occupied }
        // Normal filesystem copy preserves metadata, including quarantine.
        // Never strip xattrs or re-sign binaries to force admission.
        try FileManager.default.copyItem(at: src, to: dst)
        guard chmod(dst.path, row.executable ? 0o700 : 0o600) == 0 else { throw Refusal.custody }
        try verifyFile(dst, row, privateMode: true)
        let fd = open(dst.path, O_RDONLY | O_NOFOLLOW)
        guard fd >= 0 else { throw Refusal.custody }
        let synced = fsync(fd); close(fd)
        guard synced == 0 else { throw Refusal.custody }
        try syncDirectory(dst.deletingLastPathComponent())
    }
    try syncDirectory(root)
}
func verifySeed(_ release: Release, root: URL) throws {
    try checkDir(root, privateMode: true)
    // Exact readback before executing private Python: no extra modules,
    // wrappers or Git hooks hidden in the immutable staged trees.
    let trees = ["runtime", "media", "git", "notices", "wheels", "checkouts", release.recipe]
    for path in trees {
        let dir = root.appendingPathComponent(path, isDirectory: true)
        try checkDir(dir, privateMode: true)
        let actual = try seedInventory(dir, privateMode: true)
        let prefix = path + "/"
        let expectedFiles = Set(release.files.keys.filter { $0.hasPrefix(prefix) }.map { String($0.dropFirst(prefix.count)) })
        let expectedDirs = Set(release.directories.filter { $0.hasPrefix(prefix) }.map { String($0.dropFirst(prefix.count)) })
        guard actual == SeedInventory(files: expectedFiles, directories: expectedDirs) else { throw Refusal.integrity }
    }
    for path in release.directories { try checkDir(root.appendingPathComponent(path), privateMode: true) }
    for (path, row) in release.files {
        try checkDir(root.appendingPathComponent(path).deletingLastPathComponent(), privateMode: true)
        try verifyFile(root.appendingPathComponent(path), row, privateMode: true)
    }
}
final class App: NSObject, NSApplicationDelegate, NSWindowDelegate {
    var window: NSWindow!
    var titleLabel: NSTextField!
    var detail: NSTextField!
    var install: NSButton!
    var launch: NSButton!
    #if MONTARA_PRIVATE_QA
    var request: NSButton!
    #endif
    var busy = false
    var home: URL!
    var root: URL!
    var release: Release?
    var seed: URL?

    func applicationDidFinishLaunching(_ notification: Notification) {
        umask(0o077)
        home = FileManager.default.homeDirectoryForCurrentUser.resolvingSymlinksInPath().standardizedFileURL
        root = home.appendingPathComponent("Library/Application Support/MontaraV2Lab", isDirectory: true)
        window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 460, height: 260),
                          styleMask: [.titled, .closable, .miniaturizable], backing: .buffered, defer: false)
        window.title = "Montara Companion"
        window.delegate = self
        titleLabel = NSTextField(labelWithString: "Montara Companion")
        titleLabel.font = .systemFont(ofSize: 24, weight: .semibold)
        detail = NSTextField(wrappingLabelWithString: "Preparando la aplicación…")
        detail.font = .systemFont(ofSize: 14)
        install = NSButton(title: "Instalar Companion", target: self, action: #selector(installClicked))
        launch = NSButton(title: "Abrir Companion", target: self, action: #selector(launchClicked))
        install.bezelStyle = .rounded; launch.bezelStyle = .rounded
        #if MONTARA_PRIVATE_QA
        request = NSButton(title: "Solicitar sesión", target: self, action: #selector(requestClicked))
        request.bezelStyle = .rounded
        let stack = NSStackView(views: [titleLabel, detail, install, request, launch])
        window.setContentSize(NSSize(width: 460, height: 310))
        #else
        let stack = NSStackView(views: [titleLabel, detail, install, launch])
        #endif
        stack.orientation = .vertical; stack.alignment = .leading; stack.spacing = 16
        stack.translatesAutoresizingMaskIntoConstraints = false
        let content = NSView()
        content.addSubview(stack)
        NSLayoutConstraint.activate([
            stack.leadingAnchor.constraint(equalTo: content.leadingAnchor, constant: 28),
            stack.trailingAnchor.constraint(equalTo: content.trailingAnchor, constant: -28),
            stack.topAnchor.constraint(equalTo: content.topAnchor, constant: 24),
            detail.widthAnchor.constraint(equalTo: stack.widthAnchor)
        ])
        window.contentView = content
        window.center(); window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
        setBusy(true)
        DispatchQueue.global(qos: .userInitiated).async {
            do {
                guard getuid() != 0, ProcessInfo.processInfo.operatingSystemVersion.majorVersion >= 14 else { throw Refusal.incompatible }
                #if !arch(arm64)
                throw Refusal.incompatible
                #else
                let (r, s) = try authenticatedRelease(bundle: .main, home: self.home)
                DispatchQueue.main.async {
                    self.release = r; self.seed = s; self.refresh()
                }
                #endif
            } catch {
                DispatchQueue.main.async { self.blocked("No se ha podido validar la entrega de Montara. Contacta con el equipo.") }
            }
        }
    }
    func setBusy(_ value: Bool) {
        busy = value; install.isEnabled = !value && release != nil && !exists(root)
        launch.isEnabled = !value && release != nil && exists(root)
        #if MONTARA_PRIVATE_QA
        request.isEnabled = launch.isEnabled
        #endif
    }
    func blocked(_ message: String) {
        busy = false; detail.stringValue = message; install.isEnabled = false; launch.isEnabled = false
        #if MONTARA_PRIVATE_QA
        request.isEnabled = false
        #endif
    }
    func refresh() {
        setBusy(false)
        if let r = release, exists(root) {
            // A partial install is not a ready Companion.
            let record = root.appendingPathComponent(r.update + "/candidate-h43.json")
            guard exists(record) else { blocked("La instalación está incompleta. Contacta con el equipo."); return }
            detail.stringValue = "Companion está en tu Mac. Abre tu sesión para continuar."
        } else {
            detail.stringValue = "Instala Companion en tu cuenta. Tus proyectos y Montara V1 no se modificarán."
        }
    }
    func report(_ marker: String) {
        DispatchQueue.main.async {
            if marker == "H43_LOCAL_READY" { self.detail.stringValue = "Continúa en Brave. Autoriza las acciones desde Montara." }
            else if marker == "H43_LOCAL_RESULT=PASS" { self.detail.stringValue = "MP4 publicado en tu Mac. Reprodúcelo para comprobarlo." }
            else if marker == "H43_MAC_CANDIDATE_PREPARED=PASS" { self.detail.stringValue = "Comprobando la instalación…" }
            else if marker == "MAC_PRIVATE_MEDIA=PASS_LOCAL" { self.detail.stringValue = "FFmpeg compatible encontrado y validado." }
            else if marker == "MAC_PRIVATE_MEDIA=PASS_PROVIDER" { self.detail.stringValue = "Dependencia audiovisual privada validada." }
        }
    }
    @objc func installClicked() {
        guard !busy, let r = release, let s = seed, !exists(root) else { return }
        setBusy(true); detail.stringValue = "Preparando Companion en tu Mac…"
        DispatchQueue.global(qos: .userInitiated).async {
            do {
                let probePath = r.recipe + "/release/companion-h4.3/mac_probe.sh"
                guard let row = r.files[probePath] else { throw Refusal.invalidRelease }
                let probe = s.appendingPathComponent(probePath)
                try verifyFile(probe, row, privateMode: false)
                let p = try command("/bin/sh", [probe.path], home: self.home)
                guard p.0 == 0, p.1.contains("MAC_PROBE=PASS_READ_ONLY") else { throw Refusal.incompatible }
                let parent = self.root.deletingLastPathComponent()
                try checkDir(parent, privateMode: false)
                guard try info(parent).st_uid == getuid() else { throw Refusal.custody }
                try copySeed(r, seed: s, root: self.root)
                #if MONTARA_PRIVATE_QA
                try verifyPrivateSeedWithoutMedia(r, root: self.root)
                let helper = self.root.appendingPathComponent(r.recipe + "/release/companion-h4.3/mac-graphical/private_media.py")
                let acquired = try command(self.root.appendingPathComponent(r.python).path,
                    ["-I", "-B", helper.path, "--root", self.root.path, "--home", self.home.path,
                     "--profile-sha256", r.profile_sha256], home: self.root, working: self.root, progress: self.report)
                guard acquired.0 == 0,
                      acquired.1.contains("MAC_PRIVATE_MEDIA=PASS_LOCAL") || acquired.1.contains("MAC_PRIVATE_MEDIA=PASS_PROVIDER") else {
                    throw Refusal.incompatible
                }
                #endif
                try verifySeed(r, root: self.root)
                let args = r.args(root: self.root, mode: "build") + [
                    "--approval", "FER_JM_APPROVED_H43_PRIVATE_MAC_BUILD",
                    "--closure", self.root.appendingPathComponent(r.decision).path,
                    "--closure-sha256", r.closure_sha256
                ]
                let result = try command(self.root.appendingPathComponent(r.python).path, args, home: self.root, working: self.root, progress: self.report)
                guard result.0 == 0, result.1.contains("H43_MAC_CANDIDATE_PREPARED=PASS"),
                      result.1.contains("H43_MAC_CANDIDATE_VERIFY=PASS") else { throw Refusal.stopped }
                DispatchQueue.main.async { self.refresh() }
            } catch {
                DispatchQueue.main.async { self.blocked("No se completó la instalación. Se ha conservado el estado; contacta con el equipo.") }
            }
        }
    }
    #if MONTARA_PRIVATE_QA
    @objc func requestClicked() {
        guard !busy, let r = release else { return }
        setBusy(true)
        detail.stringValue = "Preparando la solicitud…"
        DispatchQueue.global(qos: .userInitiated).async {
            do {
                // No execution of the seed while exporting the existing challenge.
                let candidate = try JSONDecoder().decode(Candidate.self, from: readPrivate(self.root.appendingPathComponent(r.update + "/candidate-h43.json"), limit: 65536))
                try candidate.validate(r)
                let challenge = try Challenge.local(root: self.root, release: r, candidate: candidate)
                let raw = try JSONEncoder().encode(challenge)
                DispatchQueue.main.async {
                    do {
                        let panel = NSSavePanel()
                        panel.nameFieldStringValue = "Montara-solicitud.json"
                        panel.title = "Guardar solicitud de sesión"
                        if panel.runModal() == .OK, let url = panel.url {
                            try writeExclusive(raw, to: url)
                            self.detail.stringValue = "Comparte la solicitud por el canal privado acordado. Después abre la aprobación recibida."
                        }
                        self.setBusy(false)
                    } catch { self.blocked("No se pudo guardar la solicitud. Se conserva tu instalación.") }
                }
            } catch {
                DispatchQueue.main.async { self.blocked("No se pudo preparar la solicitud. Se conserva tu instalación.") }
            }
        }
    }
    #endif
    @objc func launchClicked() {
        guard !busy, let r = release else { return }
        setBusy(true); detail.stringValue = "Comprobando tu sesión…"
        DispatchQueue.global(qos: .userInitiated).async {
            do {
                let candidatePath = self.root.appendingPathComponent(r.update + "/candidate-h43.json")
                let candidate = try JSONDecoder().decode(Candidate.self, from: readPrivate(candidatePath, limit: 65536))
                try candidate.validate(r)
                // No authentication/CA material is shipped with the app.
                // Efrain's approved channel stages the bounded authorization.
                let trust = self.root.appendingPathComponent("h43-trust", isDirectory: true)
                guard r.session_authority_public_key != nil else { throw Refusal.unavailable }
                let challenge = try Challenge.local(root: self.root, release: r, candidate: candidate)
                #if MONTARA_PRIVATE_QA
                let approved = DispatchQueue.main.sync { () -> URL? in
                    let panel = NSOpenPanel()
                    panel.title = "Abrir aprobación de sesión Montara"
                    panel.canChooseDirectories = false; panel.canChooseFiles = true
                    panel.allowsMultipleSelection = false
                    return panel.runModal() == .OK ? panel.url : nil
                }
                guard let approved = approved else { throw Refusal.unavailable }
                let envelope = try PrivateApproval.decode(readExternalApproval(approved))
                let data = envelope.descriptor; let sig = envelope.signature
                let ticket = try Ticket.authenticated(data, signature: sig, release: r, candidate: candidate, challenge: challenge, now: Int(Date().timeIntervalSince1970))
                try envelope.validateAnchors(ticket.authority.anchors)
                #else
                guard exists(trust.appendingPathComponent("session-approval.json")),
                      exists(trust.appendingPathComponent("session-approval.sig")) else { throw Refusal.unavailable }
                let data = try readPrivate(trust.appendingPathComponent("session-approval.json"), limit: 16384)
                let sig = try readPrivate(trust.appendingPathComponent("session-approval.sig"), limit: 64)
                let ticket = try Ticket.authenticated(data, signature: sig, release: r, candidate: candidate, challenge: challenge, now: Int(Date().timeIntervalSince1970))
                #endif
                let fixture = try FixtureManifest.admitted(root:self.root,release:r)
                let chosen: URL?
                if ticket.authority.mode == "initial" {
                    chosen = DispatchQueue.main.sync {
                        let panel=NSOpenPanel()
                        panel.title="Selecciona la carpeta de medios de ensayo de Montara"
                        panel.message="Se prepararán únicamente las cuatro fuentes sintéticas autorizadas, en tu Mac."
                        panel.canChooseDirectories=true;panel.canChooseFiles=false;panel.allowsMultipleSelection=false
                        return panel.runModal() == .OK ? panel.url : nil
                    }
                    guard chosen != nil else { throw Refusal.unavailable }
                } else { chosen=nil }
                let brave = DispatchQueue.main.sync { NSWorkspace.shared.urlForApplication(withBundleIdentifier: "com.brave.Browser") }
                guard brave != nil else { throw Refusal.unavailable }
                try verifySeed(r, root: self.root)
                // Check fresh authority again after verification, before the
                // one exclusive consumption. Never retry even if spawn fails.
                _ = try Ticket.authenticated(data, signature: sig, release: r, candidate: candidate, challenge: challenge, now: Int(Date().timeIntervalSince1970))
                #if MONTARA_PRIVATE_QA
                try envelope.installAnchors(root: self.root, ticket: ticket)
                #endif
                let (config,configDigest)=try ticket.seal(root:self.root,fixture:fixture,chosen:chosen)
                let args = r.args(root: self.root, mode: "session") + [
                    "--approval", "FER_JM_APPROVED_H43_PHYSICAL_MAC_SESSION",
                    "--manifest-sha256", candidate.manifest_sha256, "--seal-sha256", candidate.seal_sha256,
                    "--config", config.path, "--config-sha256", configDigest
                ]
                let result = try command(self.root.appendingPathComponent(r.python).path, args, home: self.root, working: self.root, progress: self.report)
                guard result.0 == 0, result.1.contains("H43_LOCAL_RESULT=PASS") else { throw Refusal.stopped }
                try ticket.complete(root: self.root)
                DispatchQueue.main.async {
                    self.setBusy(false); self.launch.isEnabled = false
                    self.detail.stringValue = "Tu MP4 está en el Mac. Reprodúcelo para comprobar la edición y el sonido."
                }
            } catch Refusal.unavailable {
                DispatchQueue.main.async {
                    self.setBusy(false)
                    self.detail.stringValue = "La sesión aún no está disponible. Comprueba con el equipo que puedes empezar y que Brave está instalado."
                }
            } catch {
                DispatchQueue.main.async { self.blocked("La sesión se ha detenido. Tu trabajo se conserva. Contacta con el equipo antes de continuar.") }
            }
        }
    }
    // Do not turn closing the GUI into an unconfirmed kill of a child tree.
    func windowShouldClose(_ sender: NSWindow) -> Bool { !busy }
    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply { busy ? .terminateCancel : .terminateNow }
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }
}
@main struct Main {
    static func main() {
        let app = NSApplication.shared
        let delegate = App()
        app.delegate = delegate
        app.setActivationPolicy(.regular)
        withExtendedLifetime(delegate) { app.run() }
    }
}

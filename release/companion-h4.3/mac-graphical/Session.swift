import Foundation
import CryptoKit
import Security
import Darwin

// Narrow input boundary, not a new identity, CA, endpoint or admission
// service. No live signing authority has been provisioned. The approved
// channel must stage this descriptor and config; absent approval fails closed.
struct Challenge: Codable, Equatable {
    let schema: Int
    let scope: String
    let nonce: String
    let recipe_commit: String
    let recipe_tree: String
    let profile_sha256: String
    let manifest_sha256: String
    let seal_sha256: String
    static func local(root: URL, release: Release, candidate: Candidate) throws -> Challenge {
        let folder = root.appendingPathComponent("gui-sessions", isDirectory: true)
        if !exists(folder) { try createPrivateDirectory(folder); try syncDirectory(root) }
        try checkDir(folder, privateMode: true)
        // Stable lock only for the small admission journal, never for Core
        // work. Immutable requests/outcomes; do not erase or reset a nonce.
        let lockURL = folder.appendingPathComponent("admission.lock")
        let fd = open(lockURL.path, O_RDWR | O_CREAT | O_NOFOLLOW, 0o600)
        guard fd >= 0 else { throw Refusal.custody }
        defer { close(fd) }
        var lockStat = stat()
        guard fstat(fd, &lockStat) == 0, lockStat.st_mode & S_IFMT == S_IFREG,
              lockStat.st_uid == getuid(), lockStat.st_mode & 0o777 == 0o600,
              lockStat.st_nlink == 1, flock(fd, LOCK_EX | LOCK_NB) == 0 else { throw Refusal.stopped }
        let names = try FileManager.default.contentsOfDirectory(atPath: folder.path)
        guard names.count <= 4096 else { throw Refusal.stopped }
        let requests = names.filter { $0.hasPrefix("request-") && $0.hasSuffix(".json") }
        var pending: Challenge?
        var expectedNames: Set<String> = ["admission.lock"]
        for name in requests {
            let path = folder.appendingPathComponent(name)
            let existing = try JSONDecoder().decode(Challenge.self, from: readPrivate(path, limit: 8192))
            try existing.validate(release: release, candidate: candidate)
            guard name == "request-\(existing.nonce).json" else { throw Refusal.integrity }
            expectedNames.insert(name)
            let consumed = folder.appendingPathComponent("consumed-" + existing.nonce)
            let complete = folder.appendingPathComponent("complete-" + existing.nonce)
            if exists(consumed) {
                guard try readPrivate(consumed, limit: 64) == Data("consumed\n".utf8),
                      exists(complete), try readPrivate(complete, limit: 64) == Data("local-result\n".utf8) else { throw Refusal.stopped }
                expectedNames.insert(consumed.lastPathComponent)
                expectedNames.insert(complete.lastPathComponent)
            } else {
                guard pending == nil, !exists(complete) else { throw Refusal.integrity }
                pending = existing
            }
        }
        guard Set(names) == expectedNames else { throw Refusal.integrity }
        if let existing = pending { return existing }
        var random = [UInt8](repeating: 0, count: 32)
        let result = random.withUnsafeMutableBytes { bytes in
            SecRandomCopyBytes(kSecRandomDefault, bytes.count, bytes.baseAddress!)
        }
        guard result == errSecSuccess else { throw Refusal.custody }
        let nonce = random.map { String(format: "%02x", $0) }.joined()
        let c = Challenge(schema: 1, scope: release.scope, nonce: nonce, recipe_commit: release.recipe_commit,
                          recipe_tree: release.recipe_tree, profile_sha256: release.profile_sha256,
                          manifest_sha256: candidate.manifest_sha256, seal_sha256: candidate.seal_sha256)
        try writeExclusive(try JSONEncoder().encode(c), to: folder.appendingPathComponent("request-" + nonce + ".json"))
        try syncDirectory(folder)
        return c
    }
    func validate(release: Release, candidate: Candidate) throws {
        guard schema == 1, scope == release.scope, hex(nonce, 64),
              recipe_commit == release.recipe_commit, recipe_tree == release.recipe_tree,
              profile_sha256 == release.profile_sha256, manifest_sha256 == candidate.manifest_sha256,
              seal_sha256 == candidate.seal_sha256 else { throw Refusal.integrity }
    }
}
struct Ticket: Codable {
    let schema: Int
    let scope: String
    let id: String
    let nonce: String
    let recipe_commit: String
    let recipe_tree: String
    let profile_sha256: String
    let manifest_sha256: String
    let seal_sha256: String
    let config_sha256: String
    let close_at: Int
    let issued_at: Int
    let expires_at: Int
    static func authenticated(_ data: Data, signature: Data, release: Release, candidate: Candidate, challenge: Challenge, now: Int) throws -> Ticket {
        try challenge.validate(release: release, candidate: candidate)
        guard data.count <= 16384, signature.count == 64,
              let value = release.session_authority_public_key,
              let key = Data(base64Encoded: value),
              let verifier = try? Curve25519.Signing.PublicKey(rawRepresentation: key),
              verifier.isValidSignature(signature, for: data) else { throw Refusal.unavailable }
        let t = try JSONDecoder().decode(Ticket.self, from: data)
        guard t.schema == 1, t.scope == release.scope, hex(t.id, 32), t.nonce == challenge.nonce,
              t.recipe_commit == release.recipe_commit, t.recipe_tree == release.recipe_tree,
              t.profile_sha256 == release.profile_sha256, t.manifest_sha256 == candidate.manifest_sha256,
              t.seal_sha256 == candidate.seal_sha256, hex(t.config_sha256, 64),
              t.issued_at <= now, now < t.expires_at, t.expires_at <= t.close_at - 360,
              t.close_at > now + 360, t.close_at <= now + 3600 else { throw Refusal.unavailable }
        return t
    }
    var configName: String { "session-\(id).json" }
    func checkConfig(_ data: Data) throws {
        guard sha(data) == config_sha256,
              let config = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              config["platform"] as? String == "darwin",
              config["close_at"] as? Int == close_at,
              config["schema"] as? Int == 2 else { throw Refusal.integrity }
        // All actual owner/project/device/source/CA/service checks remain
        // in NativePhysical. No alternative session authorization here.
    }
    func consume(root: URL) throws {
        let folder = root.appendingPathComponent("gui-sessions", isDirectory: true)
        if !exists(folder) { try createPrivateDirectory(folder) }
        try checkDir(folder, privateMode: true)
        // Exclusive, persistent, before spawn. Never unlink/replay on failure.
        try writeExclusive(Data("consumed\n".utf8), to: folder.appendingPathComponent("consumed-" + nonce))
        try syncDirectory(folder)
    }
    // Local terminal result/exit only; not a new server grant, human
    // acceptance, or proof of WAN teardown. A new ticket is always required.
    func complete(root: URL) throws {
        let folder = root.appendingPathComponent("gui-sessions", isDirectory: true)
        guard try readPrivate(folder.appendingPathComponent("consumed-" + nonce), limit: 64) == Data("consumed\n".utf8) else { throw Refusal.stopped }
        try writeExclusive(Data("local-result\n".utf8), to: folder.appendingPathComponent("complete-" + nonce))
        try syncDirectory(folder)
    }
}

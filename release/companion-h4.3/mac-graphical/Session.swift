import Foundation
import CryptoKit

// Narrow input boundary, not a new identity, CA, endpoint or admission
// service. No live signing authority has been provisioned. The approved
// channel must stage this descriptor and config; absent approval fails closed.
struct Ticket: Codable {
    let schema: Int
    let scope: String
    let id: String
    let recipe_commit: String
    let recipe_tree: String
    let profile_sha256: String
    let manifest_sha256: String
    let seal_sha256: String
    let config_sha256: String
    let close_at: Int
    let issued_at: Int
    let expires_at: Int
    static func authenticated(_ data: Data, signature: Data, release: Release, candidate: Candidate, now: Int) throws -> Ticket {
        guard data.count <= 16384, signature.count == 64,
              let value = release.session_authority_public_key,
              let key = Data(base64Encoded: value),
              let verifier = try? Curve25519.Signing.PublicKey(rawRepresentation: key),
              verifier.isValidSignature(signature, for: data) else { throw Refusal.unavailable }
        let t = try JSONDecoder().decode(Ticket.self, from: data)
        guard t.schema == 1, t.scope == release.scope, hex(t.id, 32),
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
        try writeExclusive(Data("consumed\n".utf8), to: folder.appendingPathComponent(id))
        try syncDirectory(folder)
    }
}

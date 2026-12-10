import Foundation
import CryptoKit
import Darwin

@main struct Tests {
    static func denied(_ body: () throws -> Void) {
        do { try body(); fatalError("unexpected admission") } catch { }
    }
    static func main() throws {
        umask(0o077)
        let digest = String(repeating: "a", count: 64)
        let commit = String(repeating: "b", count: 40)
        let tree = String(repeating: "c", count: 40)
        let key = Curve25519.Signing.PrivateKey()
        let id = String(repeating: "d", count: 32)
        let config = Data("{\"schema\":2,\"platform\":\"darwin\",\"close_at\":2000}".utf8)
        let paths = ["runtime/bin/python3.12": Entry(bytes: 1, sha256: digest, executable: true),
                     "updates/\(commit)/recipe/release/companion-h4.3/mac_prepare.py": Entry(bytes: 1, sha256: digest, executable: false),
                     "mac-profile.json": Entry(bytes: 1, sha256: digest, executable: false),
                     "updates/\(commit)/mac-build-decision.json": Entry(bytes: 1, sha256: digest, executable: false)]
        func release(_ rows: [String: Entry], _ signer: String?) -> Release {
            var dirs = Set<String>()
            for path in rows.keys {
                var parts = path.split(separator: "/").map(String.init)
                parts.removeLast()
                while !parts.isEmpty { dirs.insert(parts.joined(separator: "/")); parts.removeLast() }
            }
            dirs.insert("runtime/empty")
            return Release(schema: 1, scope: "private-synthetic-macos-arm64", recipe_commit: commit, recipe_tree: tree,
                    profile_sha256: digest, closure_sha256: digest, team_id: "ABCDEFGHIJ", build_headroom_bytes: 3 * 1024 * 1024 * 1024, files: rows,
                    directories: dirs.sorted(), session_authority_public_key: signer)
        }
        let r = release(paths, key.publicKey.rawRepresentation.base64EncodedString())
        try r.validate()
        for bad in ["../escape", "/absolute", "state/companion.lock", "h43-trust/server-ca.pem", "runtime/../escape"] {
            var rows = paths; rows[bad] = Entry(bytes: 1, sha256: digest, executable: false)
            denied { try release(rows, nil).validate() }
        }
        var rows = paths; rows["runtime/BIN/python3.12"] = paths["runtime/bin/python3.12"]
        denied { try release(rows, nil).validate() }
        var dirCollision = paths; dirCollision["runtime/BIN/other"] = Entry(bytes:1,sha256:digest,executable:false)
        denied { try release(dirCollision,nil).validate() }
        let candidate = Candidate(format: 6, manifest_sha256: digest, seal_sha256: digest, recipe_commit: commit,
                                  recipe_tree: tree, scope: r.scope, activation: "NOT_AUTHORIZED")
        try candidate.validate(r)
        let root = URL(fileURLWithPath: NSTemporaryDirectory()).resolvingSymlinksInPath().appendingPathComponent(UUID().uuidString)
        try createPrivateDirectory(root)
        defer { try? FileManager.default.removeItem(at: root) }
        let staged = root.appendingPathComponent("staged")
        try createPrivateDirectory(staged)
        try stageDirectories(r.directories, under: staged)
        print("MAC_GUI_SEED_STAGE=PASS")
        guard try seedInventory(staged, privateMode: true) == SeedInventory(files: [], directories: Set(r.directories)) else { fatalError("empty directories lost") }
        denied { try stageDirectories(r.directories, under: staged) }
        print("MAC_GUI_SEED_DIRECTORIES=PASS EMPTY_DIRECTORIES EXACT_CUSTODY NO_OVERWRITE")
        let challenge = try Challenge.local(root: root, release: r, candidate: candidate)
        guard try Challenge.local(root: root, release: r, candidate: candidate) == challenge else { fatalError("challenge changed") }
        let ticket = Ticket(schema: 1, scope: r.scope, id: id, nonce: challenge.nonce, recipe_commit: commit, recipe_tree: tree,
                            profile_sha256: digest, manifest_sha256: digest, seal_sha256: digest,
                            config_sha256: sha(config), close_at: 2000, issued_at: 900, expires_at: 1100)
        let data = try JSONEncoder().encode(ticket)
        let sig = try key.signature(for: data)
        let valid = try Ticket.authenticated(data, signature: sig, release: r, candidate: candidate, challenge: challenge, now: 1000)
        try valid.checkConfig(config)
        denied { _ = try Ticket.authenticated(data, signature: sig, release: release(paths,nil), candidate: candidate, challenge: challenge, now: 1000) }
        denied { _ = try Ticket.authenticated(data + Data(" ".utf8), signature: sig, release: r, candidate: candidate, challenge: challenge, now: 1000) }
        denied { _ = try Ticket.authenticated(data, signature: sig, release: r, candidate: candidate, challenge: challenge, now: 1100) }
        denied { try valid.checkConfig(config + Data(" ".utf8)) }
        let badCandidate = Candidate(format: 6, manifest_sha256: String(repeating:"0",count:64), seal_sha256:digest,
                                     recipe_commit:commit,recipe_tree:tree,scope:r.scope,activation:"NOT_AUTHORIZED")
        denied { _ = try Ticket.authenticated(data, signature: sig, release: r, candidate: badCandidate, challenge: challenge, now: 1000) }
        let other = Challenge(schema:1,scope:r.scope,nonce:String(repeating:"0",count:64),recipe_commit:commit,recipe_tree:tree,
                              profile_sha256:digest,manifest_sha256:digest,seal_sha256:digest)
        denied { _ = try Ticket.authenticated(data, signature:sig, release:r,candidate:candidate,challenge:other,now:1000) }
        try valid.consume(root:root)
        denied { try valid.consume(root:root) }
        denied { _ = try Challenge.local(root: root, release: r, candidate: candidate) }
        try valid.complete(root:root)
        let next = try Challenge.local(root: root, release: r, candidate: candidate)
        guard next.nonce != challenge.nonce else { fatalError("nonce reused") }
        denied { _ = try Ticket.authenticated(data, signature:sig, release:r,candidate:candidate,challenge:next,now:1000) }
        let file = root.appendingPathComponent("file")
        try writeExclusive(Data("abc".utf8), to:file)
        let row = Entry(bytes:3,sha256:sha(Data("abc".utf8)),executable:false)
        try verifyFile(file,row,privateMode:true)
        denied { try writeExclusive(Data("replacement".utf8), to:file) }
        guard try readPrivate(file,limit:10) == Data("abc".utf8) else { fatalError("overwritten") }
        let alias = root.appendingPathComponent("alias")
        try FileManager.default.createSymbolicLink(at:alias,withDestinationURL:file)
        denied { try verifyFile(alias,row,privateMode:true) }
        denied { _ = try readPrivate(alias,limit:10) }
        print("MAC_GUI_CONTRACT=PASS SIGNED_DESCRIPTOR_FIXTURE WRONG_SCOPE_PIN_NONCE_TAMPER_EXPIRY_REPLAY_DENIED NEW_NONCE_AFTER_LOCAL_RESULT NO_OVERWRITE NO_PROVIDER_NO_INSTALL_NO_AV")
    }
}

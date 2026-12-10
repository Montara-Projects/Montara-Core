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
        let id="11111111-1111-4111-8111-111111111111"
        let owner="22222222-2222-4222-8222-222222222222"
        let project="33333333-3333-4333-8333-333333333333"
        let assoc="44444444-4444-4444-8444-444444444444"
        let pem1=Data("fixture-server".utf8),pem2=Data("fixture-client".utf8)
        let anchors=["server-ca.pem":AnchorPin(pem_sha256:sha(pem1),der_sha256:digest),
                     "client-ca.pem":AnchorPin(pem_sha256:sha(pem2),der_sha256:String(repeating:"e",count:64))]
        let authority=Authority(environment:"h43-physical",owner:owner,project:project,association_id:assoc,
                                mode:"initial",device_id:nil,origin:"https://montara.test",host:"127.0.0.1",
                                port:28444,service_name:"montara-wan-pilot.invalid",service_port:28444,pilot_endpoint:nil,anchors:anchors)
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
        let ticket = Ticket(schema: 2, scope: r.scope, window_id: id, nonce: challenge.nonce, recipe_commit: commit, recipe_tree: tree,
                            profile_sha256: digest, manifest_sha256: digest, seal_sha256: digest,
                            close_at: 2000, issued_at: 900, expires_at: 1100,authority:authority)
        let data = try JSONEncoder().encode(ticket)
        let sig = try key.signature(for: data)
        let valid = try Ticket.authenticated(data, signature: sig, release: r, candidate: candidate, challenge: challenge, now: 1000)
        var injected=try JSONSerialization.jsonObject(with:data) as! [String:Any]
        injected["config_sha256"]=digest
        let bad=try JSONSerialization.data(withJSONObject:injected)
        denied { _ = try Ticket.authenticated(bad,signature:key.signature(for:bad),release:r,candidate:candidate,challenge:challenge,now:1000) }
        injected.removeValue(forKey:"config_sha256")
        var remote=injected["authority"] as! [String:Any];remote["sources"]=[["path":"/foreign/file"]]
        injected["authority"]=remote
        let foreign=try JSONSerialization.data(withJSONObject:injected)
        denied { _ = try Ticket.authenticated(foreign,signature:key.signature(for:foreign),release:r,candidate:candidate,challenge:challenge,now:1000) }
        let bank=root.appendingPathComponent("bank"),trust=root.appendingPathComponent("h43-trust"),state=root.appendingPathComponent("state")
        for p in [bank,trust,state] { try createPrivateDirectory(p) }
        try writeExclusive(pem1,to:trust.appendingPathComponent("server-ca.pem"))
        try writeExclusive(pem2,to:trust.appendingPathComponent("client-ca.pem"))
        try writeExclusive(Data("0".utf8),to:state.appendingPathComponent("companion.lock"))
        var rows2=[[String:Any]]()
        for (i,name) in ["a.mp4","b.mp4","c.wav","d.wav"].enumerated() {
            let bytes=Data("fixture-\(i)".utf8)
            try writeExclusive(bytes,to:bank.appendingPathComponent(name))
            rows2.append(["name":name,"kind":i<2 ? "video":"audio","sha256":sha(bytes),"size_bytes":bytes.count])
        }
        let fixture=try FixtureManifest.decode(JSONSerialization.data(withJSONObject:["schema":1,"sources":rows2]))
        denied { _ = try Ticket.authenticated(data, signature: sig, release: release(paths,nil), candidate: candidate, challenge: challenge, now: 1000) }
        denied { _ = try Ticket.authenticated(data + Data(" ".utf8), signature: sig, release: r, candidate: candidate, challenge: challenge, now: 1000) }
        denied { _ = try Ticket.authenticated(data, signature: sig, release: r, candidate: candidate, challenge: challenge, now: 1100) }
        denied { _ = try FixtureManifest.decode(JSONSerialization.data(withJSONObject:["schema":1,"sources":[]])) }
        let badCandidate = Candidate(format: 6, manifest_sha256: String(repeating:"0",count:64), seal_sha256:digest,
                                     recipe_commit:commit,recipe_tree:tree,scope:r.scope,activation:"NOT_AUTHORIZED")
        denied { _ = try Ticket.authenticated(data, signature: sig, release: r, candidate: badCandidate, challenge: challenge, now: 1000) }
        let other = Challenge(schema:1,scope:r.scope,nonce:String(repeating:"0",count:64),recipe_commit:commit,recipe_tree:tree,
                              profile_sha256:digest,manifest_sha256:digest,seal_sha256:digest)
        denied { _ = try Ticket.authenticated(data, signature:sig, release:r,candidate:candidate,challenge:other,now:1000) }
        let (config,digest2)=try valid.seal(root:root,fixture:fixture,chosen:bank)
        let configBytes=try readPrivate(config,limit:65536)
        let obj=try JSONSerialization.jsonObject(with:configBytes) as! [String:Any]
        guard sha(configBytes)==digest2,obj["owner"] as? String==owner,obj["project"] as? String==project,
              (obj["admission"] as? [String:String])==["window_id":id,"nonce":challenge.nonce],
              let sources=obj["sources"] as? [[String:Any]],sources.count==4,
              sources.allSatisfy({($0["path"] as? String)?.hasPrefix(root.path+"/fixture-"+assoc+"/")==true})
              else { fatalError("projection/local config mismatch") }
        denied { try valid.consume(root:root) }
        denied { _ = try valid.seal(root:root,fixture:fixture,chosen:bank) }
        print("MAC_GUI_PROJECTION=PASS SIGNED_AUTHORITY_ONLY LOCAL_FIXTURE_PINS LOCAL_CONFIG_DIGEST NO_REMOTE_PATHS NO_SIGNED_CLIENT_DIGEST")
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

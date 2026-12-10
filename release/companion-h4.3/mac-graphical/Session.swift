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
func uuid4(_ s: String) -> Bool {
    s.range(of:"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$", options:.regularExpression) != nil
}
func exactObject(_ value: Any, _ keys: Set<String>) throws -> [String: Any] {
    guard let o = value as? [String: Any], Set(o.keys) == keys else { throw Refusal.integrity }
    return o
}
struct AnchorPin: Codable {
    let pem_sha256: String
    let der_sha256: String
}
struct Authority: Codable {
    let environment: String
    let owner: String
    let project: String
    let association_id: String
    let mode: String
    let device_id: String?
    let origin: String
    let host: String
    let port: Int
    let service_name: String
    let service_port: Int
    let pilot_endpoint: String?
    let anchors: [String: AnchorPin]
    func validate(_ raw: Any) throws {
        var keys: Set<String> = ["environment","owner","project","association_id","mode","origin","host","port","service_name","service_port","anchors"]
        if mode == "existing" { keys.insert("device_id") }
        if pilot_endpoint != nil { keys.insert("pilot_endpoint") }
        let o = try exactObject(raw,keys)
        guard environment == "h43-physical", uuid4(owner), uuid4(project), uuid4(association_id),
              ["initial","existing"].contains(mode),
              (mode == "initial" ? device_id == nil : device_id.map(uuid4) == true),
              let u = URLComponents(string:origin), u.scheme == "https", u.host != nil,
              u.user == nil, u.password == nil, u.path.isEmpty, u.query == nil, u.fragment == nil,
              !host.isEmpty, host.utf8.count <= 253, !service_name.isEmpty, service_name.utf8.count <= 253,
              (1...65535).contains(port), (1...65535).contains(service_port),
              pilot_endpoint == nil || (pilot_endpoint!.utf8.count <= 253 && !pilot_endpoint!.isEmpty),
              Set(anchors.keys) == ["server-ca.pem","client-ca.pem"],
              anchors.values.allSatisfy({ hex($0.pem_sha256,64) && hex($0.der_sha256,64) }),
              anchors["server-ca.pem"]!.der_sha256 != anchors["client-ca.pem"]!.der_sha256
              else { throw Refusal.integrity }
        let aa = try exactObject(o["anchors"]!,Set(anchors.keys))
        for value in aa.values { _ = try exactObject(value,["pem_sha256","der_sha256"]) }
        // NativePhysical still owns exact dial/service/CA and scope validation.
    }
}
struct FixturePin: Codable {
    let name: String
    let kind: String
    let sha256: String
    let size_bytes: Int
}
struct FixtureManifest: Codable {
    let schema: Int
    let sources: [FixturePin]
    static func decode(_ data: Data) throws -> FixtureManifest {
        let o = try exactObject(JSONSerialization.jsonObject(with:data),["schema","sources"])
        let m = try JSONDecoder().decode(FixtureManifest.self,from:data)
        guard m.schema == 1, m.sources.count == 4,
              m.sources.map({$0.kind}) == ["video","video","audio","audio"],
              Set(m.sources.map({$0.name.lowercased()})).count == 4,
              m.sources.allSatisfy({ safeRelative($0.name) && !$0.name.contains("/") &&
                  hex($0.sha256,64) && (1...8*1024*1024).contains($0.size_bytes) &&
                  ($0.kind == "video" ? ["mp4","mov"].contains(URL(fileURLWithPath:$0.name).pathExtension.lowercased()) :
                    URL(fileURLWithPath:$0.name).pathExtension.lowercased() == "wav") }),
              m.sources.reduce(0,{$0+$1.size_bytes}) <= 16*1024*1024,
              let rows = o["sources"] as? [Any] else { throw Refusal.integrity }
        for row in rows { _ = try exactObject(row,["name","kind","sha256","size_bytes"]) }
        return m
    }
    static func admitted(root: URL, release: Release) throws -> FixtureManifest {
        let name = "notices/fixture-manifest.json"
        guard let pin = release.files[name], !pin.executable else { throw Refusal.invalidRelease }
        let data = try readPrivate(root.appendingPathComponent(name),limit:8192)
        guard data.count == pin.bytes, sha(data) == pin.sha256 else { throw Refusal.integrity }
        return try decode(data)
    }
    func select(root: URL, authority: Authority, chosen: URL?) throws -> [[String:Any]] {
        // Only the four explicitly release-approved synthetic files. Never
        // read real media, scan a user directory or accept a path from Core.
        let folder = root.appendingPathComponent("fixture-"+authority.association_id,isDirectory:true)
        if authority.mode == "initial" {
            guard let chosen = chosen, !exists(folder) else { throw Refusal.occupied }
            try checkDir(chosen,privateMode:false)
            for row in sources {
                try verifyFile(chosen.appendingPathComponent(row.name),
                    Entry(bytes:UInt64(row.size_bytes),sha256:row.sha256,executable:false),privateMode:false)
            }
            try createPrivateDirectory(folder)
            for row in sources {
                let dst=folder.appendingPathComponent(row.name)
                let pin=Entry(bytes:UInt64(row.size_bytes),sha256:row.sha256,executable:false)
                try verifyFile(chosen.appendingPathComponent(row.name),pin,privateMode:false,copyingTo:dst)
                try verifyFile(dst,pin,privateMode:true)
            }
            try syncDirectory(folder);try syncDirectory(root)
        } else {
            guard chosen == nil else { throw Refusal.integrity }
            try checkDir(folder,privateMode:true)
        }
        let actual = try seedInventory(folder,privateMode:true)
        guard actual == SeedInventory(files:Set(sources.map({$0.name})),directories:[]) else { throw Refusal.integrity }
        return try sources.map { row in
            let p=folder.appendingPathComponent(row.name)
            try verifyFile(p,Entry(bytes:UInt64(row.size_bytes),sha256:row.sha256,executable:false),privateMode:true)
            return ["path":p.path,"kind":row.kind,"sha256":row.sha256,"size_bytes":row.size_bytes]
        }
    }
}
func withInstallationLock<T>(_ root: URL, _ body: () throws -> T) throws -> T {
    let state=root.appendingPathComponent("state",isDirectory:true)
    try checkDir(state,privateMode:true)
    let path=state.appendingPathComponent("companion.lock")
    let fd=open(path.path,O_RDWR|O_NOFOLLOW)
    guard fd>=0 else { throw Refusal.custody }
    defer { close(fd) }
    var st=stat()
    guard fstat(fd,&st)==0, st.st_mode&S_IFMT==S_IFREG, st.st_uid==getuid(),
          st.st_nlink==1, st.st_size==1, st.st_mode&0o777==0o600,
          flock(fd,LOCK_EX|LOCK_NB)==0 else { throw Refusal.stopped }
    let current=try info(path)
    guard st.st_ino==current.st_ino,st.st_dev==current.st_dev else { throw Refusal.custody }
    return try body()
}
struct Ticket: Codable {
    let schema: Int
    let scope: String
    let window_id: String
    let nonce: String
    let recipe_commit: String
    let recipe_tree: String
    let profile_sha256: String
    let manifest_sha256: String
    let seal_sha256: String
    let close_at: Int
    let issued_at: Int
    let expires_at: Int
    let authority: Authority
    static func authenticated(_ data: Data, signature: Data, release: Release, candidate: Candidate, challenge: Challenge, now: Int) throws -> Ticket {
        try challenge.validate(release: release, candidate: candidate)
        guard data.count <= 16384, signature.count == 64,
              let value = release.session_authority_public_key,
              let key = Data(base64Encoded: value),
              let verifier = try? Curve25519.Signing.PublicKey(rawRepresentation: key),
              verifier.isValidSignature(signature, for: data) else { throw Refusal.unavailable }
        let raw=try exactObject(JSONSerialization.jsonObject(with:data),
            ["schema","scope","window_id","nonce","recipe_commit","recipe_tree","profile_sha256","manifest_sha256","seal_sha256","close_at","issued_at","expires_at","authority"])
        let t = try JSONDecoder().decode(Ticket.self, from: data)
        guard t.schema == 2, t.scope == release.scope, uuid4(t.window_id), t.nonce == challenge.nonce,
              t.recipe_commit == release.recipe_commit, t.recipe_tree == release.recipe_tree,
              t.profile_sha256 == release.profile_sha256, t.manifest_sha256 == candidate.manifest_sha256,
              t.seal_sha256 == candidate.seal_sha256,
              t.issued_at > 0, t.issued_at <= now, now < t.expires_at, t.expires_at <= t.close_at - 360,
              t.close_at > now + 360, t.close_at <= now + 3600 else { throw Refusal.unavailable }
        try t.authority.validate(raw["authority"]!)
        return t
    }
    var configName: String { "session-\(nonce).json" }
    func config(_ sources: [[String:Any]]) throws -> Data {
        // Authority projection is signed; only the local, approved fixture
        // selection contributes paths. No client-supplied digest is signed.
        var out=try JSONSerialization.jsonObject(with:JSONEncoder().encode(authority)) as! [String:Any]
        out["schema"]=2;out["platform"]="darwin";out["close_at"]=close_at;out["sources"]=sources
        out["admission"]=["window_id":window_id,"nonce":nonce]
        return try JSONSerialization.data(withJSONObject:out,options:[.sortedKeys])
    }
    func seal(root: URL, fixture: FixtureManifest, chosen: URL?) throws -> (URL,String) {
        try withInstallationLock(root) {
            let trust=root.appendingPathComponent("h43-trust",isDirectory:true)
            for (name,pin) in authority.anchors {
                guard sha(try readPrivate(trust.appendingPathComponent(name),limit:4096))==pin.pem_sha256 else { throw Refusal.integrity }
            }
            let path=trust.appendingPathComponent(configName)
            guard !exists(path) else { throw Refusal.occupied }
            // Fence before durable selection/config and never retry on
            // uncertain launch. NativePhysical checks sources again.
            try consume(root:root)
            let rows=try fixture.select(root:root,authority:authority,chosen:chosen)
            let bytes=try config(rows)
            try writeExclusive(bytes,to:path)
            try syncDirectory(trust)
            guard try readPrivate(path,limit:65536)==bytes else { throw Refusal.integrity }
            return (path,sha(bytes))
        }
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

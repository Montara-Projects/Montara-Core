import Foundation
import CryptoKit
import Darwin

// The release manifest is an authenticated resource of the signed .app.
// It is not downloaded from a mutable URL or accepted from user input.
enum Refusal: Error { case invalidRelease, incompatible, occupied, custody, integrity, unavailable, stopped }
struct Entry: Codable, Equatable {
    let bytes: UInt64
    let sha256: String
    let executable: Bool
}
struct Release: Codable {
    let schema: Int
    let scope: String
    let recipe_commit: String
    let recipe_tree: String
    let profile_sha256: String
    let closure_sha256: String
    let team_id: String
    let build_headroom_bytes: UInt64
    let files: [String: Entry]
    let directories: [String]
    // Absent until the already-authorized operational channel is agreed.
    // The .app never generates this key or trusts one from the ticket.
    let session_authority_public_key: String?
    var seedBytes: UInt64 { files.values.reduce(0) { $0 + $1.bytes } }
    var recipe: String { "updates/\(recipe_commit)/recipe" }
    var update: String { "updates/\(recipe_commit)" }
    var python: String { "runtime/bin/python3.12" }
    var prepare: String { recipe + "/release/companion-h4.3/mac_prepare.py" }
    var decision: String { update + "/mac-build-decision.json" }
    var provenance: String { update + "/song-core-provenance.json" }
    var coreWheel: String { update + "/core-wheel/montara_core-0.1.0-py3-none-any.whl" }
    func validate() throws {
        #if MONTARA_PRIVATE_QA
        guard schema == 2, team_id.isEmpty, session_authority_public_key != nil,
              privateMediaRows.allSatisfy({ files[$0.key] == $0.value }),
              Set(files.keys.filter { $0.hasPrefix("media/") }) == Set(privateMediaRows.keys),
              files[recipe + "/release/companion-h4.3/mac-graphical/private_media.py"] != nil else { throw Refusal.invalidRelease }
        #else
        guard schema == 1, team_id.range(of: "^[A-Z0-9]{10}$", options: .regularExpression) != nil else { throw Refusal.invalidRelease }
        #endif
        guard scope == "private-synthetic-macos-arm64",
              hex(recipe_commit, 40), hex(recipe_tree, 40), hex(profile_sha256, 64),
              hex(closure_sha256, 64),
              build_headroom_bytes >= 2 * 1024 * 1024 * 1024, build_headroom_bytes <= 12 * 1024 * 1024 * 1024,
              !files.isEmpty, files.count <= 100000,
              files[python]?.executable == true, files[prepare] != nil,
              files["mac-profile.json"]?.sha256 == profile_sha256,
              files[decision]?.sha256 == closure_sha256,
              files[provenance] != nil, files[coreWheel] != nil else { throw Refusal.invalidRelease }
        var total: UInt64 = 0
        for (path, row) in files {
            guard safeRelative(path), permitted(path), hex(row.sha256, 64), row.bytes <= 2 * 1024 * 1024 * 1024 else { throw Refusal.invalidRelease }
            let (n, overflow) = total.addingReportingOverflow(row.bytes)
            guard !overflow, n <= 12 * 1024 * 1024 * 1024 else { throw Refusal.invalidRelease }
            total = n
        }
        let names = Set(files.keys)
        let dirs = Set(directories)
        guard dirs.count == directories.count, dirs.count <= 100000,
              names.isDisjoint(with: dirs),
              dirs.allSatisfy({ safeRelative($0) && permittedDirectory($0) }) else { throw Refusal.invalidRelease }
        var folded: [String: String] = [:]
        for path in names.union(dirs) {
            var parts = path.split(separator: "/").map(String.init)
            while !parts.isEmpty {
                let p = parts.joined(separator: "/")
                let k = p.precomposedStringWithCanonicalMapping.lowercased()
                if let other = folded[k], other != p { throw Refusal.invalidRelease }
                folded[k] = p
                parts.removeLast()
                if !parts.isEmpty && !dirs.contains(parts.joined(separator: "/")) { throw Refusal.invalidRelease }
            }
        }
        if let key = session_authority_public_key {
            guard let raw = Data(base64Encoded: key), raw.count == 32,
                  (try? Curve25519.Signing.PublicKey(rawRepresentation: raw)) != nil else { throw Refusal.invalidRelease }
        }
    }
    func permittedDirectory(_ path: String) -> Bool {
        let roots = ["runtime", "media", "git", "notices", "wheels", "checkouts/renderer",
                     "checkouts/engine", "checkouts/mix-wrapper-h43", "checkouts/mixer-h43", recipe]
        return path == update + "/core-wheel" || roots.contains { $0 == path || $0.hasPrefix(path + "/") || path.hasPrefix($0 + "/") }
    }
    func permitted(_ path: String) -> Bool {
        path == "mac-profile.json" || path == decision || path == provenance || path == coreWheel ||
        [ "runtime/", "media/", "git/", "notices/", "wheels/",
          "checkouts/renderer/", "checkouts/engine/", "checkouts/mix-wrapper-h43/", "checkouts/mixer-h43/", recipe + "/" ].contains { path.hasPrefix($0) }
    }
    func args(root: URL, mode: String) -> [String] {
        ["-I", "-B", root.appendingPathComponent(prepare).path,
         "--root", root.path, "--recipe-commit", recipe_commit, "--recipe-tree", recipe_tree,
         "--profile-sha256", profile_sha256, "--core-manifest-sha256", files[provenance]?.sha256 ?? "", "--mode", mode]
    }
}
func hex(_ s: String, _ count: Int) -> Bool {
    s.utf8.count == count && s.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
}
func safeRelative(_ s: String) -> Bool {
    !s.isEmpty && !s.hasPrefix("/") && !s.contains("\\") &&
    s.utf8.count <= 1024 && !s.unicodeScalars.contains { $0.value < 32 || $0.value == 127 } &&
    s.split(separator: "/", omittingEmptySubsequences: false).allSatisfy { !$0.isEmpty && $0 != "." && $0 != ".." }
}
func sha(_ data: Data) -> String { SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined() }
func info(_ url: URL) throws -> stat {
    var st = stat()
    guard lstat(url.path, &st) == 0 else { throw Refusal.custody }
    return st
}
func exists(_ url: URL) -> Bool {
    var st = stat()
    return lstat(url.path, &st) == 0 || errno != ENOENT
}
func checkDir(_ url: URL, privateMode: Bool) throws {
    let st = try info(url)
    guard st.st_mode & S_IFMT == S_IFDIR,
          url.resolvingSymlinksInPath().standardizedFileURL.path == url.standardizedFileURL.path else { throw Refusal.custody }
    if privateMode {
        guard st.st_uid == getuid(), st.st_mode & 0o777 == 0o700 else { throw Refusal.custody }
    }
}
func readPrivate(_ url: URL, limit: Int) throws -> Data {
    try checkDir(url.deletingLastPathComponent(), privateMode: true)
    let st = try info(url)
    guard st.st_mode & S_IFMT == S_IFREG, st.st_uid == getuid(),
          st.st_mode & 0o077 == 0, st.st_nlink == 1, st.st_size > 0, st.st_size <= limit else { throw Refusal.custody }
    let fd = open(url.path, O_RDONLY | O_NOFOLLOW)
    guard fd >= 0 else { throw Refusal.custody }
    let stream = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
    defer { try? stream.close() }
    var observed = stat()
    guard fstat(fd, &observed) == 0, observed.st_ino == st.st_ino, observed.st_dev == st.st_dev else { throw Refusal.custody }
    guard let data = try stream.read(upToCount: limit + 1), data.count == Int(st.st_size) else { throw Refusal.custody }
    return data
}
func createPrivateDirectory(_ url: URL) throws {
    guard mkdir(url.path, 0o700) == 0 else { throw Refusal.occupied }
    try checkDir(url, privateMode: true)
}
func writeExclusive(_ data: Data, to url: URL, mode: mode_t = 0o600) throws {
    let fd = open(url.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, mode)
    guard fd >= 0 else { throw Refusal.occupied }
    let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
    defer { try? handle.close() }
    try handle.write(contentsOf: data)
    guard fsync(fd) == 0 else { throw Refusal.custody }
}
func syncDirectory(_ url: URL) throws {
    let fd = open(url.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW)
    guard fd >= 0 else { throw Refusal.custody }
    defer { close(fd) }
    if fsync(fd) != 0 && errno != EINVAL { throw Refusal.custody }
}
func ensureParents(_ path: String, under root: URL) throws {
    var current = root
    for part in path.split(separator: "/").dropLast() {
        current.appendPathComponent(String(part), isDirectory: true)
        if !exists(current) { try createPrivateDirectory(current) }
        try checkDir(current, privateMode: true)
    }
}
func verifyFile(_ url: URL, _ row: Entry, privateMode: Bool, copyingTo dst: URL? = nil) throws {
    let st = try info(url)
    guard st.st_mode & S_IFMT == S_IFREG, st.st_nlink == 1, st.st_size >= 0,
          UInt64(st.st_size) == row.bytes, (st.st_mode & 0o111 != 0) == row.executable,
          url.resolvingSymlinksInPath().standardizedFileURL.path == url.standardizedFileURL.path else { throw Refusal.integrity }
    if privateMode { guard st.st_uid == getuid(), st.st_mode & 0o077 == 0 else { throw Refusal.custody } }
    let fd = open(url.path, O_RDONLY | O_NOFOLLOW)
    guard fd >= 0 else { throw Refusal.custody }
    let input = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
    defer { try? input.close() }
    var observed = stat()
    guard fstat(fd, &observed) == 0, observed.st_dev == st.st_dev, observed.st_ino == st.st_ino else { throw Refusal.custody }
    var output: FileHandle?
    if let dst = dst {
        let out = open(dst.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, row.executable ? 0o700 : 0o600)
        guard out >= 0 else { throw Refusal.occupied }
        output = FileHandle(fileDescriptor: out, closeOnDealloc: true)
    }
    defer { try? output?.close() }
    var hash = SHA256(); var size: UInt64 = 0
    while let chunk = try input.read(upToCount: 1024 * 1024), !chunk.isEmpty {
        size += UInt64(chunk.count)
        guard size <= row.bytes else { throw Refusal.integrity }
        hash.update(data: chunk)
        try output?.write(contentsOf: chunk)
    }
    guard size == row.bytes, hash.finalize().map({ String(format: "%02x", $0) }).joined() == row.sha256 else { throw Refusal.integrity }
    if let output = output { guard fsync(output.fileDescriptor) == 0 else { throw Refusal.custody } }
}
func safeEnvironment(home: URL) -> [String: String] {
    ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "HOME": home.path, "TMPDIR": NSTemporaryDirectory(),
     "LANG": "en_US.UTF-8", "LC_ALL": "C", "PYTHONDONTWRITEBYTECODE": "1",
     "PIP_CONFIG_FILE": "/dev/null", "PIP_NO_INDEX": "1", "GIT_CONFIG_NOSYSTEM": "1",
     "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_OPTIONAL_LOCKS": "0", "GIT_TERMINAL_PROMPT": "0"]
}
struct Candidate: Codable {
    let format: Int
    let manifest_sha256: String
    let seal_sha256: String
    let recipe_commit: String
    let recipe_tree: String
    let scope: String
    let activation: String
    func validate(_ release: Release) throws {
        guard format == 6, hex(manifest_sha256, 64), hex(seal_sha256, 64), recipe_commit == release.recipe_commit,
              recipe_tree == release.recipe_tree, scope == release.scope, activation == "NOT_AUTHORIZED" else { throw Refusal.integrity }
    }
}

struct SeedInventory: Equatable {
    let files: Set<String>
    let directories: Set<String>
}
func seedInventory(_ folder: URL, privateMode: Bool) throws -> SeedInventory {
    // Foundation directory enumerators may return a differently spelled
    // absolute path (/var vs /private/var). Walk relative names under the
    // already validated directory instead of accepting an absolute alias.
    try checkDir(folder, privateMode: privateMode)
    var stack: [(URL, String)] = [(folder, "")]
    var files = Set<String>(), dirs = Set<String>()
    while let (parent, prefix) = stack.popLast() {
        for name in try FileManager.default.contentsOfDirectory(atPath: parent.path) {
            let rel = prefix.isEmpty ? name : prefix + "/" + name
            guard safeRelative(rel), !name.contains("/") else { throw Refusal.integrity }
            let url = parent.appendingPathComponent(name)
            let st = try info(url)
            if st.st_mode & S_IFMT == S_IFDIR {
                try checkDir(url, privateMode: privateMode)
                guard dirs.insert(rel).inserted, dirs.count <= 100000 else { throw Refusal.integrity }
                stack.append((url, rel))
            } else {
                guard st.st_mode & S_IFMT == S_IFREG, st.st_nlink == 1,
                      files.insert(rel).inserted, files.count <= 100000 else { throw Refusal.custody }
            }
        }
    }
    return SeedInventory(files: files, directories: dirs)
}
func stageDirectories(_ directories: [String], under root: URL) throws {
    // All paths come from the already authenticated and validated inventory.
    // Preserve empty directories (e.g. Git refs) as well as file parents.
    for rel in directories.sorted() {
        guard safeRelative(rel) else { throw Refusal.invalidRelease }
        let dir = root.appendingPathComponent(rel, isDirectory: true)
        try checkDir(dir.deletingLastPathComponent(), privateMode: true)
        try createPrivateDirectory(dir)
        try syncDirectory(dir.deletingLastPathComponent())
    }
}

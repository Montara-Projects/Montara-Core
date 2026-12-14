import Foundation
import CoreFoundation
import Security
import Darwin

#if MONTARA_PRIVATE_QA
let privateMediaRows = [
    "media/ffmpeg": Entry(bytes: 66848272, sha256: "bc18dd239c4e699e080f0d92d3707004a160da54e12f8d4946e4145080143d40", executable: true),
    "media/ffprobe": Entry(bytes: 66656944, sha256: "9f0f5582b5d59c26279309b71fa8d7e2cec23910a2dfb0212e6724f2e18a521d", executable: true)
]
func privateCodeIntegrity(_ code: SecStaticCode) throws {
    guard SecStaticCodeCheckValidity(code, SecCSFlags(rawValue: UInt32(kSecCSStrictValidate | kSecCSCheckNestedCode | kSecCSCheckAllArchitectures)), nil) == errSecSuccess else {
        throw Refusal.invalidRelease
    }
    var details: CFDictionary?
    guard SecCodeCopySigningInformation(code, SecCSFlags(rawValue: UInt32(kSecCSSigningInformation)), &details) == errSecSuccess,
          let values = details as? [String: Any],
          let flags = values[kSecCodeInfoFlags as String] as? NSNumber,
          flags.uint32Value & 0x2 != 0 else { throw Refusal.invalidRelease }
}
func verifyPrivateSeedWithoutMedia(_ r: Release, root: URL) throws {
    let absent = Set(privateMediaRows.keys)
    let actual = try seedInventory(root, privateMode: true)
    guard actual == SeedInventory(files: Set(r.files.keys).subtracting(absent), directories: Set(r.directories)) else {
        throw Refusal.integrity
    }
    for (name,row) in r.files where !absent.contains(name) {
        try verifyFile(root.appendingPathComponent(name),row,privateMode:true)
    }
}
func readExternalApproval(_ url: URL) throws -> Data {
    let st = try info(url)
    guard st.st_mode & S_IFMT == S_IFREG, st.st_nlink == 1, st.st_size > 0, st.st_size <= 49152,
          url.resolvingSymlinksInPath().standardizedFileURL.path == url.standardizedFileURL.path else { throw Refusal.integrity }
    let fd = open(url.path, O_RDONLY | O_NOFOLLOW)
    guard fd >= 0 else { throw Refusal.custody }
    let stream = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
    defer { try? stream.close() }
    var opened = stat()
    guard fstat(fd,&opened) == 0, opened.st_ino == st.st_ino, opened.st_dev == st.st_dev,
          opened.st_size == st.st_size,
          let raw = try stream.read(upToCount: 49153), raw.count == Int(st.st_size) else { throw Refusal.integrity }
    return raw
}
struct PrivateApproval {
    let descriptor: Data
    let signature: Data
    let anchors: [String:Data]
    static func decode(_ raw: Data) throws -> PrivateApproval {
        guard raw.count > 0, raw.count <= 49152 else { throw Refusal.integrity }
        let o = try exactObject(JSONSerialization.jsonObject(with:raw),
            ["schema","descriptor_b64","signature_b64","server_ca_b64","client_ca_b64"])
        // Exact compact sorted JSON; rejects duplicate keys, alternate
        // encodings and extra data instead of accepting ambiguous envelopes.
        guard try JSONSerialization.data(withJSONObject:o,options:[.sortedKeys,.withoutEscapingSlashes]) == raw else {
            throw Refusal.integrity
        }
        guard let n=o["schema"] as? NSNumber, CFGetTypeID(n) != CFBooleanGetTypeID(), n.intValue == 1, n.doubleValue == 1 else { throw Refusal.integrity }
        func blob(_ field: String, _ max: Int) throws -> Data {
            guard let s=o[field] as? String, let data=Data(base64Encoded:s),
                  !data.isEmpty, data.count <= max, data.base64EncodedString() == s else { throw Refusal.integrity }
            return data
        }
        let descriptor=try blob("descriptor_b64",16384)
        let signature=try blob("signature_b64",64)
        guard signature.count == 64 else { throw Refusal.integrity }
        return PrivateApproval(descriptor:descriptor,signature:signature,
            anchors:["server-ca.pem":try blob("server_ca_b64",4096),"client-ca.pem":try blob("client_ca_b64",4096)])
    }
    func validateAnchors(_ pins: [String:AnchorPin]) throws {
        guard Set(anchors.keys) == Set(pins.keys), pins.count == 2 else { throw Refusal.integrity }
        for (name,raw) in anchors {
            guard let pin=pins[name], sha(raw) == pin.pem_sha256,
                  let string=String(data:raw,encoding:.ascii) else { throw Refusal.integrity }
            let lines=string.trimmingCharacters(in:.newlines).components(separatedBy:.newlines).filter { !$0.isEmpty }
            guard lines.count >= 3, lines.first == "-----BEGIN CERTIFICATE-----", lines.last == "-----END CERTIFICATE-----",
                  let der=Data(base64Encoded:lines.dropFirst().dropLast().joined()),
                  sha(der) == pin.der_sha256, SecCertificateCreateWithData(nil,der as CFData) != nil else { throw Refusal.integrity }
        }
        guard pins["server-ca.pem"]!.der_sha256 != pins["client-ca.pem"]!.der_sha256 else { throw Refusal.integrity }
        // NativePhysical still enforces CA role, validity, service and TLS.
    }
    func installAnchors(root: URL, ticket: Ticket) throws {
        try validateAnchors(ticket.authority.anchors)
        try withInstallationLock(root) {
            let trust=root.appendingPathComponent("h43-trust",isDirectory:true)
            try checkDir(trust,privateMode:true)
            for (name,raw) in anchors {
                let p=trust.appendingPathComponent(name)
                if exists(p) { guard try readPrivate(p,limit:4096)==raw else { throw Refusal.integrity } }
            }
            for (name,raw) in anchors.sorted(by:{$0.key<$1.key}) {
                let p=trust.appendingPathComponent(name)
                if !exists(p) { try writeExclusive(raw,to:p) }
                guard try readPrivate(p,limit:4096)==raw else { throw Refusal.integrity }
            }
            try syncDirectory(trust)
        }
    }
}
#endif

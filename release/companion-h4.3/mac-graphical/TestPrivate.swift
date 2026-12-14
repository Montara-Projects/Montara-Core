import Foundation
import CryptoKit
import Darwin

@main struct PrivateTests {
    static func denied(_ body: () throws -> Void) {
        do { try body(); fatalError("unexpected admission") } catch { }
    }
    static func main() throws {
        umask(0o077)
        let args=CommandLine.arguments
        let pem1=try Data(contentsOf:URL(fileURLWithPath:args[1]))
        let pem2=try Data(contentsOf:URL(fileURLWithPath:args[2]))
        func pin(_ pem:Data) -> AnchorPin {
            let str=String(data:pem,encoding:.ascii)!
            let der=Data(base64Encoded:str.split(whereSeparator:\.isNewline).dropFirst().dropLast().joined())!
            return AnchorPin(pem_sha256:sha(pem),der_sha256:sha(der))
        }
        let pins=["server-ca.pem":pin(pem1),"client-ca.pem":pin(pem2)]
        let key=Curve25519.Signing.PrivateKey()
        let commit=String(repeating:"a",count:40),tree=String(repeating:"b",count:40)
        let digest=String(repeating:"c",count:64)
        let recipe="updates/\(commit)/recipe"
        var rows=privateMediaRows
        for path in ["runtime/bin/python3.12",recipe+"/release/companion-h4.3/mac_prepare.py",
                     recipe+"/release/companion-h4.3/mac-graphical/private_media.py","mac-profile.json",
                     "updates/\(commit)/mac-build-decision.json"] {
            rows[path]=Entry(bytes:1,sha256:digest,executable:path=="runtime/bin/python3.12")
        }
        var dirs=Set<String>()
        for path in rows.keys {
            var pieces=path.split(separator:"/").map(String.init);pieces.removeLast()
            while !pieces.isEmpty { dirs.insert(pieces.joined(separator:"/"));pieces.removeLast() }
        }
        func release(_ schema:Int,_ team:String,_ values:[String:Entry]) -> Release {
            Release(schema:schema,scope:"private-synthetic-macos-arm64",recipe_commit:commit,recipe_tree:tree,
                    profile_sha256:digest,closure_sha256:digest,team_id:team,build_headroom_bytes:3*1024*1024*1024,
                    files:values,directories:dirs.sorted(),session_authority_public_key:key.publicKey.rawRepresentation.base64EncodedString())
        }
        let r=release(2,"",rows)
        try r.validate()
        denied { try release(1,"ABCDEFGHIJ",rows).validate() }
        denied { try release(2,"ABCDEFGHIJ",rows).validate() }
        var wrong=rows;wrong["media/ffmpeg"]=Entry(bytes:1,sha256:digest,executable:true)
        denied { try release(2,"",wrong).validate() }
        let candidate=Candidate(format:6,manifest_sha256:digest,seal_sha256:digest,recipe_commit:commit,
                                recipe_tree:tree,scope:r.scope,activation:"NOT_AUTHORIZED")
        let root=URL(fileURLWithPath:NSTemporaryDirectory()).resolvingSymlinksInPath().appendingPathComponent(UUID().uuidString)
        try createPrivateDirectory(root)
        defer { try? FileManager.default.removeItem(at:root) }
        let state=root.appendingPathComponent("state")
        try createPrivateDirectory(state)
        try writeExclusive(Data("0".utf8),to:state.appendingPathComponent("companion.lock"))
        let trust=root.appendingPathComponent("h43-trust")
        try createPrivateDirectory(trust)
        let challenge=try Challenge.local(root:root,release:r,candidate:candidate)
        let second=try Challenge.local(root:root,release:r,candidate:candidate)
        guard challenge==second else { fatalError("nonce changed") }
        let authority=Authority(environment:"h43-physical",owner:"11111111-1111-4111-8111-111111111111",
            project:"22222222-2222-4222-8222-222222222222",association_id:"33333333-3333-4333-8333-333333333333",
            mode:"initial",device_id:nil,origin:"https://montara.test",host:"127.0.0.1",port:443,
            service_name:"montara.test",service_port:443,pilot_endpoint:nil,anchors:pins)
        let now=Int(Date().timeIntervalSince1970)
        let ticket=Ticket(schema:2,scope:r.scope,window_id:"44444444-4444-4444-8444-444444444444",nonce:challenge.nonce,
            recipe_commit:commit,recipe_tree:tree,profile_sha256:digest,manifest_sha256:digest,seal_sha256:digest,
            close_at:now+1200,issued_at:now-1,expires_at:now+600,authority:authority)
        let raw=try JSONEncoder().encode(ticket),sig=try key.signature(for:raw)
        var object:[String:Any]=["schema":1,"descriptor_b64":raw.base64EncodedString(),
            "signature_b64":sig.base64EncodedString(),"server_ca_b64":pem1.base64EncodedString(),
            "client_ca_b64":pem2.base64EncodedString()]
        func envelope(_ o:[String:Any]) throws -> PrivateApproval {
            try PrivateApproval.decode(JSONSerialization.data(withJSONObject:o,options:[.sortedKeys,.withoutEscapingSlashes]))
        }
        let e=try envelope(object)
        let t=try Ticket.authenticated(e.descriptor,signature:e.signature,release:r,candidate:candidate,challenge:challenge,now:now)
        try e.installAnchors(root:root,ticket:t)
        try e.installAnchors(root:root,ticket:t)
        guard try readPrivate(trust.appendingPathComponent("server-ca.pem"),limit:4096)==pem1 else { fatalError("anchor") }
        var bad=object;bad["server_ca_b64"]=pem2.base64EncodedString()
        denied { try envelope(bad).installAnchors(root:root,ticket:t) }
        bad=object;bad["signature_b64"]=Data(repeating:1,count:64).base64EncodedString()
        let invalid=try envelope(bad)
        denied { _=try Ticket.authenticated(invalid.descriptor,signature:invalid.signature,release:r,candidate:candidate,challenge:challenge,now:now) }
        bad=object;bad["extra"]="path"
        denied { _=try envelope(bad) }
        bad=object;bad["schema"]=true
        denied { _=try envelope(bad) }
        let canonical=try JSONSerialization.data(withJSONObject:object,options:[.sortedKeys,.withoutEscapingSlashes])
        let duplicated=Data(("{\"schema\":1,"+String(data:canonical,encoding:.utf8)!.dropFirst()).utf8)
        denied { _=try PrivateApproval.decode(duplicated) }
        denied { _=try Ticket.authenticated(raw,signature:sig,release:r,candidate:candidate,challenge:challenge,now:now+601) }
        let before=try readPrivate(trust.appendingPathComponent("server-ca.pem"),limit:4096)
        guard before==pem1 else { fatalError("overwrite") }
        print("MAC_PRIVATE_SESSION=PASS SCHEMA_SEPARATION PERSISTENT_NONCE REAL_SIGNATURE DER_PINS NO_OVERWRITE WRONG_SIGNATURE_EXPIRED_EXTRA_DENIED")
    }
}

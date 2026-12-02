"""Focal issuer tests only, no Core, pairing, Companion runtime or AV."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime,timezone
from hashlib import sha256
from pathlib import Path
import base64
import json
import os
import socket
import ssl
import sys
import threading
import time
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec,rsa
from cryptography.x509.oid import ExtendedKeyUsageOID,NameOID
from issuer import LabIssuer,IssuerError,digest_spki
from lab import credential_lab,private_write

# Reuse accepted H3.9a helpers, not its focal gate.
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"remote_h39_lab"))
from route_lab import route_lab
from metrics import resource_sample,resource_delta

def need(ok,message):
    if not ok:raise RuntimeError(message)

def emit(key,obj):
    print(key+"="+json.dumps(obj,sort_keys=True,separators=(",",":")),flush=True)

def csr_for(key,*,subject=None,extension=None,algorithm=None):
    builder=x509.CertificateSigningRequestBuilder().subject_name(x509.Name([]) if subject is None else subject)
    if extension is not None:builder=builder.add_extension(extension,critical=False)
    return builder.sign(key,algorithm or hashes.SHA256()).public_bytes(serialization.Encoding.PEM).decode("ascii")

def refused(action):
    try:action()
    except IssuerError:return
    raise RuntimeError("issuer accepted invalid input")

def validate(result,key,issuer,expiry):
    need(set(result)=={"certificate","certificate_sha256","spki_sha256","expires_at"},"issuer result shape")
    leaf=x509.load_pem_x509_certificate(result["certificate"].encode("ascii"))
    ca=x509.load_pem_x509_certificate(issuer.ca_pem.encode("ascii"))
    ca.public_key().verify(leaf.signature,leaf.tbs_certificate_bytes,ec.ECDSA(leaf.signature_hash_algorithm))
    need(leaf.issuer==ca.subject and not leaf.extensions.get_extension_for_class(x509.BasicConstraints).value.ca,
         "issuer or basic constraints")
    ku=leaf.extensions.get_extension_for_class(x509.KeyUsage).value
    need(ku.digital_signature and not ku.key_cert_sign and not ku.crl_sign,"client key usage")
    need(list(leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value)==[ExtendedKeyUsageOID.CLIENT_AUTH],
         "client EKU")
    need(leaf.subject==x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"Montara experimental device")]),
         "neutral subject")
    try:leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    except x509.ExtensionNotFound:pass
    else:raise RuntimeError("unexpected SAN")
    need(result["spki_sha256"]==digest_spki(key.public_key())==digest_spki(leaf.public_key()),"SPKI mismatch")
    need(result["certificate_sha256"]==leaf.fingerprint(hashes.SHA256()).hex(),"DER fingerprint mismatch")
    need(result["expires_at"]==expiry==int(leaf.not_valid_after_utc.timestamp())
        and leaf.not_valid_after_utc<=ca.not_valid_after_utc,"expiry mismatch")
    return leaf

def issuer_checks(lab):
    issuer=lab["issuer"];now=lab["now"];expiry=now+86400
    first=ec.generate_private_key(ec.SECP256R1())
    second=ec.generate_private_key(ec.SECP256R1())
    req1=csr_for(first);req2=csr_for(second,subject=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"untrusted-request")]))
    for key,req in ((first,req1),(second,req2)):
        need(issuer.inspect(req)==digest_spki(key.public_key()),"inspect SPKI")
    one=issuer.issue(req1,now=now,expires_at=expiry);two=issuer.issue(req2,now=now,expires_at=expiry)
    a=validate(one,first,issuer,expiry);b=validate(two,second,issuer,expiry)
    need(a.serial_number!=b.serial_number and one["certificate_sha256"]!=two["certificate_sha256"]
         and one["spki_sha256"]!=two["spki_sha256"],"rotation keys not distinct")
    # Change one byte of signature DER; CSR must not be trusted.
    der=bytearray(x509.load_pem_x509_csr(req1.encode()).public_bytes(serialization.Encoding.DER));der[-1]^=1
    broken="-----BEGIN CERTIFICATE REQUEST-----\n"+base64.encodebytes(der).decode()+"-----END CERTIFICATE REQUEST-----\n"
    bad=(req1+req2,req1+"trailing",req1.replace("CERTIFICATE REQUEST","NEW CERTIFICATE REQUEST"),
         "X"*8193,b"not-text",broken,csr_for(first,extension=x509.BasicConstraints(ca=True,path_length=0)),
         csr_for(first,extension=x509.SubjectAlternativeName([x509.DNSName("other.invalid")])),
         csr_for(ec.generate_private_key(ec.SECP384R1())),csr_for(rsa.generate_private_key(public_exponent=65537,key_size=2048)),
         csr_for(first,algorithm=hashes.SHA384()))
    for value in bad:
        refused(lambda:issuer.inspect(value))
        refused(lambda:issuer.issue(value,now=now,expires_at=expiry))
    for start,end in ((now,now),(now,now+86401),(now-61,now),(issuer.ca_expires_at-10,issuer.ca_expires_at+1),
                      (issuer.ca_expires_at,issuer.ca_expires_at+1),(True,expiry)):
        refused(lambda:issuer.issue(req1,now=start,expires_at=end))
    # Exact upper CA boundary is allowed, but never silently reduced.
    edge=issuer.issue(req1,now=issuer.ca_expires_at-60,expires_at=issuer.ca_expires_at)
    validate(edge,first,issuer,issuer.ca_expires_at)
    need(not any("ca" in p.name and p.suffix==".key" for p in lab["root"].rglob("*")),"CA key file found")
    emit("H39B_ISSUER_CHECKS",{"csr_rejections_each_entry":len(bad),"time_rejections":6,"distinct_keys":True,
         "neutral_subject":True,"exact_expiry":True,"ca_bound":True,"client_eku":True,
         "signature_verified":True,"no_ca_key_file":True})
    return ((first,one),(second,two))

def tls_proof(lab,issued):
    # Only the certificate and matching local key reach the TLS client.
    # This proves cryptographic usability, NOT Core activation/revocation.
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version=ssl.TLSVersion.TLSv1_2
    ctx.verify_mode=ssl.CERT_REQUIRED
    ctx.load_cert_chain(lab["server_cert"],lab["server_key"])
    ctx.load_verify_locations(cafile=str(lab["client_ca"]))
    expected=[x[1]["certificate_sha256"] for x in issued]
    observed=[];errors=[]
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1",0));listener.listen(4);listener.settimeout(5)
        def accept():
            try:
                for _ in range(2):
                    raw,_=listener.accept()
                    with raw:
                        raw.settimeout(5)
                        with ctx.wrap_socket(raw,server_side=True) as tls:
                            observed.append(sha256(tls.getpeercert(binary_form=True)).hexdigest())
                            need(tls.recv(1)==b"C","proof byte")
                            tls.sendall(b"A")
            except Exception:errors.append(True)
        thread=threading.Thread(target=accept);thread.start()
        try:
            with route_lab(listener.getsockname(),service_name=lab["service_name"]) as (direct,relayroute,relay):
                for i,(route,(key,result)) in enumerate(zip((direct,relayroute),issued)):
                    folder=lab["root"]/("device-"+str(i));folder.mkdir(mode=0o700)
                    cert=private_write(folder/"client.crt",result["certificate"].encode())
                    path=private_write(folder/"client.key",key.private_bytes(serialization.Encoding.PEM,
                        serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
                    client=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT);client.minimum_version=ssl.TLSVersion.TLSv1_2
                    client.hostname_checks_common_name=False
                    client.load_verify_locations(cafile=str(lab["server_ca"]))
                    client.load_cert_chain(cert,path)
                    with socket.create_connection((route.host,route.port),timeout=5) as raw:
                        with client.wrap_socket(raw,server_hostname=route.service_name) as tls:
                            tls.sendall(b"C");need(tls.recv(1)==b"A","proof response")
        finally:thread.join(12)
        need(not thread.is_alive() and not errors and observed==expected,"TLS possession proof")
    emit("H39B_TLS_PROOF",{"initial_direct":True,"new_key_relay":True,"peer_der_matches":True,
         "separate_server_client_ca":lab["server_ca"].read_bytes()!=lab["client_ca"].read_bytes(),
         "scope":"synthetic TLS only; old certificate retirement is Core responsibility"})

def measure(lab,workers):
    # Per-worker unique CSR prepared outside timed phase. One inspect+issue
    # per request, two rounds; validates exact results after timing.
    issuer=lab["issuer"];now=int(time.time());expiry=now+86400
    inputs=[(k,csr_for(k)) for k in (ec.generate_private_key(ec.SECP256R1()) for _ in range(workers*2))]
    barrier=threading.Barrier(workers,timeout=10)
    def worker(i):
        barrier.wait();rows=[]
        for key,req in inputs[i*2:i*2+2]:
            t=time.monotonic_ns();spki=issuer.inspect(req);mid=time.monotonic_ns()
            result=issuer.issue(req,now=now,expires_at=expiry);end=time.monotonic_ns()
            rows.append((key,result,spki,mid-t,end-mid,end-t))
        return rows
    before=resource_sample()
    with ThreadPoolExecutor(max_workers=workers) as pool:
        rows=[row for batch in pool.map(worker,range(workers)) for row in batch]
    res=resource_delta(before,resource_sample())
    for key,result,spki,*_ in rows:
        need(spki==result["spki_sha256"],"load inspect")
        validate(result,key,issuer,expiry)
    need(len({x[1]["certificate_sha256"] for x in rows})==len(rows),"load cert collision")
    def stats(i):
        import math
        vals=sorted(row[i]/1e6 for row in rows)
        return {"samples":len(vals),"p95_ms":round(vals[math.ceil(.95*len(vals))-1],4),"max_ms":round(vals[-1],4)}
    res.update(workers=workers,issued=len(rows),inspect=stats(3),issue=stats(4),combined=stats(5),
               scope="issuer only; excludes Core/SQLite/OIDC/network, no claim of end-to-end deadline")
    need(res["combined"]["max_ms"]<2000,"issuer focal budget exceeded")
    return res

def main():
    need(os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted"
        and os.environ.get("RUNNER_OS")=="Linux" and os.geteuid()!=0,"hosted unprivileged Linux only")
    os.umask(0o077)
    with credential_lab() as lab:
        issued=issuer_checks(lab)
        tls_proof(lab,issued)
        for workers in (1,4,12):emit("H39B_ISSUER_LOAD",measure(lab,workers))
    need(not lab["root"].exists(),"fixture teardown")
    print("H39B_ISSUER_FOCAL_PASS; CORE_STARTS=0; AV_RENDERS=0; PUBLIC_PORTS=0; HOST_ACTIONS=0",flush=True)

if __name__=="__main__":main()

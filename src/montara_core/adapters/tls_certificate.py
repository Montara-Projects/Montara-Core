"""Remote laboratory service leaf SAN check; optional OIDC crypto extra.

Only certificate parsing lives here. TLS trust, peer authentication, SNI
and admission remain in the existing listener.
"""
from pathlib import Path

from montara_core.application.ports import StorageError


def require_service_dns_san(certfile,service_name):
    """Require a literal DNS SAN in the configured leaf, never CN or wildcard."""
    # Do not import optional crypto when importing the base Core wheel.
    try:
        from cryptography import x509
    except ImportError:
        raise StorageError("OIDC cryptography extra required") from None
    try:
        leaf=x509.load_pem_x509_certificate(Path(certfile).read_bytes())
        sans=leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        if service_name not in sans.get_values_for_type(x509.DNSName):
            raise ValueError()
    except (OSError,ValueError,x509.ExtensionNotFound):
        raise StorageError("invalid laboratory TLS service credential") from None

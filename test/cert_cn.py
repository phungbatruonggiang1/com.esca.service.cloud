"""Prints the CN of a PEM certificate (for test/integration.sh)."""
import sys
from cryptography import x509
from cryptography.x509.oid import NameOID

cert = x509.load_pem_x509_certificate(open(sys.argv[1], "rb").read())
print(cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value)

"""
httpx_pkcs12: Addon which activates PKCS12 certificates usage with HTTPX client.

This package provides utilities to load PKCS12 (.p12/.pfx) certificates and use them
with HTTPX HTTP client.
"""

import contextlib
from datetime import datetime, timezone
import os
import tempfile
from pathlib import Path
from ssl import PROTOCOL_TLS_CLIENT, SSLContext
from typing import cast

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat
from cryptography.hazmat.primitives.serialization.pkcs12 import (
    load_key_and_certificates,
)

__version__ = "3.0.1"


class CertificateError(Exception):
    """Exception raised for certificate-related issues."""
    pass


def _validate_certificate(cert: x509.Certificate | None) -> None:
    """
    Validate that a certificate exists and is within its validity window.
    
    Args:
        cert: The certificate to validate
        
    Raises:
        CertificateError: If certificate is None, not yet valid, or expired
    """
    if not cert:
        raise CertificateError("Invalid or missing certificate")

    now = datetime.now(timezone.utc)
    if cert.not_valid_before_utc > now:
        raise CertificateError(
            f"Certificate not valid before {cert.not_valid_before_utc.strftime('%Y-%m-%d %H:%M:%S UTC')}"
        )
    if cert.not_valid_after_utc < now:
        raise CertificateError(
            f"Certificate expired on {cert.not_valid_after_utc.strftime('%Y-%m-%d %H:%M:%S UTC')}"
        )


def create_ssl_context(
    pkcs12_data: bytes | str | Path,
    password: str | bytes | None = None,
    validate: bool = True,
) -> SSLContext:
    """
    Create an SSL context from PKCS12 data.
    
    Args:
        pkcs12_data: The PKCS12 certificate data or path to the certificate file
        password: The password to decrypt the PKCS12 data
        validate: Whether to validate certificate expiration
        
    Returns:
        SSLContext: The SSLContext object configured with the certificate
        
    Raises:
        CertificateError: If validation fails or the PKCS12 data lacks a private key/certificate
        ValueError: If input data is invalid
        IOError: If file operations fail
    """
    # Handle file paths and convert password to bytes
    if isinstance(pkcs12_data, str | Path):
        with open(pkcs12_data, 'rb') as f:
            pkcs12_data = f.read()
    
    password_bytes = None
    if password is not None:
        if isinstance(password, str):
            password_bytes = password.encode('utf-8')
        else:
            password_bytes = password
    
    # Load certificates from PKCS12 data
    private_key, cert, ca_certs = load_key_and_certificates(
        pkcs12_data, password_bytes
    )
    
    # A client-auth context needs both halves; fail here with a clear error
    # instead of an obscure SSL error at load/handshake time.
    if private_key is None:
        raise CertificateError("PKCS12 data contains no private key")
    if cert is None:
        raise CertificateError("PKCS12 data contains no certificate")

    if validate:
        _validate_certificate(cert)
    
    # Create and configure SSL context
    ssl_context = SSLContext(PROTOCOL_TLS_CLIENT)
    
    # SSLContext.load_cert_chain only accepts file paths, so the key+chain PEM
    # goes through a short-lived temp file (0600 via tempfile.mkstemp).
    # Residual risk: the key is unencrypted on disk for this brief window;
    # a crash/power loss in between can leave the file behind.
    temp_file_path: str | None = None
    try:
        with tempfile.NamedTemporaryFile(delete=False) as temp_file:
            temp_file_path = temp_file.name

            # Write private key (unencrypted PEM; see residual-risk note above)
            private_bytes = private_key.private_bytes(
                Encoding.PEM,
                PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
            temp_file.write(private_bytes)

            # Write certificate
            temp_file.write(cert.public_bytes(Encoding.PEM))

            # Write CA certificates if available
            for ca_cert in ca_certs or []:
                if validate:
                    _validate_certificate(ca_cert)
                temp_file.write(ca_cert.public_bytes(Encoding.PEM))

            temp_file.flush()

            # Load the certificate chain into the SSL context. No password:
            # the PEM written above is unencrypted.
            ssl_context.load_cert_chain(temp_file_path)
    finally:
        # Unlink only after the `with` block has closed the file: deleting an
        # open file fails on Windows (and the suppressed OSError would leak
        # the unencrypted key file).
        if temp_file_path is not None:
            with contextlib.suppress(OSError):
                os.unlink(temp_file_path)
    
    # PROTOCOL_TLS_CLIENT already defaults to check_hostname=True and
    # verify_mode=CERT_REQUIRED; nothing further to configure here.
    
    return ssl_context


def load_pkcs12_from_file(
    certificate_path: str | Path, 
    password: str | bytes | None = None,
    validate: bool = True
) -> SSLContext:
    """
    Create an SSL context from a PKCS12 certificate file.
    
    Args:
        certificate_path: Path to the PKCS12 certificate file
        password: Password to decrypt the PKCS12 data
        validate: Whether to validate certificate expiration
        
    Returns:
        SSLContext: The configured SSL context
    """
    return create_ssl_context(certificate_path, password, validate)


def get_certificate_info(
    pkcs12_data: bytes | str | Path,
    password: str | bytes | None = None
) -> tuple[datetime | None, datetime | None, str | None, list[str]]:
    """
    Extract and return information about the certificate in PKCS12 data.
    
    Args:
        pkcs12_data: The PKCS12 certificate data or path
        password: Password to decrypt the PKCS12 data
        
    Returns:
        Tuple containing:
        - Not valid before date
        - Not valid after date
        - Subject common name
        - List of subject alternative names
    """
    # Handle file paths and convert password to bytes
    if isinstance(pkcs12_data, str | Path):
        with open(pkcs12_data, 'rb') as f:
            pkcs12_data = f.read()
    
    password_bytes = None
    if password is not None:
        if isinstance(password, str):
            password_bytes = password.encode('utf-8')
        else:
            password_bytes = password
    
    # Load certificates from PKCS12 data
    _, cert, _ = load_key_and_certificates(pkcs12_data, password_bytes)
    
    if not cert:
        return None, None, None, []
    
    # Extract certificate information
    not_valid_before = cert.not_valid_before_utc
    not_valid_after = cert.not_valid_after_utc
    
    # Get common name from subject
    common_name: str | None = None
    for attribute in cert.subject:
        if attribute.oid == x509.NameOID.COMMON_NAME and isinstance(
            attribute.value, str
        ):
            common_name = attribute.value
            break
    
    # Get subject alternative names if extension exists. A malformed or
    # duplicated SAN extension raises instead of being silently swallowed
    # into a partial result.
    san_list: list[str] = []
    try:
        san_value = cast(
            x509.SubjectAlternativeName,
            cert.extensions.get_extension_for_oid(
                x509.ExtensionOID.SUBJECT_ALTERNATIVE_NAME
            ).value,
        )
    except x509.ExtensionNotFound:
        san_value = None
    if san_value is not None:
        for name in san_value:
            if isinstance(name, x509.DNSName):
                san_list.append(f"DNS:{name.value}")
            elif isinstance(name, x509.IPAddress):
                san_list.append(f"IP:{name.value}")
            elif isinstance(name, x509.RFC822Name):
                san_list.append(f"Email:{name.value}")
            elif isinstance(name, x509.UniformResourceIdentifier):
                san_list.append(f"URI:{name.value}")
    
    return not_valid_before, not_valid_after, common_name, san_list

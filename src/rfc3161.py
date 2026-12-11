"""RFC 3161 Timestamping and CMS/X.509 helpers built on asn1crypto."""

from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass
from datetime import datetime, timezone

from asn1crypto import cms, tsp, x509

HASH_ALG_SHA256 = "sha256"
SHA256_DIGEST_BYTES = 32
NONCE_BYTES = 8
TSP_VERSION_V1 = 1
TSR_GRANTED_STATUSES = frozenset({"granted", "granted_with_mods"})
EKU_TIME_STAMPING = "time_stamping"
CMS_CONTENT_TYPE_SIGNED_DATA = "signed_data"
CMS_CONTENT_TYPE_TST_INFO = "tst_info"
CMS_ATTR_MESSAGE_DIGEST = "message_digest"
SID_TYPE_ISSUER_AND_SERIAL = "issuer_and_serial_number"
SID_TYPE_SUBJECT_KEY_ID = "subject_key_identifier"


def build_timestamp_request(digest_sha256: bytes, cert_req: bool = False) -> tuple[bytes, int]:
    """Build an RFC 3161 TimeStampReq DER payload for a SHA-256 digest."""
    if len(digest_sha256) != SHA256_DIGEST_BYTES:
        raise ValueError(f"Expected {SHA256_DIGEST_BYTES}-byte SHA-256 digest")

    nonce = int.from_bytes(secrets.token_bytes(NONCE_BYTES), "big") | 1
    req = tsp.TimeStampReq(
        {
            "version": TSP_VERSION_V1,
            "message_imprint": {
                "hash_algorithm": {"algorithm": HASH_ALG_SHA256, "parameters": None},
                "hashed_message": digest_sha256,
            },
            "nonce": nonce,
            "cert_req": cert_req,
        }
    )
    return req.dump(), nonce


@dataclass(frozen=True)
class ParsedTsaResponse:
    """Parsed RFC 3161 TimeStampResp including CMS SignerInfo fields for verification."""

    pki_status: str
    hash_alg_name: str
    message_imprint: bytes
    tst_info_der: bytes
    gen_time: datetime
    nonce: int | None
    serial_number: int
    signer_sid_type: str
    signer_issuer_der: bytes | None
    signer_serial: int | None
    signer_ski: bytes | None
    digest_alg_name: str
    sig_alg_name: str
    signature_bytes: bytes
    signed_attrs_der_for_verify: bytes | None
    signed_message_digest: bytes | None
    embedded_certs_der: list[bytes]


def parse_timestamp_response(tsr_der: bytes) -> ParsedTsaResponse:
    """Parse an RFC 3161 TimeStampResp DER structure using asn1crypto."""
    resp = tsp.TimeStampResp.load(tsr_der)
    pki_status = resp["status"]["status"].native
    if pki_status not in TSR_GRANTED_STATUSES:
        raise ValueError(f"TSA returned non-granted PKIStatus={pki_status!r}")

    token = resp["time_stamp_token"]
    if token["content_type"].native != CMS_CONTENT_TYPE_SIGNED_DATA:
        raise ValueError("TimeStampToken is not CMS SignedData")

    sd: cms.SignedData = token["content"]
    encap = sd["encap_content_info"]
    if encap["content_type"].native != CMS_CONTENT_TYPE_TST_INFO:
        raise ValueError("encapContentInfo is not TSTInfo")

    tst_octet = encap["content"]
    tst_info_der = tst_octet.contents
    tst_info: tsp.TSTInfo = tst_octet.parsed

    imprint = tst_info["message_imprint"]
    hash_alg_name = imprint["hash_algorithm"]["algorithm"].native
    message_imprint = imprint["hashed_message"].native
    gen_time = tst_info["gen_time"].native.astimezone(timezone.utc)
    nonce = tst_info["nonce"].native
    serial_number = tst_info["serial_number"].native

    embedded_certs_der: list[bytes] = []
    if sd["certificates"].native is not None:
        for cert_choice in sd["certificates"]:
            if cert_choice.name == "certificate":
                embedded_certs_der.append(cert_choice.chosen.dump())

    signer_infos = sd["signer_infos"]
    if len(signer_infos) == 0:
        raise ValueError("SignedData has empty SignerInfos")
    si: cms.SignerInfo = signer_infos[0]

    sid = si["sid"]
    signer_sid_type = sid.name
    if signer_sid_type == SID_TYPE_ISSUER_AND_SERIAL:
        ias = sid.chosen
        signer_issuer_der = ias["issuer"].dump()
        signer_serial = ias["serial_number"].native
        signer_ski = None
    elif signer_sid_type == SID_TYPE_SUBJECT_KEY_ID:
        signer_issuer_der = None
        signer_serial = None
        signer_ski = sid.chosen.native
    else:
        raise ValueError(f"Unsupported SignerIdentifier: {signer_sid_type}")

    signed_attrs = si["signed_attrs"]
    signed_attrs_der_for_verify: bytes | None = None
    signed_message_digest: bytes | None = None
    if signed_attrs.native is not None:
        # RFC 5652 §5.4: replace implicit [0] tag with explicit SET OF (0x31) tag
        signed_attrs_der_for_verify = signed_attrs.untag().dump()
        for attr in signed_attrs:
            if attr["type"].native == CMS_ATTR_MESSAGE_DIGEST:
                signed_message_digest = attr["values"][0].native
                break

    return ParsedTsaResponse(
        pki_status=pki_status,
        hash_alg_name=hash_alg_name,
        message_imprint=message_imprint,
        tst_info_der=tst_info_der,
        gen_time=gen_time,
        nonce=nonce,
        serial_number=serial_number,
        signer_sid_type=signer_sid_type,
        signer_issuer_der=signer_issuer_der,
        signer_serial=signer_serial,
        signer_ski=signer_ski,
        digest_alg_name=si["digest_algorithm"]["algorithm"].native,
        sig_alg_name=si["signature_algorithm"]["algorithm"].native,
        signature_bytes=si["signature"].native,
        signed_attrs_der_for_verify=signed_attrs_der_for_verify,
        signed_message_digest=signed_message_digest,
        embedded_certs_der=embedded_certs_der,
    )


def cert_matches_tsa_sid(cert_der: bytes, parsed_tsr: ParsedTsaResponse) -> bool:
    """Check whether `cert_der` matches the SignerIdentifier in `parsed_tsr`."""
    cert = x509.Certificate.load(cert_der)
    if parsed_tsr.signer_sid_type == SID_TYPE_ISSUER_AND_SERIAL:
        return (
            cert.issuer.dump() == parsed_tsr.signer_issuer_der
            and cert.serial_number == parsed_tsr.signer_serial
        )
    if parsed_tsr.signer_sid_type == SID_TYPE_SUBJECT_KEY_ID:
        return cert.key_identifier is not None and cert.key_identifier == parsed_tsr.signer_ski
    return False


def cert_has_timestamping_eku(cert_der: bytes) -> bool:
    """Check whether `cert_der` has ExtendedKeyUsage id-kp-timeStamping."""
    cert = x509.Certificate.load(cert_der)
    eku = cert.extended_key_usage_value
    return eku is not None and EKU_TIME_STAMPING in eku.native


def cert_issuer_and_subject_der(cert_der: bytes) -> tuple[bytes, bytes]:
    """Return (issuer_der, subject_der) for an X.509 DER certificate."""
    cert = x509.Certificate.load(cert_der)
    return cert.issuer.dump(), cert.subject.dump()


def cert_fingerprint(cert_der: bytes) -> str:
    """Return lowercase SHA-256 hex fingerprint of a DER-encoded X.509 certificate."""
    return hashlib.sha256(cert_der).hexdigest()

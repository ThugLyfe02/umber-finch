"""Public indicators; presence is not evidence of execution."""
from dataclasses import dataclass

IOC_SOURCE = "https://github.com/winternewt/umber-finch-ioc"
HISTORY_SOURCE = "https://github.com/LayoutXML/Umber-Finch-check"

@dataclass(frozen=True)
class Sample:
    size: int
    build: str
    kind: str

HASHES = {
    "29a709f314e17c185200879cf22bf0c32558bcf9a6d5a5d1b115c93ebf04de01": Sample(52777, "19.28495.1", "encrypted"),
    "141b6234bb2e3268fba32ae5892e7c3b7ad53dddcb2d2e624c09720002818429": Sample(191337, "19.39161.1/4/7", "encrypted"),
    "2cc5e41c52ae2337075a7d28574760d62bd96520db93f35fa37d55c605c0d2f1": Sample(254789, "19.56994.1", "encrypted"),
    "9f95cf5235891c154b92b2ab55afce0bc15e7ec924621aa1d5cce6fa2f3a3a08": Sample(255597, "20.3155.1", "encrypted"),
    "d74a24a070e603ddfb32c0dc20789f7737dc9a6799eb7be7812a790699c82ca8": Sample(61447, "19.39161.4", "wasm"),
    "1efe5bdff8112c22eb6af7cbac356b2c5585b07c06afbed8757a876b9c7ae896": Sample(61712, "20.3155.1", "wasm"),
}
SIZES = frozenset(s.size for s in HASHES.values())
MARKERS = {
    b"umber-finch.bin": "payload_reference",
    b"umberFinch": "native_wrapper_reference",
    b"device_check_token": "device_check_endpoint_reference",
    b"device_attestation_": "attestation_reference",
}
RECORDS = {
    "umber-finch.json": "started",
    "umber-finch-2.json": "activated",
    "umber-finch-3.json": "report_accepted",
}
STAGES = {"no_trace": 0, "record_present": 1, "started": 2, "activated": 3, "report_accepted": 4}


def version_hint(version: str) -> str:
    """Do not infer unaffected status across different release branches."""
    known = {"19.39161.8", "20.3155.2", "20.9373.0"}
    affected = {"19.28495.0", "19.28495.1", "19.56994.0", "19.56994.1",
                "20.3155.0", "20.3155.1", "20.5529.0"}
    affected.update(f"19.39161.{i}" for i in range(8))
    if version in known:
        return "reported_fixed_build"
    if version in affected:
        return "reported_affected_build"
    return "unknown_build"

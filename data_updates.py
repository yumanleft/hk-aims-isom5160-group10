"""Session-only CMDB upload validation and manual CVE lookup helpers."""

from __future__ import annotations

import io
import json
import re
import urllib.parse
import urllib.request
from typing import Any

import pandas as pd

CMDB_COLUMNS = [
    "asset_id",
    "system_name",
    "business_unit",
    "software_component",
    "installed_version",
    "criticality",
    "owner_email",
]
# system_type/vendor_name exist in the supplied inventory but are not needed
# for matching; uploaded files may include them and they are ignored.
CVE_ID_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
NVD_CVE_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def validate_cmdb_frame(frame: pd.DataFrame) -> pd.DataFrame:
    """Return a clean CMDB frame or raise a user-readable ValueError."""
    if frame is None or frame.empty:
        raise ValueError("The uploaded CMDB contains no asset rows.")
    frame = frame.copy()
    frame.columns = [str(column).strip() for column in frame.columns]
    missing = [column for column in CMDB_COLUMNS if column not in frame.columns]
    if missing:
        raise ValueError(
            "The uploaded CMDB is missing required column(s): "
            + ", ".join(missing)
        )
    cleaned = frame[CMDB_COLUMNS].fillna("").astype(str)
    for column in CMDB_COLUMNS:
        cleaned[column] = cleaned[column].str.strip()
    cleaned = cleaned[cleaned["asset_id"] != ""].reset_index(drop=True)
    if cleaned.empty:
        raise ValueError("The uploaded CMDB contains no rows with an asset_id.")
    if cleaned["software_component"].eq("").all():
        raise ValueError("The uploaded CMDB has no software_component values.")
    duplicates = cleaned.loc[cleaned["asset_id"].duplicated(), "asset_id"].unique()
    if len(duplicates):
        raise ValueError(
            "The uploaded CMDB has duplicate asset_id value(s): "
            + ", ".join(duplicates[:5])
        )
    return cleaned


def parse_uploaded_cmdb(content: bytes) -> pd.DataFrame:
    """Parse and validate an uploaded CMDB CSV."""
    try:
        frame = pd.read_csv(io.BytesIO(content), dtype=str)
    except Exception as exc:
        raise ValueError(f"Could not read the uploaded CSV: {exc}") from exc
    return validate_cmdb_frame(frame)


def cmdb_template_csv() -> bytes:
    """Return a one-row example CMDB template."""
    example = pd.DataFrame(
        [
            {
                "asset_id": "SIM-001",
                "system_name": "Example payment API",
                "business_unit": "Digital Banking",
                "software_component": "OpenSSL",
                "installed_version": "3.0.0",
                "criticality": "Tier-2 (High)",
                "owner_email": "owner@example.com",
            }
        ],
        columns=CMDB_COLUMNS,
    )
    return example.to_csv(index=False).encode("utf-8")


def normalise_cve_id(value: str) -> str:
    cve_id = value.strip().upper()
    if not CVE_ID_PATTERN.fullmatch(cve_id):
        raise ValueError("Enter a CVE ID in the format CVE-YYYY-NNNN.")
    return cve_id


def parse_nvd_response(payload: dict[str, Any], cve_id: str) -> dict[str, str]:
    """Extract the English description and metadata from an NVD API response."""
    vulnerabilities = payload.get("vulnerabilities") or []
    if not vulnerabilities:
        raise ValueError(f"NVD returned no record for {cve_id}.")
    cve = vulnerabilities[0].get("cve") or {}
    descriptions = cve.get("descriptions") or []
    description = ""
    for item in descriptions:
        if str(item.get("lang", "")).lower() == "en":
            description = str(item.get("value", "")).strip()
            break
    if not description and descriptions:
        description = str(descriptions[0].get("value", "")).strip()
    if not description:
        raise ValueError(f"NVD returned no English description for {cve_id}.")
    return {
        "vulnerability_id": str(cve.get("id") or cve_id),
        "title": f"{cve_id} — NVD vulnerability record",
        "vulnerability_description": description,
        "published_date": str(cve.get("published") or ""),
        "source_url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
    }


def fetch_cve_from_nvd(value: str, timeout: int = 20) -> dict[str, str]:
    """Fetch one current CVE record from the public NVD API."""
    cve_id = normalise_cve_id(value)
    query = urllib.parse.urlencode({"cveId": cve_id})
    request = urllib.request.Request(
        f"{NVD_CVE_API}?{query}",
        headers={"User-Agent": "HK-AIMS-ISOM5160-Group10/1.0"},
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except Exception as exc:
        raise ValueError(
            "Could not fetch the CVE from NVD. Check the ID and internet "
            f"access, or paste the advisory text instead. Details: {exc}"
        ) from exc
    return parse_nvd_response(payload, cve_id)

"""Load a local GovCERT.HK RSS/XML snapshot for HK-AIMS.

The function name is retained for compatibility with the group's original
code.  It deliberately reads a local snapshot rather than claiming to fetch a
live feed during the demonstration.
"""

from __future__ import annotations

import html
import os
import re
import xml.etree.ElementTree as ET
from pathlib import Path

import pandas as pd

COLUMNS = [
    "vulnerability_id",
    "title",
    "vulnerability_description",
    "published_date",
    "source_url",
]
XML_FILENAME = "rss_security_alerts.xml"


def _child_text(item: ET.Element, tag: str) -> str:
    child = item.find(tag)
    if child is None or child.text is None:
        return ""
    return child.text.strip()


def _clean_html(value: str) -> str:
    without_tags = re.sub(r"<[^>]+>", " ", value or "")
    return re.sub(r"\s+", " ", html.unescape(without_tags)).strip()


def _find_xml_path() -> Path | None:
    candidates = [
        Path(__file__).resolve().parent / XML_FILENAME,
        Path.cwd() / XML_FILENAME,
    ]
    env_path = os.getenv("HK_AIMS_XML_PATH", "").strip()
    if env_path:
        candidates.insert(0, Path(env_path).expanduser())
    return next((path for path in candidates if path.exists()), None)


def fetch_live_hkcert_bulletins() -> pd.DataFrame:
    """Parse the local GovCERT.HK XML snapshot, with a small fallback."""
    xml_path = _find_xml_path()
    if xml_path is None:
        print(f"Warning: {XML_FILENAME} not found. Using fallback records.")
        return get_fallback_data()

    try:
        root = ET.parse(xml_path).getroot()
        bulletins: list[dict[str, str]] = []
        seen_ids: set[str] = set()

        for item in root.findall(".//item"):
            title = _child_text(item, "title")
            link = _child_text(item, "link")
            description = _clean_html(_child_text(item, "description"))
            published_date = _child_text(item, "pubDate")

            id_match = re.search(r"[?&]id=(\d+)", link)
            bulletin_id = (
                f"VULN-GC-{id_match.group(1)}"
                if id_match
                else f"VULN-GC-{len(bulletins) + 1:04d}"
            )
            if bulletin_id in seen_ids:
                continue
            seen_ids.add(bulletin_id)

            bulletins.append(
                {
                    "vulnerability_id": bulletin_id,
                    "title": title,
                    "vulnerability_description": description,
                    "published_date": published_date,
                    "source_url": link,
                }
            )

        if not bulletins:
            print(f"Warning: no RSS items found in {xml_path}. Using fallback records.")
            return get_fallback_data()

        print(f"Parsed {len(bulletins)} bulletins from {xml_path}.")
        return pd.DataFrame(bulletins, columns=COLUMNS)
    except (ET.ParseError, OSError, ValueError) as exc:
        print(f"Error parsing {xml_path}: {exc}. Using fallback records.")
        return get_fallback_data()


def get_fallback_data() -> pd.DataFrame:
    """Return two clearly identified fallback records for UI testing."""
    records = [
        {
            "vulnerability_id": "VULN-GC-2225",
            "title": "Security Alert (A26-12-04): Multiple Vulnerabilities in OpenSSL",
            "vulnerability_description": (
                "OpenSSL has released security updates to fix vulnerabilities "
                "in various versions of OpenSSL."
            ),
            "published_date": "Wed, 02 Dec 2026 12:00:00 +0800",
            "source_url": "https://www.govcert.gov.hk/en/alerts_detail.php?id=2225",
        },
        {
            "vulnerability_id": "VULN-GC-2179",
            "title": (
                "High Threat Security Alert (A26-11-24): Multiple "
                "Vulnerabilities in Apache HTTP Server"
            ),
            "vulnerability_description": (
                "The Apache Software Foundation released a security update to "
                "address multiple vulnerabilities in Apache HTTP Server and "
                "its modules."
            ),
            "published_date": "Thu, 12 Nov 2026 12:00:00 +0800",
            "source_url": "https://www.govcert.gov.hk/en/alerts_detail.php?id=2179",
        },
    ]
    return pd.DataFrame(records, columns=COLUMNS)


if __name__ == "__main__":
    bulletins = fetch_live_hkcert_bulletins()
    print(bulletins[["vulnerability_id", "title"]].head(5).to_string(index=False))

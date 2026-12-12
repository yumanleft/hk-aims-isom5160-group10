"""Deterministic helpers used after the two Hugging Face pipelines.

Keeping this logic separate from Streamlit makes product matching and report
generation testable without downloading model weights.
"""

from __future__ import annotations

import re
from typing import Iterable, Mapping, Sequence

from grc_mapping import BankingGRCControl

CVE_PATTERN = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)

# Common names that may appear in advisories for CMDB product values.
PRODUCT_ALIASES = {
    "apache http server": ["apache httpd", "httpd"],
    "apache log4j": ["log4j", "log4shell"],
    "nginx reverse proxy": ["nginx"],
    "spring framework": ["spring framework", "spring boot"],
    "oracle database": ["oracle db"],
    "microsoft exchange server": ["exchange server"],
    "openssl": ["open ssl"],
}


def normalise_text(value: object) -> str:
    text = str(value or "").lower()
    text = re.sub(r"[^a-z0-9]+", " ", text)
    return re.sub(r"\s+", " ", text).strip()


def extract_cve_ids(text: str) -> list[str]:
    """Extract unique CVE IDs in the order they first appear."""
    seen: set[str] = set()
    result: list[str] = []
    for match in CVE_PATTERN.findall(text or ""):
        cve = match.upper()
        if cve not in seen:
            seen.add(cve)
            result.append(cve)
    return result


def find_product_mentions(text: str, products: Iterable[str]) -> list[str]:
    """Find CMDB products explicitly mentioned in an advisory.

    Longer product names are checked first so that, for example,
    "Apache HTTP Server" is preferred over a shorter overlapping value.
    """
    normalised = f" {normalise_text(text)} "
    unique_products = sorted(
        {str(p).strip() for p in products if str(p).strip()},
        key=lambda p: len(normalise_text(p)),
        reverse=True,
    )
    mentions: list[str] = []
    for product in unique_products:
        candidates = [product, *PRODUCT_ALIASES.get(normalise_text(product), [])]
        if any(f" {normalise_text(candidate)} " in normalised for candidate in candidates):
            mentions.append(product)
    return mentions


def choose_products(
    text: str,
    cmdb_products: Iterable[str],
    ner_entities: Sequence[Mapping[str, object]] | None = None,
) -> tuple[list[str], list[str]]:
    """Combine explicit CMDB mentions with NER spans.

    Returns ``(matched_cmdb_products, ner_entity_texts)``.  A product is only
    treated as matched when it is explicitly mentioned or an NER span matches
    a CMDB product/alias.  Generic NER output alone is never presented as a
    confirmed software asset.
    """
    products = [str(p).strip() for p in cmdb_products if str(p).strip()]
    matched = find_product_mentions(text, products)

    entity_texts: list[str] = []
    for entity in ner_entities or []:
        word = str(entity.get("word", "")).strip()
        if word and word not in entity_texts:
            entity_texts.append(word)

    for entity_text in entity_texts:
        for product in find_product_mentions(entity_text, products):
            if product not in matched:
                matched.append(product)

    return matched, entity_texts


def build_action_report(
    *,
    vulnerability_id: str,
    title: str,
    label: str,
    confidence: float,
    classifier_model: str,
    ner_model: str,
    cve_ids: Sequence[str],
    matched_products: Sequence[str],
    matched_assets: Sequence[Mapping[str, object]],
    control: BankingGRCControl,
    low_confidence: bool,
) -> str:
    """Build an auditable template report from model and CMDB outputs."""
    asset_lines = []
    for asset in matched_assets:
        asset_lines.append(
            "- {asset_id}: {system_name} | {software_component} "
            "{installed_version} | Criticality: {criticality} | "
            "Owner: {owner}".format(
                asset_id=asset.get("asset_id", "N/A"),
                system_name=asset.get("system_name", "N/A"),
                software_component=asset.get("software_component", "N/A"),
                installed_version=asset.get("installed_version", "N/A"),
                criticality=asset.get("criticality", "N/A"),
                owner=asset.get("owner_email", asset.get("owner_role", "N/A")),
            )
        )
    if not asset_lines:
        asset_lines = ["- No matching asset in the simulated CMDB."]

    steps = "\n".join(
        f"{index}. {step}" for index, step in enumerate(control.recommended_steps, 1)
    )
    routing = (
        "LOW CONFIDENCE — manual GRC review required before action."
        if low_confidence
        else "Suggested triage outcome — human confirmation required before action."
    )

    return f"""# HK-AIMS Action Report

**Vulnerability ID:** {vulnerability_id}  
**Title:** {title}  
**CVE ID(s):** {", ".join(cve_ids) if cve_ids else "Not stated in advisory"}  
**Predicted control domain:** {control.display_name} (`{label}`)  
**Model confidence:** {confidence:.1%}  
**Routing:** {routing}

## Regulatory mapping
- {control.iso_27001_clause}
- {control.craf_control}
- Severity: {control.audit_severity}
- Suggested remediation SLA: {control.remediation_sla_days} business days

## Product and simulated CMDB match
- Matched product(s): {", ".join(matched_products) if matched_products else "None confirmed"}
{chr(10).join(asset_lines)}

> The CMDB used by this course project is simulated. It is not a Standard
> Chartered asset inventory.

## Recommended action
{control.standard_audit_action}

{steps}

## Model provenance
- Pipeline 1 classifier: `{classifier_model}`
- Pipeline 2 NER model: `{ner_model}`
- This report is generated from a deterministic template using the model
  outputs and CMDB fields above; it is not free-text LLM output.
"""

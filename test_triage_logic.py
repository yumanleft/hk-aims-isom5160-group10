"""Small tests for deterministic logic; no model download is required."""

from grc_mapping import BANKING_GRC_REGISTRY, normalise_label
from triage_logic import build_action_report, choose_products, extract_cve_ids


def test_label_aliases_and_corrected_domains() -> None:
    assert normalise_label("DATA_LEAKAGE") == "A.8_DATA_PROTECTION"
    assert "Domain 3" in BANKING_GRC_REGISTRY["A.8_DATA_PROTECTION"].craf_control
    assert "Domain 4" in BANKING_GRC_REGISTRY["A.8_LOGGING_MONITORING"].craf_control


def test_cve_and_product_matching() -> None:
    text = "CVE-2021-44228 affects Apache Log4j. CVE-2021-44228 is repeated."
    assert extract_cve_ids(text) == ["CVE-2021-44228"]
    matched, entities = choose_products(
        text,
        ["Apache Log4j", "OpenSSL"],
        [{"word": "Apache", "entity_group": "ORG", "score": 0.9}],
    )
    assert matched == ["Apache Log4j"]
    assert entities == ["Apache"]


def test_report_is_honest_about_template_and_simulated_cmdb() -> None:
    control = BANKING_GRC_REGISTRY["A.8_VULNERABILITY_MGMT"]
    report = build_action_report(
        vulnerability_id="TEST-001",
        title="OpenSSL advisory",
        label="A.8_VULNERABILITY_MGMT",
        confidence=0.91,
        classifier_model="example/fine-tuned-classifier",
        ner_model="dslim/bert-base-NER",
        cve_ids=[],
        matched_products=["OpenSSL"],
        matched_assets=[],
        control=control,
        low_confidence=False,
    )
    assert "simulated" in report
    assert "deterministic template" in report
    assert "91.0%" in report


if __name__ == "__main__":
    test_label_aliases_and_corrected_domains()
    test_cve_and_product_matching()
    test_report_is_honest_about_template_and_simulated_cmdb()
    print("All triage logic tests passed.")

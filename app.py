"""HK-AIMS Streamlit application.

Pipeline 1 is a Hugging Face text-classification pipeline using the group's
fine-tuned RoBERTa model by default.  ``HK_AIMS_CLASSIFIER_MODEL`` can
override it with another model ID or local model folder.

Pipeline 2 is a Hugging Face token-classification (NER) pipeline.  Its output
is combined with explicit product mentions, CVE extraction and simulated-CMDB
matching.  The action report is a deterministic template, not LLM output.
"""

from __future__ import annotations

import hashlib
import os
import time
from pathlib import Path
from typing import Any

import pandas as pd
import streamlit as st

from data_updates import (
    CMDB_COLUMNS,
    cmdb_template_csv,
    fetch_cve_from_nvd,
    parse_uploaded_cmdb,
    validate_cmdb_frame,
)
from fetch_hkcert import fetch_live_govcert_bulletins, fetch_live_hkcert_bulletins
from grc_mapping import BANKING_GRC_REGISTRY, normalise_label
from triage_logic import build_action_report, choose_products, extract_cve_ids

APP_DIR = Path(__file__).resolve().parent
CONFIDENCE_THRESHOLD = 0.80
DEFAULT_CLASSIFIER_MODEL = "lizzieamias/hk-aims-roberta-grc-classifier"
DEFAULT_NER_MODEL = "dslim/bert-base-NER"

st.set_page_config(
    page_title="HK-AIMS | Compliance Triage",
    page_icon="🏦",
    layout="wide",
    initial_sidebar_state="expanded",
)


def get_setting(name: str, default: str = "") -> str:
    """Read a setting from the environment or Streamlit secrets."""
    value = os.getenv(name, "").strip()
    if value:
        return value
    try:
        return str(st.secrets.get(name, default)).strip()
    except Exception:
        return default


CLASSIFIER_MODEL = get_setting("HK_AIMS_CLASSIFIER_MODEL", DEFAULT_CLASSIFIER_MODEL)
NER_MODEL = get_setting("HK_AIMS_NER_MODEL", DEFAULT_NER_MODEL)
HF_TOKEN = get_setting("HF_TOKEN") or None


@st.cache_data(show_spinner=False)
def load_cmdb_inventory() -> tuple[pd.DataFrame, str]:
    """Load the simulated CMDB from beside app.py or the working directory."""
    configured = get_setting("HK_AIMS_CMDB_PATH")
    candidates = []
    if configured:
        candidates.append(Path(configured).expanduser())
    candidates.extend(
        [
            APP_DIR / "scb_cmdb_inventory.csv",
            Path.cwd() / "scb_cmdb_inventory.csv",
            APP_DIR / "simulated_cmdb.csv",
        ]
    )

    for path in candidates:
        if path.exists():
            frame = pd.read_csv(path, dtype=str)
            return validate_cmdb_frame(frame), path.name

    return pd.DataFrame(columns=CMDB_COLUMNS), "not found"


@st.cache_resource(show_spinner=False)
def load_classifier(model_id: str):
    """Load Pipeline 1 once and reuse it across Streamlit reruns."""
    from transformers import pipeline

    return pipeline(
        "text-classification",
        model=model_id,
        tokenizer=model_id,
        token=HF_TOKEN,
        device=-1,
        truncation=True,
        max_length=512,
    )


@st.cache_resource(show_spinner=False)
def load_ner(model_id: str):
    """Load Pipeline 2 once and reuse it across Streamlit reruns."""
    from transformers import pipeline

    return pipeline(
        "token-classification",
        model=model_id,
        tokenizer=model_id,
        token=HF_TOKEN,
        aggregation_strategy="simple",
        device=-1,
    )


def run_classifier(text: str) -> tuple[str, float, list[dict[str, Any]], str]:
    """Run Pipeline 1 and return label, confidence, all scores and model ID."""
    classifier = load_classifier(CLASSIFIER_MODEL)
    model_used = CLASSIFIER_MODEL

    raw = classifier(text, top_k=None)
    # Transformers returns a list for one input; some versions nest it.
    if raw and isinstance(raw[0], list):
        raw = raw[0]
    scores = []
    for item in raw:
        label = normalise_label(str(item.get("label", "")))
        if label:
            scores.append({"label": label, "score": float(item.get("score", 0.0))})
    if not scores:
        raise ValueError(
            "The configured classifier returned labels that do not match "
            "the four HK-AIMS registry labels."
        )
    scores.sort(key=lambda item: item["score"], reverse=True)
    return scores[0]["label"], scores[0]["score"], scores, model_used


def run_ner(text: str) -> list[dict[str, Any]]:
    """Run Pipeline 2 and return aggregated entity dictionaries."""
    ner = load_ner(NER_MODEL)
    # Keep the input within the base encoder's practical context window.
    entities = ner(text[:2000])
    cleaned: list[dict[str, Any]] = []
    for entity in entities:
        cleaned.append(
            {
                "entity_group": str(entity.get("entity_group", "")),
                "word": str(entity.get("word", "")).strip(),
                "score": float(entity.get("score", 0.0)),
                "start": int(entity.get("start", 0)),
                "end": int(entity.get("end", 0)),
            }
        )
    return [entity for entity in cleaned if entity["word"]]


def clear_analysis() -> None:
    st.session_state.pop("analysis", None)


# ---------------------------------------------------------------------------
# Data loading and sidebar
# ---------------------------------------------------------------------------
try:
    cmdb_df, cmdb_source = load_cmdb_inventory()
    cmdb_error = ""
except Exception as exc:  # Keep the UI available and explain the problem.
    cmdb_df = pd.DataFrame(columns=CMDB_COLUMNS)
    cmdb_source = "failed to load"
    cmdb_error = str(exc)

st.sidebar.title("HK-AIMS")
st.sidebar.caption("Compliance triage for Standard Chartered Bank (Hong Kong)")
st.sidebar.markdown("### Advisory data")
st.sidebar.write("Load the local GovCERT.HK XML snapshot supplied with the project.")
if st.sidebar.button("Load advisory snapshot", use_container_width=True):
    with st.sidebar.spinner("Loading advisory snapshot..."):
        st.session_state["bulletins"] = fetch_live_hkcert_bulletins()
        clear_analysis()
    st.sidebar.success(f"Loaded {len(st.session_state['bulletins'])} bulletins.")

if "bulletins" not in st.session_state:
    st.session_state["bulletins"] = pd.DataFrame(
        columns=[
            "vulnerability_id",
            "title",
            "vulnerability_description",
            "published_date",
            "source_url",
        ]
    )

st.sidebar.markdown("### CMDB data")
st.sidebar.caption(
    "Upload a replacement CMDB CSV for this browser session only. "
    "It is not saved to GitHub. Do not upload a real sensitive CMDB to "
    "this public course demo."
)
uploader_version = st.session_state.get("cmdb_uploader_version", 0)
uploaded_cmdb = st.sidebar.file_uploader(
    "Upload updated CMDB CSV",
    type=["csv"],
    help="Required columns: " + ", ".join(CMDB_COLUMNS),
    key=f"cmdb_uploader_{uploader_version}",
)
if uploaded_cmdb is not None:
    content = uploaded_cmdb.getvalue()
    upload_key = hashlib.sha256(content).hexdigest()
    if st.session_state.get("uploaded_cmdb_key") != upload_key:
        try:
            st.session_state["uploaded_cmdb_df"] = parse_uploaded_cmdb(content)
            st.session_state["uploaded_cmdb_source"] = uploaded_cmdb.name
            st.session_state["uploaded_cmdb_key"] = upload_key
            st.session_state.pop("uploaded_cmdb_error", None)
            clear_analysis()
        except Exception as exc:
            st.session_state.pop("uploaded_cmdb_df", None)
            st.session_state.pop("uploaded_cmdb_source", None)
            st.session_state["uploaded_cmdb_key"] = upload_key
            st.session_state["uploaded_cmdb_error"] = str(exc)
            clear_analysis()
if st.session_state.get("uploaded_cmdb_error"):
    st.sidebar.error(st.session_state["uploaded_cmdb_error"])
if "uploaded_cmdb_df" in st.session_state:
    cmdb_df = st.session_state["uploaded_cmdb_df"]
    cmdb_source = st.session_state["uploaded_cmdb_source"]
    cmdb_error = ""
    st.sidebar.success(f"Using uploaded CMDB: {cmdb_source} ({len(cmdb_df)} assets)")
    if st.sidebar.button("Reset to simulated CMDB", use_container_width=True):
        for key in [
            "uploaded_cmdb_df",
            "uploaded_cmdb_source",
            "uploaded_cmdb_key",
            "uploaded_cmdb_error",
        ]:
            st.session_state.pop(key, None)
        # Change the widget key so Streamlit clears the uploaded file;
        # otherwise the same file is reapplied on the next rerun.
        st.session_state["cmdb_uploader_version"] = uploader_version + 1
        clear_analysis()
        st.rerun()
st.sidebar.download_button(
    "Download CMDB template",
    data=cmdb_template_csv(),
    file_name="hk_aims_cmdb_template.csv",
    mime="text/csv",
    use_container_width=True,
)

st.sidebar.markdown("### Models")
st.sidebar.success(f"Pipeline 1 fine-tuned model: `{CLASSIFIER_MODEL}`")
st.sidebar.write(f"Pipeline 2 NER model: `{NER_MODEL}`")
st.sidebar.caption(
    "The first run downloads model weights from Hugging Face and may take "
    "longer than later runs."
)

# ---------------------------------------------------------------------------
# Main dashboard
# ---------------------------------------------------------------------------
st.title("HK-AIMS: Compliance Triage & Threat Mapping")
st.subheader("Standard Chartered Bank (Hong Kong) Limited — SOC / GRC dashboard")
st.caption(
    "Course-project demonstration using a simulated CMDB. Recommendations "
    "require human confirmation and do not use Standard Chartered internal data."
)

metric1, metric2, metric3, metric4 = st.columns(4)
metric1.metric("CMDB assets", len(cmdb_df))
metric2.metric("Advisories loaded", len(st.session_state["bulletins"]))
metric3.metric("C-RAF domains", "3, 4, 7")
metric4.metric("Confidence threshold", f"{CONFIDENCE_THRESHOLD:.0%}")

if cmdb_error:
    st.error(f"CMDB could not be loaded: {cmdb_error}")
elif cmdb_df.empty:
    st.warning(
        "No CMDB CSV was found. Place `scb_cmdb_inventory.csv` beside app.py; "
        "classification and NER can still run, but asset matching will be empty."
    )
else:
    st.caption(f"CMDB source: `{cmdb_source}`")

left, right = st.columns(2)

with left:
    st.markdown("### Step 1: Select or enter an advisory")
    bulletins = st.session_state["bulletins"]
    input_mode = st.radio(
        "Input source",
        ["Loaded advisory", "Live GovCERT.HK feed", "Fetch CVE by ID", "Paste advisory text"],
        horizontal=True,
        on_change=clear_analysis,
    )

    if input_mode == "Loaded advisory" and not bulletins.empty:
        options = [
            f"{row.vulnerability_id} — {row.title}"
            for row in bulletins.itertuples(index=False)
        ]
        selected = st.selectbox(
            "GovCERT.HK bulletin",
            options,
            on_change=clear_analysis,
        )
        selected_index = options.index(selected)
        row = bulletins.iloc[selected_index]
        vulnerability_id = str(row["vulnerability_id"])
        title = str(row["title"])
        threat_text = str(row["vulnerability_description"])
        st.caption(f"Published: {row['published_date']} | Source: {row['source_url']}")
    elif input_mode == "Loaded advisory":
        st.info("Load the advisory snapshot from the sidebar, or paste text instead.")
        vulnerability_id = "MANUAL-001"
        title = "Manual advisory"
        threat_text = ""
    elif input_mode == "Live GovCERT.HK feed":
        st.caption(
            "Fetch the current English GovCERT.HK security-alert RSS feed. "
            "The fixed snapshot remains available for reproducible testing."
        )
        if st.button("Fetch latest GovCERT.HK advisories", use_container_width=True):
            try:
                with st.spinner("Fetching live GovCERT.HK advisories..."):
                    st.session_state["live_bulletins"] = fetch_live_govcert_bulletins()
                clear_analysis()
                st.success(
                    f"Loaded {len(st.session_state['live_bulletins'])} live advisories."
                )
            except Exception as exc:
                st.session_state.pop("live_bulletins", None)
                clear_analysis()
                st.error(str(exc))
        live_bulletins = st.session_state.get("live_bulletins")
        if live_bulletins is not None and not live_bulletins.empty:
            live_options = [
                f"{row.vulnerability_id} — {row.title}"
                for row in live_bulletins.itertuples(index=False)
            ]
            selected_live = st.selectbox(
                "Live GovCERT.HK advisory",
                live_options,
                on_change=clear_analysis,
            )
            live_row = live_bulletins.iloc[live_options.index(selected_live)]
            vulnerability_id = str(live_row["vulnerability_id"])
            title = str(live_row["title"])
            threat_text = str(live_row["vulnerability_description"])
            st.caption(
                f"Published: {live_row['published_date']} | "
                f"Source: {live_row['source_url']}"
            )
            st.text_area(
                "Live advisory description",
                value=threat_text,
                height=180,
                disabled=True,
            )
        else:
            vulnerability_id = "GOVCERT-LIVE"
            title = "Live GovCERT.HK advisory not fetched yet"
            threat_text = ""
    elif input_mode == "Fetch CVE by ID":
        st.caption(
            "Fetch the current English CVE description from the public NVD API, "
            "review it, then run triage."
        )
        cve_id_input = st.text_input(
            "CVE ID",
            placeholder="CVE-2021-44228",
            on_change=clear_analysis,
        )
        if st.button("Fetch latest CVE record", use_container_width=True):
            try:
                with st.spinner("Fetching CVE record from NVD..."):
                    st.session_state["fetched_cve"] = fetch_cve_from_nvd(cve_id_input)
                clear_analysis()
            except Exception as exc:
                st.session_state.pop("fetched_cve", None)
                clear_analysis()
                st.error(str(exc))
        fetched_cve = st.session_state.get("fetched_cve")
        if fetched_cve:
            vulnerability_id = fetched_cve["vulnerability_id"]
            title = fetched_cve["title"]
            threat_text = fetched_cve["vulnerability_description"]
            st.caption(
                f"Published: {fetched_cve['published_date']} | "
                f"Source: {fetched_cve['source_url']}"
            )
            st.text_area(
                "Fetched CVE description",
                value=threat_text,
                height=180,
                disabled=True,
            )
        else:
            vulnerability_id = cve_id_input.strip().upper() or "CVE-UNKNOWN"
            title = "CVE record not fetched yet"
            threat_text = ""
    else:
        vulnerability_id = st.text_input("Vulnerability ID", "MANUAL-001")
        title = st.text_input("Advisory title", "Manual advisory")
        threat_text = st.text_area(
            "English advisory text",
            height=180,
            placeholder="Paste the English vulnerability advisory here...",
            on_change=clear_analysis,
        )

    if input_mode == "Loaded advisory" and threat_text:
        st.text_area(
            "Advisory description",
            value=threat_text,
            height=180,
            disabled=True,
        )

    st.markdown("### Step 2: Run the two Hugging Face pipelines")
    run_clicked = st.button(
        "Run AI triage",
        type="primary",
        use_container_width=True,
        disabled=not threat_text.strip(),
    )

    if run_clicked:
        started = time.perf_counter()
        try:
            with st.spinner("Running Pipeline 1 classification and Pipeline 2 NER..."):
                label, confidence, scores, classifier_used = run_classifier(
                    f"{title}. {threat_text}"[:4000]
                )
                ner_entities = run_ner(f"{title}. {threat_text}")
            matched_products, entity_texts = choose_products(
                f"{title}. {threat_text}",
                cmdb_df["software_component"].tolist(),
                ner_entities,
            )
            if matched_products and not cmdb_df.empty:
                hits = cmdb_df[
                    cmdb_df["software_component"].isin(matched_products)
                ].copy()
            else:
                hits = pd.DataFrame(columns=CMDB_COLUMNS)

            st.session_state["analysis"] = {
                "vulnerability_id": vulnerability_id,
                "title": title,
                "text": threat_text,
                "label": label,
                "confidence": confidence,
                "scores": scores,
                "classifier_model": classifier_used,
                "ner_model": NER_MODEL,
                "ner_entities": ner_entities,
                "entity_texts": entity_texts,
                "matched_products": matched_products,
                "hits": hits,
                "cve_ids": extract_cve_ids(f"{title} {threat_text}"),
                "runtime_seconds": time.perf_counter() - started,
            }
        except Exception as exc:
            clear_analysis()
            st.error(
                "The model pipelines could not complete. Check the model ID, "
                f"internet access and Streamlit logs. Details: {exc}"
            )

with right:
    st.markdown("### Step 3: Review mapping and CMDB match")
    analysis = st.session_state.get("analysis")

    if not analysis:
        st.info("Run AI triage to see the classification, entities and asset match.")
    else:
        control = BANKING_GRC_REGISTRY[analysis["label"]]
        confidence = float(analysis["confidence"])
        low_confidence = confidence < CONFIDENCE_THRESHOLD
        hits: pd.DataFrame = analysis["hits"]

        st.markdown(
            f"#### {control.display_name} — confidence {confidence:.1%}"
        )
        st.caption(
            f"Pipeline 1: `{analysis['classifier_model']}` | "
            f"Pipeline 2: `{analysis['ner_model']}` | "
            f"Runtime: {analysis['runtime_seconds']:.2f} seconds"
        )
        if low_confidence:
            st.warning(
                "Low confidence — route this advisory to manual GRC review. "
                "Do not treat the predicted domain as settled."
            )
        st.info(f"**ISO/IEC 27001:** {control.iso_27001_clause}")
        st.warning(f"**HKMA C-RAF 2.0:** {control.craf_control}")
        st.write(f"**Recommended action:** {control.standard_audit_action}")
        st.write(
            f"**Severity:** {control.audit_severity} | "
            f"**Suggested SLA:** {control.remediation_sla_days} business days"
        )

        with st.expander("Pipeline 1 label scores"):
            st.dataframe(
                pd.DataFrame(analysis["scores"]),
                use_container_width=True,
                hide_index=True,
            )
        with st.expander("Pipeline 2 NER entities"):
            if analysis["ner_entities"]:
                st.dataframe(
                    pd.DataFrame(analysis["ner_entities"]),
                    use_container_width=True,
                    hide_index=True,
                )
            else:
                st.write("No named entities were returned by the NER model.")

        st.markdown("#### Product and asset matching")
        st.write(
            "**CVE ID(s):** "
            + (", ".join(analysis["cve_ids"]) or "Not stated in advisory")
        )
        st.write(
            "**Confirmed product mention(s):** "
            + (", ".join(analysis["matched_products"]) or "None confirmed")
        )

        if not hits.empty:
            st.error(
                f"Potential impact: {len(hits)} simulated asset(s) use a "
                "matched product. Confirm version exposure before action."
            )
            st.dataframe(
                hits[
                    [
                        "asset_id",
                        "system_name",
                        "business_unit",
                        "software_component",
                        "installed_version",
                        "criticality",
                        "owner_email",
                    ]
                ],
                use_container_width=True,
                hide_index=True,
            )
        else:
            st.success(
                "No matching product was confirmed in the simulated CMDB. "
                "This is not proof that the organisation is unaffected."
            )

        report = build_action_report(
            vulnerability_id=analysis["vulnerability_id"],
            title=analysis["title"],
            label=analysis["label"],
            confidence=confidence,
            classifier_model=analysis["classifier_model"],
            ner_model=analysis["ner_model"],
            cve_ids=analysis["cve_ids"],
            matched_products=analysis["matched_products"],
            matched_assets=hits.to_dict("records"),
            control=control,
            low_confidence=low_confidence,
        )
        st.markdown("#### Template action report")
        st.text_area(
            "Generated from model outputs and CMDB fields",
            value=report,
            height=260,
            disabled=True,
        )
        st.download_button(
            "Download action report (Markdown)",
            data=report,
            file_name=f"HK-AIMS_Action_Report_{analysis['vulnerability_id']}.md",
            mime="text/markdown",
            use_container_width=True,
        )

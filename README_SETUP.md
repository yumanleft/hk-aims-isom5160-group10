# HK-AIMS revised app setup

## What changed

- Pipeline 1 now calls a real Hugging Face classification pipeline.
- Pipeline 2 now calls a real Hugging Face token-classification/NER pipeline.
- Confidence comes from the classifier; it is no longer hard-coded.
- Product matching combines explicit product mentions, NER spans, aliases and
  the simulated CMDB.
- The CAPA/action report is honestly labelled as a deterministic template.
- ISO/IEC 27001 and HKMA C-RAF mappings have been corrected.
- The CMDB is explicitly described as simulated.

## Fine-tuned classifier

Pipeline 1 uses the group's fine-tuned RoBERTa model by default:

`lizzieamias/hk-aims-roberta-grc-classifier`

No Streamlit secret is required for this public model. To override it, set:

```toml
HK_AIMS_CLASSIFIER_MODEL = "your-username/your-fine-tuned-model"
```

Optional settings:

```toml
HK_AIMS_NER_MODEL = "dslim/bert-base-NER"
HK_AIMS_CMDB_PATH = "scb_cmdb_inventory.csv"
HK_AIMS_XML_PATH = "rss_security_alerts.xml"
# HF_TOKEN = "..."  # only if a private model is used
```

Do not commit a real `HF_TOKEN` to GitHub. Use Streamlit secrets.

## Files to place beside app.py

- `grc_mapping.py`
- `fetch_hkcert.py`
- `triage_logic.py`
- `requirements.txt`
- `rss_security_alerts.xml` (the group's GovCERT.HK snapshot)
- `scb_cmdb_inventory.csv` (the group's simulated 80-asset CMDB)

`simulated_cmdb.csv` in this package is only a five-row sample so the app can
be tested before the group's 80-row file is added. If both files exist, the
app prefers `scb_cmdb_inventory.csv`.

## Run locally

```bash
pip install -r requirements.txt
streamlit run app.py
```

The first model run downloads weights from Hugging Face. Later runs reuse the
Streamlit resource cache.

## Still required for the course submission

This package fixes the app integration. It does not by itself provide:

- the fine-tuning `.py` program;
- the training/validation/test dataset;
- the three-model classification comparison;
- the three-model NER comparison;
- the fine-tuned model files/Hugging Face model URL;
- live Streamlit test results;
- the experimental-results Excel workbook;
- presentation and video files.

Those results must come from actually running the experiments.

## CMDB upload and manual CVE update

- Sidebar **Upload updated CMDB CSV** replaces the simulated CMDB for the
  current browser session only after column/duplicate validation. Use
  **Download CMDB template** for the required format and **Reset to simulated
  CMDB** to restore the bundled inventory. Do not upload a real sensitive
  CMDB to the public course demo.
- Input source **Fetch CVE by ID** retrieves the current English CVE
  description from the public NVD API for user review before triage.
  **Paste advisory text** remains available if NVD is unavailable.

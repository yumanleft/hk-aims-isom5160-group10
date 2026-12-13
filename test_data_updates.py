from data_updates import (
    cmdb_template_csv,
    normalise_cve_id,
    parse_nvd_response,
    parse_uploaded_cmdb,
)

frame = parse_uploaded_cmdb(cmdb_template_csv())
assert len(frame) == 1
assert frame.iloc[0]["software_component"] == "OpenSSL"
assert normalise_cve_id(" cve-2021-44228 ") == "CVE-2021-44228"
record = parse_nvd_response(
    {
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2021-44228",
                    "published": "2021-12-10T10:15:09.143",
                    "descriptions": [
                        {"lang": "en", "value": "Apache Log4j2 remote code execution."}
                    ],
                }
            }
        ]
    },
    "CVE-2021-44228",
)
assert "Log4j2" in record["vulnerability_description"]
try:
    parse_uploaded_cmdb(b"asset_id,system_name\n1,Example\n")
except ValueError as exc:
    assert "missing required column" in str(exc)
else:
    raise AssertionError("Invalid CMDB should fail validation")
print("All data update tests passed.")

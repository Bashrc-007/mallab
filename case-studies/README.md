# Case studies

Reports produced by MalLab on real samples, published in a sanitised **public edition**: no samples, no
environment-specific data, indicators labelled *Suspicious* until confirmed by TI/IR.

| Case | Family | Verdict | Highlights |
|---|---|---|---|
| [njrat-0.7d-lime-08d404f0](njrat-0.7d-lime-08d404f0) | njRAT / Bladabindi 0.7d "Lime" (.NET RAT) | Malicious-behaviour-observed · High | Pre-C2 HTTP(S) chain to 4 hosts observed in order; cleartext njRAT protocol on TCP/443; no anti-analysis; 19 ATT&CK v20.1 techniques; 2 YARA, 3 Sigma, 3 Suricata rules; 3 hunt plays (Splunk + KQL) |

Each case folder contains `README.md` (the report), `detections/`, `iocs.csv` and an ATT&CK Navigator `attack_layer.json`.

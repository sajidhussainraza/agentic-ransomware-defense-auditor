# MITRE ATT&CK mapping

Every control maps to the technique it blunts. The mapping is printed
with each failed control so a finding reads as an attack path, not a
checkbox.

| Technique | Controls |
| --- | --- |
| T1078 Valid Accounts | ID-01, ID-02, ID-04 |
| T1528 Steal Application Access Token | ID-03 |
| T1059 Command and Scripting Interpreter | TL-01 |
| T1485 Data Destruction | TL-02, AP-01 |
| T1486 Data Encrypted for Impact | TL-03, FS-01, MN-02 |
| T1490 Inhibit System Recovery | TL-04, FS-02, FS-03, FS-04, FS-05 |
| T1552 Unsecured Credentials | TL-05 |
| T1567 Exfiltration Over Web Service | AP-02, NW-01 |
| T1204 User Execution | AP-03 |
| T1105 Ingress Tool Transfer | NW-02 |
| T1048 Exfiltration Over Alternative Protocol | NW-03 |
| T1070 Indicator Removal | MN-01 |
| T1489 Service Stop | MN-03 |
| T1499 Endpoint Denial of Service | MN-04 |

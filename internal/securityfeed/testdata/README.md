# CVE applicability regression evidence

`CVE-2026-86060.json` is the complete public CVE Program record downloaded on
November 28, 2026 from
https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2026/86xxx/CVE-2026-86060.json.
Its SHA-256 is `b92d568ed41805d89043ffba6a1cc683f5b34ba9b3fbd1116aa2896645e74dd9`.

The CNA affected-version list and CPE OR expression describe the same three
RouterOS ranges. The fixture is test evidence, not a production vulnerability
list. Tests also mutate it to prove conflicting or additional constraints stay
unassessed. Production continues to retrieve current public records.

Additional public records retrieved on November 28, 2026 exercise the operator-facing diagnostics. Hashes below describe the committed LF-normalized fixture bytes. They are test fixtures only; production verdicts are not hardcoded.

- `CVE-2026-67279.json`: https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2026/67xxx/CVE-2026-67279.json; SHA-256 `e61074bdc76f50fe504b32230b729bac58a8c28973fcc11ee7f19d49cf20444d`.
- `CVE-2026-67277.json`: https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2026/67xxx/CVE-2026-67277.json; SHA-256 `d2ad51f219cff56f6b17cb04687a375deec602160d7a769c9d9b1a2973c0194e`.
- `CVE-2026-67278.json`: https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2026/67xxx/CVE-2026-67278.json; SHA-256 `4f1b846d861cbfd6e6c072c9e28d4827e18b6d0cc5c7d51f4fb5c2e14e40bdda`.
- `CVE-2018-7445.json`: https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2018/7xxx/CVE-2018-7445.json; SHA-256 `3b1a75403e341c37edc4df236c6da570c3a6338cda1d27e512f5420c5ea2f13c`.

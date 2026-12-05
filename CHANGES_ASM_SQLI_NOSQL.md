# ASM, SQLi & NoSQL Improvements (by Hamza)

## Summary of Changes
- **Custom Probe Rate & Timeout Stability (`marsadix/asm/custom.py`, `marsadix/asm/http.py`)**:
  - Capped custom `ProbeClient` rate at `12.0` req/s so concurrent scans (`nuclei` + `custom`) stay stable without dropping probes or exhausting resources.
  - Improved retry handling and request timeouts for greater reliability during active scans.
- **SQLi Detection Enhancements (`marsadix/asm/skills.py`)**:
  - Added retry wrappers (`_get_sqli`, `_post_sqli`) and SQL error family helpers.
  - Enhanced login authentication-bypass checks and added boolean/length-differential detection on query parameters.
- **NoSQL Injection Skill (`marsadix/asm/skills.py`, `marsadix/skills/registry.py`)**:
  - Implemented and registered the `nosql-sqli` skill to test JSON operator payloads (`$ne`, `$gt`) on API/login endpoints.
- **Target Discovery, Stage & Deduplication (`marsadix/asm/custom.py`, `marsadix/asm/stage.py`)**:
  - Kept normalized API paths distinct in finding deduplication keys so endpoints are not collapsed together.
  - Prioritized key search, login, and REST/API paths during target synthesis.

## Verification
- Tested against OWASP Juice Shop (`127.0.0.1:3000`) in active scan mode with error-based SQLi and JSON login authentication-bypass SQLi verified alongside graph generation (`marsadix graph`).

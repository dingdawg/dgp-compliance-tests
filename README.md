# DGP Compliance Test Suite — v1.0

[![Compliance Tests](https://github.com/dingdawg/dgp-compliance-tests/actions/workflows/compliance.yml/badge.svg)](https://github.com/dingdawg/dgp-compliance-tests/actions)
[![Tests](https://img.shields.io/badge/tests-268-blue.svg)]()
[![Python](https://img.shields.io/badge/python-3.11%2B-blue.svg)]()
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

Official compliance test suite for DGP v1.0. Pass all 268 tests = your implementation is DGP v1.0 compliant.

## Quick Start

```bash
git clone https://github.com/dingdawg/dgp-compliance-tests
cd dgp-compliance-tests
pip install -r requirements.txt
python -m pytest tests/ -v
```

## What It Tests

| File | Coverage |
|------|---------|
| test_schema_validation.py | All 4 JSON schemas — valid + invalid cases, additionalProperties enforcement |
| test_state_machine.py | All valid transitions, invalid transitions rejected, decision expiry, FLAGGED TTL |
| test_hash_chain.py | Canonical JSON, SHA-256, receipt ID derivation, tamper detection |
| test_receipt_generation.py | Body assembly, chain_hash, HMAC-SHA256 signatures, chain linking |

## Compliance Badge

Once your implementation passes all 268 tests:

```markdown
[![DGP v1.0 Compliant](https://img.shields.io/badge/DGP-v1.0_compliant-brightgreen.svg)](https://github.com/dingdawg/dgp-compliance-tests)
```

## Spec Reference

→ [github.com/dingdawg/dgp-spec](https://github.com/dingdawg/dgp-spec)

## License

Apache 2.0.

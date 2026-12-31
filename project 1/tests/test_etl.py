"""Unit tests for Project 1 Pydantic schema validation and ETL transform."""

import sys
from pathlib import Path
import pytest
from pydantic import ValidationError

# Ensure project 1 is on sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.schema import CVEItem
from src.transform import parse_single_cve


def test_cve_item_valid():
    item = CVEItem(
        cve_id="CVE-2026-0001",
        base_score=7.5,
        severity="HIGH",
        attack_vector="NETWORK",
        reference_count=2,
    )
    assert item.cve_id == "CVE-2026-0001"
    assert item.base_score == 7.5
    assert item.severity == "HIGH"


def test_cve_item_invalid_score():
    with pytest.raises(ValidationError):
        CVEItem(cve_id="CVE-2026-0002", base_score=11.0)


def test_parse_single_cve_extracts_english_description():
    raw = {
        "cve": {
            "id": "CVE-2026-1234",
            "published": "2026-01-01T00:00:00.000",
            "lastModified": "2026-01-02T00:00:00.000",
            "vulnStatus": "Analyzed",
            "descriptions": [
                {"lang": "es", "value": "Descripcion en espanol"},
                {"lang": "en", "value": "English vulnerability summary"},
            ],
            "metrics": {
                "cvssMetricV31": [
                    {
                        "cvssData": {
                            "baseScore": 9.8,
                            "baseSeverity": "CRITICAL",
                            "attackVector": "NETWORK",
                        }
                    }
                ]
            },
        }
    }
    parsed = parse_single_cve(raw)
    assert parsed["cve_id"] == "CVE-2026-1234"
    assert parsed["description"] == "English vulnerability summary"
    assert parsed["base_score"] == 9.8
    assert parsed["severity"] == "CRITICAL"

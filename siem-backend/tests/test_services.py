"""
Unit tests for MITRE mapping and CICIDS parser.
Run with: pytest tests/ -v
"""

import pytest
from app.services.mitre_service import map_label_to_mitre, is_attack, get_severity_score
from app.services.cicids_parser import _normalize_label, _safe_float, _safe_int


class TestMITREMapping:
    def test_benign_label(self):
        result = map_label_to_mitre("BENIGN")
        assert result["mitre_tactic"] is None
        assert result["severity"] == "low"

    def test_ddos_mapping(self):
        result = map_label_to_mitre("DDoS")
        assert result["mitre_tactic"] == "Impact"
        assert result["mitre_technique_id"] == "T1498"
        assert result["severity"] == "critical"

    def test_portscan_mapping(self):
        result = map_label_to_mitre("PortScan")
        assert result["mitre_tactic"] == "Discovery"
        assert result["mitre_technique_id"] == "T1046"
        assert result["severity"] == "medium"

    def test_brute_force_mapping(self):
        result = map_label_to_mitre("FTP-Patator")
        assert result["mitre_tactic"] == "Credential Access"
        assert result["mitre_technique_id"] == "T1110"

    def test_heartbleed_is_critical(self):
        result = map_label_to_mitre("Heartbleed")
        assert result["severity"] == "critical"

    def test_unknown_label(self):
        result = map_label_to_mitre("SomeNewAttack")
        assert result["severity"] == "medium"

    def test_is_attack_benign(self):
        assert is_attack("BENIGN") is False

    def test_is_attack_true(self):
        assert is_attack("DDoS") is True
        assert is_attack("PortScan") is True

    def test_severity_scores(self):
        assert get_severity_score("critical") == 100
        assert get_severity_score("high") == 70
        assert get_severity_score("medium") == 40
        assert get_severity_score("low") == 10


class TestCICIDSParser:
    def test_normalize_label_benign(self):
        assert _normalize_label("BENIGN") == "BENIGN"

    def test_normalize_label_ddos(self):
        assert _normalize_label("DDoS") == "DDoS"

    def test_normalize_label_strip(self):
        assert _normalize_label(" PortScan ") == "PortScan"

    def test_safe_float_valid(self):
        assert _safe_float("3.14") == pytest.approx(3.14)

    def test_safe_float_nan(self):
        import math
        assert _safe_float(float("nan")) is None

    def test_safe_float_inf(self):
        assert _safe_float(float("inf")) is None

    def test_safe_float_invalid(self):
        assert _safe_float("not_a_number") is None

    def test_safe_int_valid(self):
        assert _safe_int("42") == 42

    def test_safe_int_float_str(self):
        assert _safe_int("42.7") == 42

    def test_safe_int_invalid(self):
        assert _safe_int("abc") is None

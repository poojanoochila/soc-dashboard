"""
CICIDS2017 Dataset Parser
─────────────────────────
Parses CSV files from the CIC-IDS-2017 dataset into normalized log events.

Download from: https://www.unb.ca/cic/datasets/ids-2017.html
Place CSV files in ./data/cicids/
"""

import os
import glob
import math
from datetime import datetime
from typing import List, Dict, Any, Generator
import pandas as pd
from loguru import logger

# CICIDS column → normalized field mapping
COLUMN_MAP = {
    # IPs and ports
    " Source IP": "source_ip",
    "Source IP": "source_ip",
    " Destination IP": "dest_ip",
    "Destination IP": "dest_ip",
    " Source Port": "source_port",
    "Source Port": "source_port",
    " Destination Port": "dest_port",
    "Destination Port": "dest_port",
    " Protocol": "protocol",
    "Protocol": "protocol",

    # Timing
    " Flow Duration": "flow_duration",
    "Flow Duration": "flow_duration",
    " Timestamp": "timestamp_raw",
    "Timestamp": "timestamp_raw",

    # Packet counts
    " Total Fwd Packets": "total_fwd_packets",
    "Total Fwd Packets": "total_fwd_packets",
    " Total Backward Packets": "total_bwd_packets",
    "Total Backward Packets": "total_bwd_packets",

    # Flow stats
    " Flow Bytes/s": "flow_bytes_per_sec",
    "Flow Bytes/s": "flow_bytes_per_sec",
    " Flow Packets/s": "flow_packets_per_sec",
    "Flow Packets/s": "flow_packets_per_sec",

    # Label
    " Label": "label",
    "Label": "label",
}

PROTOCOL_MAP = {0: "HOPOPT", 6: "TCP", 17: "UDP", 1: "ICMP"}

# Features to store as raw_features for ML/analysis
RAW_FEATURE_COLS = [
    "Flow IAT Mean", " Flow IAT Mean",
    "Fwd Packet Length Mean", " Fwd Packet Length Mean",
    "Bwd Packet Length Mean", " Bwd Packet Length Mean",
    "Packet Length Mean", " Packet Length Mean",
    "Average Packet Size", " Average Packet Size",
    "Init_Win_bytes_forward", " Init_Win_bytes_forward",
    "Init_Win_bytes_backward", " Init_Win_bytes_backward",
]


def _safe_float(value) -> float | None:
    try:
        v = float(value)
        return None if math.isnan(v) or math.isinf(v) else v
    except (ValueError, TypeError):
        return None


def _safe_int(value) -> int | None:
    f = _safe_float(value)
    return int(f) if f is not None else None


def _parse_timestamp(raw) -> datetime:
    if pd.isna(raw) or raw == "":
        return datetime.utcnow()
    for fmt in ("%d/%m/%Y %H:%M", "%m/%d/%Y %H:%M", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.strptime(str(raw).strip(), fmt)
        except ValueError:
            continue
    return datetime.utcnow()


def _normalize_label(label: str) -> str:
    """Normalize label variations in CICIDS dataset."""
    label = str(label).strip()
    label_map = {
        "BENIGN": "BENIGN",
        "DoS Hulk": "DoS Hulk",
        "PortScan": "PortScan",
        "DDoS": "DDoS",
        "DoS GoldenEye": "DoS GoldenEye",
        "FTP-Patator": "FTP-Patator",
        "SSH-Patator": "SSH-Patator",
        "DoS slowloris": "DoS slowloris",
        "DoS Slowhttptest": "DoS Slowhttptest",
        "Bot": "Bot",
        "Web Attack \u2013 Brute Force": "Web Attack – Brute Force",
        "Web Attack – Brute Force": "Web Attack – Brute Force",
        "Web Attack \u2013 XSS": "Web Attack – XSS",
        "Web Attack – XSS": "Web Attack – XSS",
        "Web Attack \u2013 Sql Injection": "Web Attack – Sql Injection",
        "Web Attack – Sql Injection": "Web Attack – Sql Injection",
        "Infiltration": "Infiltration",
        "Heartbleed": "Heartbleed",
    }
    return label_map.get(label, label)


def parse_cicids_row(row: pd.Series, columns: List[str]) -> Dict[str, Any]:
    """Convert a single CICIDS row into a normalized event dict."""
    event = {}

    # Map known columns
    for col in columns:
        norm = COLUMN_MAP.get(col)
        if norm:
            event[norm] = row[col]

    # Parse fields
    source_ip = str(event.get("source_ip", "0.0.0.0")).strip()
    dest_ip = str(event.get("dest_ip", "0.0.0.0")).strip()
    source_port = _safe_int(event.get("source_port"))
    dest_port = _safe_int(event.get("dest_port"))
    protocol_num = _safe_int(event.get("protocol"))
    protocol = PROTOCOL_MAP.get(protocol_num, str(protocol_num) if protocol_num else "UNKNOWN")
    label = _normalize_label(event.get("label", "BENIGN"))
    timestamp = _parse_timestamp(event.get("timestamp_raw"))

    # Raw features
    raw_features = {}
    for col in RAW_FEATURE_COLS:
        if col in row.index:
            v = _safe_float(row[col])
            if v is not None:
                raw_features[col.strip()] = v

    return {
        "source_ip": source_ip,
        "dest_ip": dest_ip,
        "source_port": source_port,
        "dest_port": dest_port,
        "protocol": protocol,
        "flow_duration": _safe_float(event.get("flow_duration")),
        "total_fwd_packets": _safe_int(event.get("total_fwd_packets")),
        "total_bwd_packets": _safe_int(event.get("total_bwd_packets")),
        "flow_bytes_per_sec": _safe_float(event.get("flow_bytes_per_sec")),
        "flow_packets_per_sec": _safe_float(event.get("flow_packets_per_sec")),
        "label": label,
        "timestamp": timestamp,
        "raw_features": raw_features,
    }


def stream_cicids_csv(
    filepath: str, chunk_size: int = 1000
) -> Generator[List[Dict[str, Any]], None, None]:
    """Stream a CICIDS CSV in chunks, yielding parsed event dicts."""
    logger.info(f"Streaming CICIDS file: {filepath}")
    total = 0
    try:
        for chunk in pd.read_csv(
            filepath,
            chunksize=chunk_size,
            low_memory=False,
            on_bad_lines="skip",
        ):
            columns = list(chunk.columns)
            events = [
                parse_cicids_row(row, columns)
                for _, row in chunk.iterrows()
            ]
            total += len(events)
            yield events
    except Exception as e:
        logger.error(f"Error parsing {filepath}: {e}")
        raise
    logger.info(f"Finished streaming {filepath}: {total} rows")


def get_cicids_files(data_path: str) -> List[str]:
    """Return all CSV files in the CICIDS data directory."""
    pattern = os.path.join(data_path, "**", "*.csv")
    files = glob.glob(pattern, recursive=True)
    logger.info(f"Found {len(files)} CICIDS CSV files in {data_path}")
    return sorted(files)


def estimate_row_count(filepath: str) -> int:
    """Fast estimate of rows in a CSV (counts newlines)."""
    try:
        with open(filepath, "rb") as f:
            return sum(1 for _ in f) - 1  # subtract header
    except Exception:
        return 0

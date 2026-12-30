"""
Unsupervised ML Anomaly Detection (Pure-NumPy Liu-Ting-Zhou Isolation Forest)
and Stateful Network Baseline Drift / ARP Spoofing Detector.
"""

from __future__ import annotations

import json
import math
from typing import Any

import numpy as np

FEATURE_NAMES = [
    'open_port_count',
    'risky_port_count',
    'cleartext_port_count',
    'device_risk_score',
    'finding_count',
    'is_randomized_mac',
    'centrality_score',
]
RISKY_PORTS = {21, 23, 135, 139, 445, 1433, 1883, 2375, 3306, 3389, 5432, 5900, 6379, 9200, 27017}
CLEARTEXT_PORTS = {21, 23, 80, 110, 143, 1883, 5900}


def _c_factor(n: int) -> float:
    """Average path length of unsuccessful search in a Binary Search Tree."""
    if n <= 1:
        return 0.0
    if n == 2:
        return 1.0
    h = math.log(n - 1) + 0.5772156649  # Euler-Mascheroni constant
    return 2.0 * h - (2.0 * (n - 1) / n)


class _IsolationTreeNode:
    __slots__ = ('left', 'right', 'split_attr', 'split_val', 'size')

    def __init__(self, left=None, right=None, split_attr=None, split_val=None, size=0):
        self.left = left
        self.right = right
        self.split_attr = split_attr
        self.split_val = split_val
        self.size = size


class IsolationForestDetector:
    """
    Deterministic pure-NumPy implementation of Liu, Ting & Zhou (2008) Isolation Forest.
    Zero external ML library overhead; fast and interpretable for network host vectors.
    """

    def __init__(self, n_trees: int = 80, sample_size: int = 64, random_state: int = 42) -> None:
        self.n_trees = n_trees
        self.sample_size = sample_size
        self.rng = np.random.default_rng(random_state)
        self.trees: list[_IsolationTreeNode] = []
        self._eff_sample_size = 1

    def _build_tree(self, x: np.ndarray, depth: int, max_depth: int) -> _IsolationTreeNode:
        n, d = x.shape
        if depth >= max_depth or n <= 1:
            return _IsolationTreeNode(size=n)

        # Pick feature with non-zero variance
        mins = x.min(axis=0)
        maxs = x.max(axis=0)
        valid_attrs = np.where(maxs > mins)[0]
        if len(valid_attrs) == 0:
            return _IsolationTreeNode(size=n)

        attr = int(self.rng.choice(valid_attrs))
        val = float(self.rng.uniform(mins[attr], maxs[attr]))
        mask = x[:, attr] < val
        left_x = x[mask]
        right_x = x[~mask]
        if len(left_x) == 0 or len(right_x) == 0:
            return _IsolationTreeNode(size=n)

        return _IsolationTreeNode(
            left=self._build_tree(left_x, depth + 1, max_depth),
            right=self._build_tree(right_x, depth + 1, max_depth),
            split_attr=attr,
            split_val=val,
        )

    def _path_length(self, row: np.ndarray, node: _IsolationTreeNode, depth: int = 0) -> float:
        if node.left is None or node.right is None:
            return depth + _c_factor(node.size)
        if row[node.split_attr] < node.split_val:
            return self._path_length(row, node.left, depth + 1)
        return self._path_length(row, node.right, depth + 1)

    def fit_score(self, X: np.ndarray) -> np.ndarray:
        """Fits ensemble on host feature matrix X and returns anomaly scores in [0, 1]."""
        n = X.shape[0]
        if n < 3:
            return np.zeros(n, dtype=float)

        self._eff_sample_size = min(self.sample_size, n)
        max_depth = max(2, int(math.ceil(math.log2(max(2, self._eff_sample_size)))))
        self.trees = []

        for _ in range(self.n_trees):
            idx = self.rng.choice(n, size=self._eff_sample_size, replace=False)
            self.trees.append(self._build_tree(X[idx], 0, max_depth))

        c_n = _c_factor(self._eff_sample_size)
        if c_n <= 0:
            return np.zeros(n, dtype=float)

        scores = np.zeros(n, dtype=float)
        for i in range(n):
            avg_path = sum(self._path_length(X[i], t) for t in self.trees) / len(self.trees)
            scores[i] = float(2.0 ** (-avg_path / c_n))
        return np.clip(scores, 0.0, 1.0)


def extract_device_features(devices: list[Any]) -> np.ndarray:
    """Converts Device ORM objects into numeric feature matrix for Isolation Forest."""
    rows = []
    for d in devices:
        port_nums = {p.port_number for p in d.ports}
        rows.append([
            float(len(port_nums)),
            float(len(port_nums & RISKY_PORTS)),
            float(len(port_nums & CLEARTEXT_PORTS)),
            float(d.risk_score or 0),
            float(len(d.findings)),
            1.0 if getattr(d, 'is_randomized_mac', False) else 0.0,
            float(getattr(d, 'centrality_score', 0.0) or 0.0),
        ])
    return np.array(rows, dtype=float) if rows else np.empty((0, len(FEATURE_NAMES)))


def score_scan_anomalies(
    devices: list[Any],
    existing_baselines: dict[str, Any] | None = None,
    previous_ip_mac: dict[str, str] | None = None,
    threshold: float = 0.56,
) -> tuple[list[dict[str, Any]], dict[int, tuple[float, bool]]]:
    """
    Combines ML Isolation Forest outlier detection with stateful baseline drift checks
    (New/Rogue device, ARP MAC spoofing/flapping, Port drift, Randomized MAC detection).

    Returns:
      - anomaly_events: list of dicts ready to persist as AnomalyEvent rows
      - device_scores: {device.id: (score, is_anomalous)}
    """
    events: list[dict[str, Any]] = []
    device_scores: dict[int, tuple[float, bool]] = {}

    if not devices:
        return events, device_scores

    X = extract_device_features(devices)
    detector = IsolationForestDetector(n_trees=80, sample_size=64, random_state=42)
    ml_scores = detector.fit_score(X) if len(devices) >= 4 else np.zeros(len(devices))

    means = X.mean(axis=0) if len(devices) >= 2 else np.zeros(len(FEATURE_NAMES))
    stds = X.std(axis=0) + 1e-6 if len(devices) >= 2 else np.ones(len(FEATURE_NAMES))

    baselines = existing_baselines or {}
    prev_map = previous_ip_mac or {}

    # Detect duplicate MAC across different IPs inside the same scan
    mac_to_ips: dict[str, list[str]] = {}
    for d in devices:
        mac = (d.mac_address or '').lower()
        if mac and mac != 'n/a':
            mac_to_ips.setdefault(mac, []).append(d.ip_address)

    for idx, dev in enumerate(devices):
        score = round(float(ml_scores[idx]), 3)
        is_outlier = (len(devices) >= 4 and score >= threshold and (dev.risk_score >= 30 or len(dev.ports) >= 3))
        device_scores[dev.id] = (score, is_outlier)

        if is_outlier:
            # Compute top contributing features via z-score attribution
            zscores = (X[idx] - means) / stds
            top_feats = sorted(
                [(FEATURE_NAMES[j], round(float(X[idx][j]), 2), round(float(zscores[j]), 2)) for j in range(len(FEATURE_NAMES)) if zscores[j] > 0.7],
                key=lambda t: -t[2],
            )[:3]
            feat_text = ', '.join(f'{name}={val} (+{z}σ)' for name, val, z in top_feats) or 'composite host profile'
            events.append({
                'event_type': 'ML_OUTLIER',
                'severity': 'High' if score >= 0.72 else 'Medium',
                'title': f'Isolation Forest Anomaly Detected on {dev.ip_address}',
                'description': (
                    f"Host {dev.ip_address} ({dev.hostname or dev.device_type}) deviates strongly from the subnet behavioral baseline "
                    f"(score {score:.2f}). Top drivers: {feat_text}."
                ),
                'source_ip': dev.ip_address,
                'source_mac': dev.mac_address,
                'score': score,
                'evidence_json': json.dumps({'model': 'IsolationForest-LTZ', 'score': score, 'drivers': top_feats}),
                'remediation': 'Inspect open services and active processes on this host; confirm authorized role or isolate on a quarantine VLAN.',
            })

        mac_key = (dev.mac_address or '').lower()
        lookup_id = mac_key if mac_key and mac_key != 'n/a' else dev.ip_address

        # ARP IP-MAC change across scans (spoofing indicator!)
        if dev.ip_address in prev_map and mac_key and mac_key != 'n/a':
            old_mac = prev_map[dev.ip_address].lower()
            if old_mac and old_mac != 'n/a' and old_mac != mac_key:
                events.append({
                    'event_type': 'ARP_SPOOF',
                    'severity': 'Critical' if dev.is_gateway else 'High',
                    'title': f"MAC Address Flapping / Potential ARP Spoof on {dev.ip_address}",
                    'description': f"IP {dev.ip_address} previously resolved to {old_mac} and now resolves to {mac_key}.",
                    'source_ip': dev.ip_address,
                    'source_mac': mac_key,
                    'score': 0.94 if dev.is_gateway else 0.78,
                    'evidence_json': json.dumps({'previous_mac': old_mac, 'current_mac': mac_key, 'is_gateway': dev.is_gateway}),
                    'remediation': 'Verify hardware replacement immediately. If unexpected, enable Dynamic ARP Inspection (DAI) and inspect rogue hosts.',
                })

        # Baseline Drift: New device or unexpected new ports
        if baselines:
            base = baselines.get(lookup_id)
            if base is None:
                events.append({
                    'event_type': 'NEW_DEVICE',
                    'severity': 'High' if dev.risk_score >= 60 else 'Medium',
                    'title': f'New Unrecognized Asset Joined Subnet ({dev.ip_address})',
                    'description': f"Device {dev.ip_address} (MAC: {dev.mac_address}, Vendor: {dev.vendor}) is not in your Trusted Asset Baseline.",
                    'source_ip': dev.ip_address,
                    'source_mac': dev.mac_address,
                    'score': 0.65 if dev.risk_score >= 60 else 0.42,
                    'evidence_json': json.dumps({'vendor': dev.vendor, 'ports': [p.port_number for p in dev.ports]}),
                    'remediation': 'Verify ownership and click "Trust Asset" in the Threat Center, or block the device on your router/NAC.',
                })
            else:
                try:
                    expected_ports = set(json.loads(base.expected_ports_json or '[]'))
                except Exception:
                    expected_ports = set()
                observed_ports = {p.port_number for p in dev.ports}
                new_ports = sorted(observed_ports - expected_ports)
                if new_ports and expected_ports:
                    events.append({
                        'event_type': 'PORT_DRIFT',
                        'severity': 'High' if (set(new_ports) & RISKY_PORTS) else 'Medium',
                        'title': f'Unexpected New Open Ports on {dev.ip_address}: {new_ports}',
                        'description': f"Previously baselined host opened new listener ports ({new_ports}) not present in approved baseline.",
                        'source_ip': dev.ip_address,
                        'source_mac': dev.mac_address,
                        'score': 0.74 if (set(new_ports) & RISKY_PORTS) else 0.48,
                        'evidence_json': json.dumps({'expected_ports': sorted(expected_ports), 'new_ports': new_ports}),
                        'remediation': 'Audit newly launched daemons or update the asset baseline if these services were intentionally deployed.',
                    })

        # Randomized MAC advisory (not malicious alone, good for visibility)
        if getattr(dev, 'is_randomized_mac', False):
            events.append({
                'event_type': 'MAC_RANDOMIZED',
                'severity': 'Low',
                'title': f'Randomized / Private MAC Detected ({dev.ip_address})',
                'description': f"MAC {dev.mac_address} has the IEEE LAA privacy bit set (common on modern iOS/Android/Windows clients).",
                'source_ip': dev.ip_address,
                'source_mac': dev.mac_address,
                'score': 0.25,
                'evidence_json': json.dumps({'mac': dev.mac_address}),
                'remediation': 'Disable MAC randomization on trusted corporate/home Wi-Fi profiles if persistent NAC tracking is required.',
            })

    # Duplicate MAC across multiple IPs
    for mac, ips in mac_to_ips.items():
        if len(ips) > 1:
            events.append({
                'event_type': 'ARP_SPOOF',
                'severity': 'High',
                'title': f'Duplicate MAC Claiming Multiple IPs ({mac})',
                'description': f"Single MAC address {mac} resolved for multiple IP addresses ({', '.join(sorted(ips))}). May indicate ARP spoofing or proxy-ARP bridge.",
                'source_ip': ips[0],
                'source_mac': mac,
                'score': 0.81,
                'evidence_json': json.dumps({'mac': mac, 'ips': sorted(ips)}),
                'remediation': 'Inspect Layer-2 switch MAC tables and enable Port Security / Dynamic ARP Inspection.',
            })

    return events, device_scores

from dataclasses import dataclass
from typing import Any

import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.metrics import (
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler

FEATURE_NAMES = [
    "burst_velocity",
    "failure_ratio",
    "priv_ratio",
    "off_hours_ratio",
    "suspicious_ratio",
    "avg_entropy",
    "distinct_targets",
    "success_after_failure",
]


def _generate_labeled_telemetry_dataset(seed: int = 42) -> tuple[np.ndarray, np.ndarray]:
    """
    Generate a reproducible, domain-calibrated cybersecurity entity dataset
    covering benign corporate baselines vs. brute-force, password spraying,
    privilege escalation, and LOLBin execution patterns.
    """
    rng = np.random.default_rng(seed)

    # Benign corporate baseline (label = 0)
    n_benign = 240
    benign = np.column_stack([
        rng.uniform(0.05, 0.9, n_benign),     # burst_velocity
        rng.uniform(0.0, 0.15, n_benign),     # failure_ratio
        rng.uniform(0.0, 0.12, n_benign),     # priv_ratio
        rng.uniform(0.0, 0.25, n_benign),     # off_hours_ratio
        rng.uniform(0.0, 0.05, n_benign),     # suspicious_ratio
        rng.uniform(3.1, 4.15, n_benign),     # avg_entropy
        rng.integers(1, 3, n_benign),         # distinct_targets
        np.zeros(n_benign),                   # success_after_failure
    ])

    # Malicious / anomalous entities (label = 1)
    # Mix of brute-force, spraying, priv-esc, and encoded LOLBins
    n_brute = 25
    brute = np.column_stack([
        rng.uniform(1.8, 12.0, n_brute),
        rng.uniform(0.65, 1.0, n_brute),
        rng.uniform(0.0, 0.2, n_brute),
        rng.uniform(0.2, 1.0, n_brute),
        rng.uniform(0.6, 1.0, n_brute),
        rng.uniform(4.0, 4.6, n_brute),
        rng.integers(1, 4, n_brute),
        rng.choice([0.0, 1.0], size=n_brute, p=[0.6, 0.4]),
    ])

    n_spray = 20
    spray = np.column_stack([
        rng.uniform(1.2, 8.0, n_spray),
        rng.uniform(0.75, 1.0, n_spray),
        rng.uniform(0.0, 0.1, n_spray),
        rng.uniform(0.3, 1.0, n_spray),
        rng.uniform(0.7, 1.0, n_spray),
        rng.uniform(3.9, 4.4, n_spray),
        rng.integers(5, 15, n_spray),
        np.zeros(n_spray),
    ])

    n_lolbin = 20
    lolbin = np.column_stack([
        rng.uniform(0.6, 4.5, n_lolbin),
        rng.uniform(0.0, 0.3, n_lolbin),
        rng.uniform(0.4, 1.0, n_lolbin),
        rng.uniform(0.3, 1.0, n_lolbin),
        rng.uniform(0.5, 1.0, n_lolbin),
        rng.uniform(4.45, 5.4, n_lolbin),
        rng.integers(1, 3, n_lolbin),
        rng.choice([0.0, 1.0], size=n_lolbin, p=[0.5, 0.5]),
    ])

    X = np.vstack([benign, brute, spray, lolbin]).astype(float)
    y = np.concatenate([
        np.zeros(n_benign, dtype=int),
        np.ones(n_brute + n_spray + n_lolbin, dtype=int),
    ])
    return X, y


@dataclass
class IsolationForestArtifact:
    scaler: StandardScaler
    model: IsolationForest
    X_test: np.ndarray
    y_test: np.ndarray
    decision_min: float
    decision_max: float


class BehavioralIsolationForest:
    """Unsupervised Isolation Forest trained on benign baseline with held-out evaluation."""

    def __init__(self):
        self._artifact: IsolationForestArtifact | None = None

    def _ensure_trained(self) -> IsolationForestArtifact:
        if self._artifact is not None:
            return self._artifact

        X, y = _generate_labeled_telemetry_dataset(seed=42)
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=0.30, stratify=y, random_state=42
        )

        # Train unsupervised Isolation Forest strictly on normal baseline traffic
        X_train_normal = X_train[y_train == 0]
        scaler = StandardScaler()
        X_train_scaled = scaler.fit_transform(X_train_normal)

        model = IsolationForest(
            n_estimators=150,
            contamination=0.04,
            max_samples="auto",
            random_state=42,
        )
        model.fit(X_train_scaled)

        # Calibrate decision score bounds on validation/test distribution
        test_scores = -model.decision_function(scaler.transform(X_test))
        d_min = float(np.percentile(test_scores, 2))
        d_max = float(np.percentile(test_scores, 98))

        self._artifact = IsolationForestArtifact(
            scaler=scaler,
            model=model,
            X_test=X_test,
            y_test=y_test,
            decision_min=d_min,
            decision_max=max(d_max, d_min + 1e-4),
        )
        return self._artifact

    def score_entity(self, profile: dict[str, Any]) -> dict[str, float]:
        art = self._ensure_trained()
        vec = np.array([[
            float(profile.get("burst_velocity", 0.0)),
            float(profile.get("failure_ratio", 0.0)),
            float(profile.get("priv_ratio", 0.0)),
            float(profile.get("off_hours_ratio", 0.0)),
            float(profile.get("suspicious_ratio", 0.0)),
            float(profile.get("avg_entropy", 3.5)),
            float(profile.get("distinct_targets", 1)),
            1.0 if profile.get("success_after_failure") else 0.0,
        ]], dtype=float)

        scaled = art.scaler.transform(vec)
        raw_anomaly = float(-art.model.decision_function(scaled)[0])
        normalized = (raw_anomaly - art.decision_min) / (art.decision_max - art.decision_min)
        score_0_100 = float(np.clip(normalized * 100.0, 1.0, 99.0))
        is_outlier = int(art.model.predict(scaled)[0] == -1)
        return {
            "iforest_score": round(score_0_100, 1),
            "iforest_raw_decision": round(raw_anomaly, 4),
            "iforest_outlier": bool(is_outlier),
        }

    def evaluate(self) -> dict[str, Any]:
        art = self._ensure_trained()
        X_test_scaled = art.scaler.transform(art.X_test)
        preds_raw = art.model.predict(X_test_scaled)
        y_pred = np.where(preds_raw == -1, 1, 0)
        anomaly_scores = -art.model.decision_function(X_test_scaled)

        tn, fp, fn, tp = confusion_matrix(art.y_test, y_pred).ravel()
        return {
            "model_name": "IsolationForest(n_estimators=150, StandardScaler)",
            "features_count": len(FEATURE_NAMES),
            "feature_names": FEATURE_NAMES,
            "test_samples": int(len(art.y_test)),
            "positive_samples": int(np.sum(art.y_test == 1)),
            "negative_samples": int(np.sum(art.y_test == 0)),
            "precision": round(float(precision_score(art.y_test, y_pred, zero_division=0)), 4),
            "recall": round(float(recall_score(art.y_test, y_pred, zero_division=0)), 4),
            "f1_score": round(float(f1_score(art.y_test, y_pred, zero_division=0)), 4),
            "roc_auc": round(float(roc_auc_score(art.y_test, anomaly_scores)), 4),
            "confusion_matrix": {
                "tp": int(tp),
                "fp": int(fp),
                "tn": int(tn),
                "fn": int(fn),
            },
        }


ml_anomaly_model = BehavioralIsolationForest()

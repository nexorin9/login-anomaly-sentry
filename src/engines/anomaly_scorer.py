"""Unified anomaly scoring interface for login anomaly detection."""

from __future__ import annotations

import numpy as np


class AnomalyScorer:
    """Unified interface for anomaly scoring across detection engines."""

    def __init__(self, normalize: bool = True):
        """Initialize the anomaly scorer.

        Args:
            normalize: Whether to normalize scores to [0, 1] range.
        """
        self.normalize = normalize

    def normalize_scores(
        self, scores: np.ndarray, direction: str = "lower_anomaly"
    ) -> np.ndarray:
        """Normalize anomaly scores to [0, 1] range.

        Args:
            scores: Raw anomaly scores.
            direction: 'lower_anomaly' for IsolationForest (lower=more anomalous),
                      or 'higher_anomaly' for scores where higher=more anomalous.

        Returns:
            Normalized scores in [0, 1] where 1 = most anomalous.
        """
        scores = np.array(scores, dtype=float)
        min_s, max_s = scores.min(), scores.max()

        if min_s == max_s:
            return np.ones_like(scores) * 0.5

        normalized = (scores - min_s) / (max_s - min_s)

        if direction == "lower_anomaly":
            normalized = 1.0 - normalized

        return normalized

    def combine_scores(
        self, scores_list: list[np.ndarray], weights: list[float] | None = None
    ) -> np.ndarray:
        """Combine multiple score arrays into a weighted average.

        Args:
            scores_list: List of score arrays to combine.
            weights: Optional list of weights (must sum to 1). Defaults to equal weights.

        Returns:
            Combined scores array.
        """
        if not scores_list:
            return np.array([])

        n = len(scores_list)
        if weights is None:
            weights = [1.0 / n] * n
        else:
            weights = np.array(weights, dtype=float)
            weights = weights / weights.sum()

        combined = np.zeros_like(scores_list[0], dtype=float)
        for score_arr, w in zip(scores_list, weights):
            combined += w * score_arr

        return combined

    def rank_accounts(
        self, accounts: list[str], scores: np.ndarray, top_k: int | None = None
    ) -> list[tuple[str, float]]:
        """Rank accounts by anomaly score (descending).

        Args:
            accounts: List of account identifiers.
            scores: Anomaly scores for each account.
            top_k: Optional number of top accounts to return.

        Returns:
            List of (account, score) tuples sorted by score descending.
        """
        indexed = sorted(zip(accounts, scores), key=lambda x: x[1], reverse=True)

        if top_k is not None:
            indexed = indexed[:top_k]

        return indexed

    def classify_risk(
        self, scores: np.ndarray, thresholds: tuple[float, float] = (0.7, 0.4)
    ) -> np.ndarray:
        """Classify accounts into risk levels based on normalized scores.

        Args:
            scores: Normalized anomaly scores in [0, 1].
            thresholds: (high_threshold, low_threshold) for risk classification.

        Returns:
            Array of risk labels: 2=high, 1=medium, 0=low.
        """
        high_thresh, low_thresh = thresholds
        labels = np.zeros_like(scores, dtype=int)
        labels[scores >= high_thresh] = 2
        labels[(scores >= low_thresh) & (scores < high_thresh)] = 1
        return labels
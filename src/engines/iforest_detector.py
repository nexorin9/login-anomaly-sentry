"""Isolation Forest anomaly detection engine for login anomaly detection."""

from __future__ import annotations

import numpy as np
from sklearn.ensemble import IsolationForest


class IsolationForestDetector:
    """Isolation Forest engine for detecting anomalous login patterns."""

    def __init__(
        self,
        n_estimators: int = 100,
        contamination: float = 0.05,
        max_samples: str = "auto",
        random_state: int = 42,
    ):
        """Initialize IsolationForest detector.

        Args:
            n_estimators: Number of base estimators in the ensemble.
            contamination: Expected proportion of outliers in the dataset.
            max_samples: Number of samples to draw to train each base estimator.
            random_state: Random seed for reproducibility.
        """
        self.n_estimators = n_estimators
        self.contamination = contamination
        self.max_samples = max_samples
        self.random_state = random_state
        self._model: IsolationForest | None = None

    def fit(self, X: np.ndarray) -> "IsolationForestDetector":
        """Train the Isolation Forest model on feature vectors.

        Args:
            X: Feature matrix of shape (n_samples, n_features).

        Returns:
            self for method chaining.
        """
        self._model = IsolationForest(
            n_estimators=self.n_estimators,
            contamination=self.contamination,
            max_samples=self.max_samples,
            random_state=self.random_state,
        )
        self._model.fit(X)
        return self

    def detect(self, X: np.ndarray) -> np.ndarray:
        """Detect anomalies in feature vectors.

        Args:
            X: Feature matrix of shape (n_samples, n_features).

        Returns:
            Array of anomaly labels: -1 for anomalies, 1 for normal.
        """
        if self._model is None:
            raise RuntimeError("Model not fitted. Call fit() before detect().")
        return self._model.predict(X)

    def score(self, X: np.ndarray) -> np.ndarray:
        """Compute anomaly scores (lower = more anomalous).

        Args:
            X: Feature matrix of shape (n_samples, n_features).

        Returns:
            Array of anomaly scores.
        """
        if self._model is None:
            raise RuntimeError("Model not fitted. Call fit() before score().")
        return self._model.decision_function(X)

    def predict(self, X: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
        """Detect anomalies and return labels with scores.

        Args:
            X: Feature matrix of shape (n_samples, n_features).

        Returns:
            Tuple of (labels, scores) where labels are -1 (anomaly) or 1 (normal),
            and scores are anomaly scores (lower = more anomalous).
        """
        labels = self.detect(X)
        scores = self.score(X)
        return labels, scores

    def get_contamination(self) -> float:
        """Return the contamination parameter value."""
        return self.contamination

    def set_contamination(self, contamination: float) -> "IsolationForestDetector":
        """Update contamination parameter and recreate model.

        Args:
            contamination: New contamination value.

        Returns:
            self for method chaining.
        """
        self.contamination = contamination
        self._model = None  # Force refit with new contamination
        return self
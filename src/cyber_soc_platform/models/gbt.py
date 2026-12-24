"""Fast pure-NumPy Gradient Boosted Decision Trees optimized for trinary {-1, 0, 1} features."""

from __future__ import annotations

from dataclasses import dataclass

import numpy as np

from .linear import _sigmoid


@dataclass
class _TreeNode:
    is_leaf: bool
    value: float = 0.0
    feature_idx: int = -1
    threshold: float = 0.0
    left: "_TreeNode | None" = None
    right: "_TreeNode | None" = None


class PureNumPyGBT:
    """Fast vectorized binary log-loss GBT with zero external ML libraries."""

    def __init__(
        self,
        n_estimators: int = 45,
        learning_rate: float = 0.14,
        max_depth: int = 2,
        lambda_l2: float = 5.0,
        min_samples_leaf: int = 25,
    ) -> None:
        self.n_estimators = n_estimators
        self.learning_rate = learning_rate
        self.max_depth = max_depth
        self.lambda_l2 = lambda_l2
        self.min_samples_leaf = min_samples_leaf
        self.base_score_: float = 0.0
        self.trees_: list[_TreeNode] = []

    def _fit_node(
        self,
        X: np.ndarray,
        g: np.ndarray,
        h: np.ndarray,
        candidates: list[np.ndarray],
        depth: int,
    ) -> _TreeNode:
        G_tot = float(np.sum(g))
        H_tot = float(np.sum(h))
        leaf_val = -G_tot / (H_tot + self.lambda_l2)
        if depth >= self.max_depth or len(g) < 2 * self.min_samples_leaf:
            return _TreeNode(is_leaf=True, value=leaf_val)

        parent_score = (G_tot * G_tot) / (H_tot + self.lambda_l2)
        best_gain = 1e-6
        best_feat = -1
        best_thr = 0.0
        best_mask: np.ndarray | None = None

        for j in range(X.shape[1]):
            thrs = candidates[j]
            if len(thrs) == 0:
                continue
            col = X[:, j]
            for thr in thrs:
                left_mask = col <= thr
                n_left = int(np.sum(left_mask))
                if n_left < self.min_samples_leaf or (len(g) - n_left) < self.min_samples_leaf:
                    continue
                G_l = float(np.sum(g[left_mask]))
                H_l = float(np.sum(h[left_mask]))
                G_r = G_tot - G_l
                H_r = H_tot - H_l
                gain = (G_l * G_l) / (H_l + self.lambda_l2) + (G_r * G_r) / (H_r + self.lambda_l2) - parent_score
                if gain > best_gain:
                    best_gain = gain
                    best_feat = j
                    best_thr = float(thr)
                    best_mask = left_mask

        if best_feat == -1 or best_mask is None:
            return _TreeNode(is_leaf=True, value=leaf_val)

        right_mask = ~best_mask
        left = self._fit_node(X[best_mask], g[best_mask], h[best_mask], candidates, depth + 1)
        right = self._fit_node(X[right_mask], g[right_mask], h[right_mask], candidates, depth + 1)
        return _TreeNode(
            is_leaf=False,
            feature_idx=best_feat,
            threshold=best_thr,
            left=left,
            right=right,
        )

    def _predict_tree(self, node: _TreeNode, X: np.ndarray) -> np.ndarray:
        n = X.shape[0]
        if node.is_leaf:
            return np.full(n, node.value, dtype=float)
        out = np.empty(n, dtype=float)
        mask = X[:, node.feature_idx] <= node.threshold
        if np.any(mask):
            assert node.left is not None
            out[mask] = self._predict_tree(node.left, X[mask])
        if np.any(~mask):
            assert node.right is not None
            out[~mask] = self._predict_tree(node.right, X[~mask])
        return out

    def fit(self, X: np.ndarray, y: np.ndarray) -> "PureNumPyGBT":
        arr = np.asarray(X, dtype=float)
        yv = np.asarray(y, dtype=float)
        p0 = float(np.clip(np.mean(yv), 1e-4, 1.0 - 1e-4))
        self.base_score_ = float(np.log(p0 / (1.0 - p0)))
        raw = np.full(len(yv), self.base_score_, dtype=float)

        # Exploit discrete {-1, 0, 1} values cleanly -> at most 2 split thresholds per feature
        candidates: list[np.ndarray] = []
        for j in range(arr.shape[1]):
            uniq = np.unique(arr[:, j])
            if len(uniq) <= 4:
                candidates.append(0.5 * (uniq[:-1] + uniq[1:]) if len(uniq) > 1 else np.asarray([], dtype=float))
            else:
                candidates.append(np.unique(np.quantile(arr[:, j], np.linspace(0.1, 0.9, 8))))

        self.trees_ = []
        for _ in range(self.n_estimators):
            p = _sigmoid(raw)
            g = p - yv
            h = np.clip(p * (1.0 - p), 1e-4, 0.25)
            tree = self._fit_node(arr, g, h, candidates, depth=0)
            self.trees_.append(tree)
            raw += self.learning_rate * self._predict_tree(tree, arr)
        return self

    def predict_proba(self, X: np.ndarray) -> np.ndarray:
        arr = np.asarray(X, dtype=float)
        raw = np.full(arr.shape[0], self.base_score_, dtype=float)
        for tree in self.trees_:
            raw += self.learning_rate * self._predict_tree(tree, arr)
        return _sigmoid(raw)

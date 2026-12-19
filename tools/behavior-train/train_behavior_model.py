#!/usr/bin/env python3
"""Train the C2H6O behavior model (standardized logistic regression, pure Python).

Input: session feature jsonl produced by the service (behavior-sessions.jsonl)
or by featurize_events.py, plus a label file mapping sessionId -> 0/1.
Output: behavior-model.json consumed by C2H6O.Service BehaviorModel.

This baseline intentionally has zero third-party dependencies so it can run on
the same Windows machine where telemetry is collected.  Once enough labeled
sessions exist, swap the trainer for LightGBM/ONNX without changing the schema.
"""

import argparse
import json
import math
import os
import random
import sys
from collections import OrderedDict

from behavior_features import FEATURE_NAMES


def norm_label(v):
    if isinstance(v, bool):
        return 1 if v else 0
    if isinstance(v, (int, float)):
        return 1 if int(v) != 0 else 0
    s = str(v).strip().lower()
    if s in ("1", "malicious", "malware", "bad", "positive", "true", "yes", "威胁", "恶意"):
        return 1
    if s in ("0", "clean", "benign", "good", "negative", "false", "no", "正常", "良性"):
        return 0
    raise ValueError(f"unknown label: {v!r}")


def read_labels(path):
    labels = {}
    if not path:
        return labels
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            row = json.loads(line)
            sid = row.get("sessionId") or row.get("session_id") or row.get("id")
            if not sid:
                continue
            labels[str(sid)] = norm_label(row.get("label"))
    return labels


def load_sessions(paths):
    rows = []
    if isinstance(paths, str):
        paths = [paths]
    for path in paths:
        for fp in ([os.path.join(path, f) for f in sorted(os.listdir(path))
                    if f.startswith("behavior-sessions") and f.endswith(".jsonl")]
                   if os.path.isdir(path) else [path]):
            with open(fp, encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if line:
                        try:
                            rows.append(json.loads(line))
                        except json.JSONDecodeError:
                            pass
    return rows


def sigmoid(z):
    if z >= 0:
        ez = math.exp(-min(z, 60))
        return 1.0 / (1.0 + ez)
    ez = math.exp(max(z, -60))
    return ez / (1.0 + ez)


def vector(features):
    features = features or {}
    return [float(features.get(name, 0.0) or 0.0) for name in FEATURE_NAMES]


def auc_score(labels, scores):
    pairs = sorted(zip(scores, labels))
    n_pos = sum(1 for _, y in pairs if y == 1)
    n_neg = len(pairs) - n_pos
    if n_pos == 0 or n_neg == 0:
        return 0.5
    rank_sum = 0.0
    i = 0
    while i < len(pairs):
        j = i
        while j + 1 < len(pairs) and pairs[j + 1][0] == pairs[i][0]:
            j += 1
        avg_rank = (i + j) / 2.0 + 1.0
        for k in range(i, j + 1):
            if pairs[k][1] == 1:
                rank_sum += avg_rank
        i = j + 1
    return (rank_sum - n_pos * (n_pos + 1) / 2.0) / (n_pos * n_neg)


def metrics(labels, probs, threshold):
    tp = fp = tn = fn = 0
    for y, p in zip(labels, probs):
        pred = 1 if p >= threshold else 0
        if pred and y:
            tp += 1
        elif pred and not y:
            fp += 1
        elif not pred and not y:
            tn += 1
        else:
            fn += 1
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    acc = (tp + tn) / max(1, tp + fp + tn + fn)
    return {
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "precision": round(prec, 4), "recall": round(rec, 4),
        "fpr": round(fpr, 4), "accuracy": round(acc, 4),
    }


def train(xs, ys, mean, scale, epochs=160, lr=0.05, l2=1e-3):
    xs_norm = [[(x[i] - mean[i]) / scale[i] for i in range(len(mean))] for x in xs]
    w = [0.0] * len(mean)
    b = 0.0
    m_w = [0.0] * len(w)
    v_w = [0.0] * len(w)
    m_b = 0.0
    v_b = 0.0
    n = len(xs_norm)
    pos = sum(ys)
    neg = n - pos
    w_pos = n / (2.0 * pos) if pos else 1.0
    w_neg = n / (2.0 * neg) if neg else 1.0
    beta1, beta2, eps = 0.9, 0.999, 1e-8

    for epoch in range(1, epochs + 1):
        gw = [0.0] * len(w)
        gb = 0.0
        for x, y in zip(xs_norm, ys):
            z = b + sum(wi * xi for wi, xi in zip(w, x))
            p = sigmoid(z)
            cost = (w_pos if y == 1 else w_neg) * (p - y)
            gb += cost
            for i in range(len(w)):
                gw[i] += cost * x[i]
        for i in range(len(w)):
            gw[i] = gw[i] / n + l2 * w[i]
            m_w[i] = beta1 * m_w[i] + (1 - beta1) * gw[i]
            v_w[i] = beta2 * v_w[i] + (1 - beta2) * gw[i] * gw[i]
            m_hat = m_w[i] / (1 - beta1 ** epoch)
            v_hat = v_w[i] / (1 - beta2 ** epoch)
            w[i] -= lr * m_hat / (math.sqrt(v_hat) + eps)
        gb /= n
        m_b = beta1 * m_b + (1 - beta1) * gb
        v_b = beta2 * v_b + (1 - beta2) * gb * gb
        m_hat_b = m_b / (1 - beta1 ** epoch)
        v_hat_b = v_b / (1 - beta2 ** epoch)
        b -= lr * m_hat_b / (math.sqrt(v_hat_b) + eps)
    return w, b


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sessions", nargs="+", required=True,
                    help="session feature jsonl file or directory")
    ap.add_argument("--labels", help="optional labels jsonl: {sessionId, label}")
    ap.add_argument("--out", required=True, help="output behavior-model.json")
    ap.add_argument("--epochs", type=int, default=160)
    ap.add_argument("--lr", type=float, default=0.05)
    ap.add_argument("--test-ratio", type=float, default=0.2)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--version", default="behavior-logreg-v1")
    args = ap.parse_args()

    labels_map = read_labels(args.labels)
    rows = load_sessions(args.sessions)
    data = []
    skipped = 0
    for row in rows:
        sid = str(row.get("sessionId") or row.get("session_id") or "")
        label = labels_map.get(sid, row.get("label"))
        if label is None:
            skipped += 1
            continue
        try:
            y = norm_label(label)
        except ValueError:
            skipped += 1
            continue
        data.append((vector(row.get("features")), y, sid))

    if len(data) < 10:
        print(f"ERROR: need at least 10 labeled sessions, got {len(data)} (skipped unlabeled={skipped})", file=sys.stderr)
        sys.exit(2)
    pos = sum(y for _, y, _ in data)
    neg = len(data) - pos
    if pos == 0 or neg == 0:
        print("ERROR: dataset needs both benign(0) and malicious(1) sessions", file=sys.stderr)
        sys.exit(2)

    rng = random.Random(args.seed)
    idx = list(range(len(data)))
    rng.shuffle(idx)
    test_n = max(1, int(len(data) * args.test_ratio))
    test_idx = set(idx[:test_n])
    train_data = [data[i] for i in range(len(data)) if i not in test_idx]
    test_data = [data[i] for i in range(len(data)) if i in test_idx]

    train_xs = [x for x, _, _ in train_data]
    train_ys = [y for _, y, _ in train_data]
    n = len(train_xs)
    mean = [sum(x[i] for x in train_xs) / n for i in range(len(FEATURE_NAMES))]
    scale = []
    for i in range(len(FEATURE_NAMES)):
        var = sum((x[i] - mean[i]) ** 2 for x in train_xs) / n
        scale.append(max(math.sqrt(var), 1.0))

    w, b = train(train_xs, train_ys, mean, scale, epochs=args.epochs, lr=args.lr)
    threshold = 0.5

    test_ys = [y for _, y, _ in test_data]
    test_scores = []
    for x, _, _ in test_data:
        z = b + sum(w[i] * ((x[i] - mean[i]) / scale[i]) for i in range(len(w)))
        test_scores.append(sigmoid(z))


    model = OrderedDict([
        ("version", args.version),
        ("inputSchema", "behavior-features-v1"),
        ("threshold", threshold),
        ("bias", round(b, 8)),
        ("mean", OrderedDict((name, round(mean[i], 8)) for i, name in enumerate(FEATURE_NAMES))),
        ("scale", OrderedDict((name, round(scale[i], 8)) for i, name in enumerate(FEATURE_NAMES))),
        ("weights", OrderedDict(
            (name, round(w[i], 8)) for i, name in enumerate(FEATURE_NAMES)
            if abs(w[i]) > 1e-7)),
        ("trainedOn", len(data)),
        ("positives", pos),
        ("negatives", neg),
        ("skippedUnlabeled", skipped),
        ("metrics", {
            "testAuc": round(auc_score(test_ys, test_scores), 4),
            "test": metrics(test_ys, test_scores, threshold),
            "train": metrics(train_ys, [
                sigmoid(b + sum(w[i] * ((x[i] - mean[i]) / scale[i]) for i in range(len(w))))
                for x in train_xs], threshold),
        }),
    ])

    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(model, f, ensure_ascii=False, indent=2)
    print(json.dumps({
        "out": args.out, "sessions": len(data), "positives": pos, "negatives": neg,
        "skippedUnlabeled": skipped, "testAuc": model["metrics"]["testAuc"],
        "test": model["metrics"]["test"],
    }, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()

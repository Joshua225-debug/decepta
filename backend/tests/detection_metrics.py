"""Score Decepta against the labelled corpus and print a report.

Run from C:\\dev\\decepta:
    python -m backend.tests.detection_metrics
"""
from backend.app.analyzers.message_analyzer import analyze_message
from backend.tests.detection_corpus import CASES, FLAGGED


def evaluate():
    rows, tp, tn, fp, fn = [], 0, 0, 0, 0
    for case in CASES:
        result = analyze_message(case.text)
        flagged = result.risk_level in FLAGGED
        if case.phishing and flagged:
            tp += 1
            outcome = "TP"
        elif case.phishing:
            fn += 1
            outcome = "FN"
        elif flagged:
            fp += 1
            outcome = "FP"
        else:
            tn += 1
            outcome = "TN"
        rows.append((outcome, case.name, result.risk_score, result.risk_level))
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    return rows, {"TP": tp, "TN": tn, "FP": fp, "FN": fn,
                  "precision": precision, "recall": recall}


def main():
    rows, m = evaluate()
    for outcome, name, score, level in rows:
        print(f"{outcome}  {score:>3}  {level:<10}  {name}")
    print()
    print(f"TP={m['TP']}  TN={m['TN']}  FP={m['FP']}  FN={m['FN']}")
    print(f"precision={m['precision']:.2f}  recall={m['recall']:.2f}")


if __name__ == "__main__":
    main()

"""Steps 8-12 - train and evaluate the Normal vs Suspicious alert classifier.

Usage: python src/train_model.py
Outputs: models/alert_classifier.joblib, reports/model_comparison.csv,
         reports/figures/confusion_matrix_rf.png, reports/figures/feature_importance.png
"""
import sys
from pathlib import Path

import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (ConfusionMatrixDisplay, confusion_matrix, f1_score,
                             precision_score, recall_score)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler
from sklearn.tree import DecisionTreeClassifier

sys.path.insert(0, str(Path(__file__).resolve().parent))
from features import CATEGORICAL, NUMERIC, build_features  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
FIG = ROOT / "reports" / "figures"
FIG.mkdir(parents=True, exist_ok=True)
(ROOT / "models").mkdir(exist_ok=True)


def make_pipeline(model, scale=False):
    num = StandardScaler() if scale else "passthrough"
    pre = ColumnTransformer([("cat", OneHotEncoder(handle_unknown="ignore"), CATEGORICAL), ("num", num, NUMERIC)])
    return Pipeline([("pre", pre), ("model", model)])


def evaluate(name, pipe, X_test, y_test, threshold=0.5):
    proba = pipe.predict_proba(X_test)[:, 1]
    pred = (proba >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_test, pred).ravel()
    return {"Model": name, "Threshold": threshold,
            "Precision": round(precision_score(y_test, pred), 3), "Recall": round(recall_score(y_test, pred), 3),
            "F1": round(f1_score(y_test, pred), 3), "True positives": tp, "False negatives (missed attacks)": fn,
            "False positives (extra work)": fp, "True negatives": tn}


def main():
    df = pd.read_csv(ROOT / "data" / "security_alerts_clean.csv")
    X = build_features(df)
    y = (df["Label"] == "Suspicious").astype(int)
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)
    print(f"Train: {len(X_train)} alerts   Test: {len(X_test)} alerts   Suspicious share: {y.mean():.1%}\n")

    models = {
        "Logistic Regression": make_pipeline(LogisticRegression(max_iter=1000, class_weight="balanced"), scale=True),
        "Decision Tree": make_pipeline(DecisionTreeClassifier(max_depth=6, random_state=42, class_weight="balanced")),
        "Random Forest": make_pipeline(RandomForestClassifier(n_estimators=100, random_state=42, class_weight="balanced")),
    }
    results = []
    for name, pipe in models.items():
        pipe.fit(X_train, y_train)
        results.append(evaluate(name, pipe, X_test, y_test))
    rf = models["Random Forest"]
    results.append(evaluate("Random Forest (recall-tuned)", rf, X_test, y_test, threshold=0.3))
    res = pd.DataFrame(results)
    res.to_csv(ROOT / "reports" / "model_comparison.csv", index=False)
    pd.set_option("display.width", 200)
    print("=== MODEL COMPARISON (positive class = Suspicious) ===")
    print(res.to_string(index=False))

    # Confusion matrix for Random Forest
    pred = rf.predict(X_test)
    fig, ax = plt.subplots(figsize=(4.6, 4))
    ConfusionMatrixDisplay(confusion_matrix(y_test, pred), display_labels=["Normal", "Suspicious"]).plot(ax=ax, cmap="Blues", colorbar=False)
    ax.set_title("Random Forest - confusion matrix (test set)", fontsize=11, loc="left")
    fig.tight_layout()
    fig.savefig(FIG / "confusion_matrix_rf.png", dpi=150)
    plt.close(fig)

    # Feature importance (aggregated back to original feature names)
    names = rf.named_steps["pre"].get_feature_names_out()
    imp = pd.Series(rf.named_steps["model"].feature_importances_, index=names)
    agg = imp.groupby(lambda n: n.split("__")[1].split("_")[0] if n.startswith("cat__") and n.split("__")[1].startswith(("Event", "Process", "Severity")) else n.split("__")[1]).sum()
    agg.index = [i.replace("Event", "Event_Type") if i == "Event" else i for i in agg.index]
    agg = agg.sort_values()
    fig, ax = plt.subplots(figsize=(7, 4))
    agg.plot.barh(ax=ax, color="#2f6db5")
    ax.set_title("What drives the Random Forest decision", loc="left", fontsize=12, fontweight="bold")
    ax.set_xlabel("Importance")
    ax.spines[["top", "right"]].set_visible(False)
    fig.tight_layout()
    fig.savefig(FIG / "feature_importance.png", dpi=150)
    plt.close(fig)

    base = res.iloc[:3].sort_values(["Recall", "F1"], ascending=False)
    best_name = base.iloc[0]["Model"]
    joblib.dump(models[best_name], ROOT / "models" / "alert_classifier.joblib")
    best = base.iloc[0]
    print(f"\nSaved best model by recall, then F1 ({best_name}) to models/alert_classifier.joblib")
    print(f"Healthcare reading: recall {best['Recall']} means {best['False negatives (missed attacks)']} suspicious alerts "
          f"in the test set would be missed at threshold 0.5. Lowering the threshold (see the recall-tuned row) trades extra analyst work for fewer misses.")


if __name__ == "__main__":
    main()

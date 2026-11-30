
import json
import joblib
import pandas as pd

from pathlib import Path
from urllib.parse import urlparse

from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import GroupShuffleSplit
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    classification_report
)

from detector import extract_features, FEATURE_NAMES


BASE = Path(__file__).parent
DATA_PATH = BASE / "data" / "PhiUSIIL_Phishing_URL_Dataset.csv"

MODEL_DIR = BASE / "models"
REPORT_DIR = BASE / "reports"

MODEL_DIR.mkdir(exist_ok=True)
REPORT_DIR.mkdir(exist_ok=True)

print("=" * 50)
print("PHISHGUARD - MODEL TRAINING")
print("=" * 50)

# 1. Load local dataset

if not DATA_PATH.exists():
    raise FileNotFoundError(
        f"Dataset not found: {DATA_PATH}\n"
        "Place the downloaded CSV inside the data folder."
    )

print("\nLoading local dataset...")

df = pd.read_csv(
    DATA_PATH,
    usecols=lambda col: col.lower() in ["url", "label"]
)

df.columns = [col.lower() for col in df.columns]

if not {"url", "label"}.issubset(df.columns):
    raise ValueError("Dataset must contain URL and label columns.")

df = df.dropna(subset=["url", "label"]).copy()

df["url"] = df["url"].astype(str).str.strip()
df["label"] = pd.to_numeric(df["label"], errors="coerce")

df = df.dropna(subset=["label"])
df = df[df["label"].isin([0, 1])]
df = df[df["url"] != ""]

# Dataset labels: 0 = phishing, 1 = legitimate
# Our labels: 1 = phishing, 0 = legitimate

df["label"] = (df["label"] == 0).astype(int)

df = df.drop_duplicates(subset=["url"])

print("Available records:", len(df))

# 2. Sample for low-memory training

if len(df) > 40000:
    df = (
        df.groupby("label", group_keys=False)
        .sample(
            n=min(20000, df["label"].value_counts().min()),
            random_state=42
        )
        .reset_index(drop=True)
    )

print("Selected records:", len(df))

print("\nClass distribution:")
print(df["label"].value_counts())

# 3. Extract URL features

print("\nExtracting URL features...")

features = pd.DataFrame(
    df["url"].apply(extract_features).tolist()
)

features = features[FEATURE_NAMES]
labels = df["label"].reset_index(drop=True)

# 4. Group URLs by hostname

def get_hostname(url):
    parsed = urlparse(
        url if "://" in url else "http://" + url
    )
    return (parsed.hostname or "").lower()


groups = df["url"].apply(get_hostname).reset_index(drop=True)

valid = groups != ""

features = features.loc[valid].reset_index(drop=True)
labels = labels.loc[valid].reset_index(drop=True)
groups = groups.loc[valid].reset_index(drop=True)

# 5. Split without sharing hostnames between train and test

print("\nSplitting training and testing data...")

splitter = GroupShuffleSplit(
    n_splits=10,
    test_size=0.20,
    random_state=42
)

best_split = None
best_difference = float("inf")

for train_idx, test_idx in splitter.split(
    features, labels, groups
):
    if labels.iloc[train_idx].nunique() != 2:
        continue

    if labels.iloc[test_idx].nunique() != 2:
        continue

    difference = abs(
        labels.iloc[test_idx].mean() - labels.mean()
    )

    if difference < best_difference:
        best_difference = difference
        best_split = (train_idx, test_idx)

if best_split is None:
    raise ValueError("Unable to create a valid train/test split.")

train_idx, test_idx = best_split

X_train = features.iloc[train_idx]
X_test = features.iloc[test_idx]

y_train = labels.iloc[train_idx]
y_test = labels.iloc[test_idx]

print("Training records:", len(X_train))
print("Testing records:", len(X_test))

# 6. Train lightweight Random Forest

print("\nTraining Random Forest...")

model = RandomForestClassifier(
    n_estimators=60,
    max_depth=15,
    min_samples_split=5,
    class_weight="balanced",
    random_state=42,
    n_jobs=2
)

model.fit(X_train, y_train)

# 7. Evaluate model

print("\nEvaluating model...")

predictions = model.predict(X_test)

accuracy = accuracy_score(y_test, predictions)
precision = precision_score(y_test, predictions, zero_division=0)
recall = recall_score(y_test, predictions, zero_division=0)
f1 = f1_score(y_test, predictions, zero_division=0)

matrix = confusion_matrix(
    y_test,
    predictions,
    labels=[0, 1]
)

metrics = {
    "model": "Random Forest",
    "dataset": "UCI PhiUSIIL",
    "training_samples": len(X_train),
    "testing_samples": len(X_test),
    "accuracy": float(accuracy),
    "precision": float(precision),
    "recall": float(recall),
    "f1_score": float(f1),
    "confusion_matrix": matrix.tolist(),
    "feature_names": FEATURE_NAMES
}

# 8. Save all generated files

joblib.dump(
    model,
    MODEL_DIR / "phishing_model.joblib"
)

with open(REPORT_DIR / "metrics.json", "w") as f:
    json.dump(metrics, f, indent=4)

report = classification_report(
    y_test,
    predictions,
    labels=[0, 1],
    target_names=["Legitimate", "Phishing"],
    output_dict=True,
    zero_division=0
)

pd.DataFrame(report).transpose().to_csv(
    REPORT_DIR / "classification_report.csv"
)

pd.DataFrame({
    "feature": FEATURE_NAMES,
    "importance": model.feature_importances_
}).sort_values(
    "importance",
    ascending=False
).to_csv(
    REPORT_DIR / "feature_importance.csv",
    index=False
)

print("\n" + "=" * 50)
print("TRAINING COMPLETED!")
print("=" * 50)

print(f"Accuracy:  {accuracy * 100:.2f}%")
print(f"Precision: {precision * 100:.2f}%")
print(f"Recall:    {recall * 100:.2f}%")
print(f"F1 Score:  {f1 * 100:.2f}%")

print("\nConfusion Matrix:")
print(matrix)

print("\nModel saved successfully!")
print("Reports saved successfully!")


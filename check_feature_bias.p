
import pandas as pd
from detector import extract_features, FEATURE_NAMES

df = pd.read_csv(
    "data/PhiUSIIL_Phishing_URL_Dataset.csv",
    usecols=lambda c: c.lower() in ["url", "label"]
)

df.columns = df.columns.str.lower()
df = df.dropna(subset=["url", "label"])
df["label"] = pd.to_numeric(df["label"], errors="coerce")
df = df.dropna(subset=["label"])
df["label"] = (df["label"] == 0).astype(int)
df = df.drop_duplicates(subset=["url"])

# Reproduce the same balanced sample
df = pd.concat([
    df[df.label == 0].sample(20000, random_state=42),
    df[df.label == 1].sample(20000, random_state=42)
]).reset_index(drop=True)

features = pd.DataFrame(
    [extract_features(url) for url in df["url"]],
    columns=FEATURE_NAMES
)

df = pd.concat([df, features], axis=1)

for feature in ["path_length", "subdomain_count", "https"]:
    print("\n" + "=" * 55)
    print("FEATURE:", feature)
    print(pd.crosstab(
        df["label"].map({0: "Legitimate", 1: "Phishing"}),
        df[feature],
        normalize="index"
    ).round(3))

print("\nROOT DOMAIN WITH HTTPS AND ROOT PATH:")
condition = (
    (df["https"] == 1) &
    (df["path_length"] <= 1) &
    (df["subdomain_count"] == 0)
)

print(pd.crosstab(
    df.loc[condition, "label"].map({
        0: "Legitimate", 1: "Phishing"
    }),
    columns="Matching URLs"
))

print("\nCHECK COMPLETED")

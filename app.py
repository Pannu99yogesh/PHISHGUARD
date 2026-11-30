import json
from pathlib import Path

import pandas as pd
import plotly.express as px
import plotly.figure_factory as ff
import streamlit as st

from detector import analyze_url


# ---------------- PAGE CONFIG ----------------

st.set_page_config(
    page_title="PHISHGUARD | Phishing Detection",
    page_icon="🛡️",
    layout="wide",
)

BASE_DIR = Path(__file__).resolve().parent
MODEL_PATH = BASE_DIR / "models" / "phishing_model.joblib"
METRICS_PATH = BASE_DIR / "reports" / "metrics.json"
CLASSIFICATION_PATH = BASE_DIR / "reports" / "classification_report.csv"
IMPORTANCE_PATH = BASE_DIR / "reports" / "feature_importance.csv"


# ---------------- CUSTOM DESIGN ----------------

st.markdown(
    """
    <style>
    .stApp {
        background-color: #0b1120;
        color: #f1f5f9;
    }
    [data-testid="stSidebar"] {
        background-color: #111827;
    }
    .main-title {
        font-size: 42px;
        font-weight: 800;
        color: #38bdf8;
    }
    .subtitle {
        color: #94a3b8;
        font-size: 16px;
    }
    </style>
    """,
    unsafe_allow_html=True,
)


# ---------------- HELPERS ----------------

@st.cache_data
def load_metrics():
    if not METRICS_PATH.exists():
        return {}
    with open(METRICS_PATH, "r", encoding="utf-8") as file:
        return json.load(file)


@st.cache_data
def load_classification_report():
    if not CLASSIFICATION_PATH.exists():
        return None
    return pd.read_csv(CLASSIFICATION_PATH)


@st.cache_data
def load_feature_importance():
    if not IMPORTANCE_PATH.exists():
        return None
    return pd.read_csv(IMPORTANCE_PATH)


def find_metric(data, possible_names):
    """Return the first matching metric, including common naming variations."""
    for name in possible_names:
        if name in data:
            return data[name]
    return None


def display_percent(value):
    if value is None:
        return "N/A"
    try:
        number = float(value)
        if number <= 1:
            number *= 100
        return f"{number:.2f}%"
    except (TypeError, ValueError):
        return str(value)


def metric_value(data, names):
    return find_metric(data, names)


# ---------------- HEADER ----------------

st.markdown(
    '<div class="main-title">🛡️ PHISHGUARD</div>',
    unsafe_allow_html=True,
)
st.markdown(
    '<div class="subtitle">Machine Learning Powered Phishing URL Analysis Platform</div>',
    unsafe_allow_html=True,
)
st.divider()


# ---------------- SIDEBAR ----------------

st.sidebar.title("🛡️ PHISHGUARD")

page = st.sidebar.radio(
    "Navigation",
    [
        "Dashboard",
        "Single URL Scanner",
        "Bulk URL Scanner",
        "Model Performance",
        "About",
    ],
)

st.sidebar.divider()
st.sidebar.caption("Cybersecurity | Machine Learning")
st.sidebar.caption("Version 2.0")


# ---------------- DASHBOARD ----------------

if page == "Dashboard":
    st.subheader("Security Overview")
    st.write(
        "Analyze suspicious URLs and identify phishing indicators "
        "using a trained machine learning model and URL feature extraction."
    )

    col1, col2, col3 = st.columns(3)
    col1.metric("Detection Engine", "Active" if MODEL_PATH.exists() else "Model Missing")
    col2.metric("Analysis Mode", "Machine Learning")
    col3.metric("Model", "Random Forest")

    st.divider()
    st.subheader("Quick URL Analysis")

    url = st.text_input("Enter a URL", placeholder="https://example.com")

    if st.button("🔍 Analyze URL", use_container_width=True):
        if not url.strip():
            st.warning("Please enter a URL.")
        else:
            try:
                result = analyze_url(url.strip())
                st.subheader("Analysis Result")

                if result["prediction"] == "Phishing":
                    st.error("⚠️ Potential Phishing URL Detected")
                else:
                    st.success("✅ Classified as Legitimate")

                c1, c2 = st.columns(2)
                c1.metric("Prediction", result["prediction"])
                c2.metric("Model Phishing Score", f'{result["risk_score"]}%')

                st.subheader("Suspicious Indicators")
                if result.get("reasons"):
                    for reason in result["reasons"]:
                        st.write("•", reason)
                else:
                    st.info("No suspicious indicators were returned.")

                st.caption(
                    "A model prediction is not proof of safety or maliciousness. "
                    "Verify important findings independently."
                )
            except Exception as error:
                st.error(f"Analysis failed: {error}")


# ---------------- SINGLE URL SCANNER ----------------

elif page == "Single URL Scanner":
    st.subheader("🔎 Individual URL Investigation")
    st.write(
        "Enter a URL to inspect its structure and identify potentially "
        "suspicious characteristics."
    )

    url = st.text_input("Website URL", placeholder="https://example.com")

    if st.button("Run Security Scan", type="primary"):
        if not url.strip():
            st.warning("Enter a URL first.")
        else:
            try:
                result = analyze_url(url.strip())

                if result["prediction"] == "Phishing":
                    st.error("⚠️ Potential Phishing Detected")
                else:
                    st.success("✅ Classified as Legitimate")

                st.metric("Model Phishing Score", f'{result["risk_score"]}%')

                st.subheader("URL Feature Analysis")
                feature_df = pd.DataFrame(
                    result["features"].items(),
                    columns=["Feature", "Value"],
                )
                st.dataframe(feature_df, use_container_width=True, hide_index=True)

                st.subheader("Investigation Findings")
                for reason in result.get("reasons", []):
                    st.write("🔹", reason)

                st.caption(
                    "A model prediction is not proof of safety or maliciousness. "
                    "Verify important findings independently."
                )
            except Exception as error:
                st.error(f"Could not analyze URL: {error}")


# ---------------- BULK URL SCANNER ----------------

elif page == "Bulk URL Scanner":
    st.subheader("📁 Bulk URL Analysis")
    st.write(
        "Upload a CSV file containing a column named `url` "
        "to analyze multiple URLs."
    )

    uploaded_file = st.file_uploader("Upload URL Dataset", type=["csv"])

    if uploaded_file is not None:
        try:
            df = pd.read_csv(uploaded_file)

            if "url" not in df.columns:
                st.error(
                    "Missing required column: url. "
                    "Please upload a CSV containing a url column."
                )
            else:
                st.write("Uploaded Dataset Preview")
                st.dataframe(df.head(10), use_container_width=True)

                if st.button("Analyze All URLs", type="primary"):
                    results = []
                    progress = st.progress(0)
                    status = st.empty()
                    total = len(df)

                    if total == 0:
                        st.warning("The uploaded CSV is empty.")
                    else:
                        for i, url_value in enumerate(df["url"]):
                            if pd.isna(url_value) or not str(url_value).strip():
                                results.append(
                                    {
                                        "url": url_value,
                                        "prediction": "Invalid/Empty",
                                        "risk_score": None,
                                        "reasons": "Empty URL",
                                    }
                                )
                            else:
                                try:
                                    result = analyze_url(str(url_value).strip())
                                    results.append(
                                        {
                                            "url": url_value,
                                            "prediction": result["prediction"],
                                            "risk_score": result["risk_score"],
                                            "reasons": "; ".join(result.get("reasons", [])),
                                        }
                                    )
                                except Exception as error:
                                    results.append(
                                        {
                                            "url": url_value,
                                            "prediction": "Analysis Error",
                                            "risk_score": None,
                                            "reasons": str(error),
                                        }
                                    )

                            progress.progress((i + 1) / total)
                            status.text(f"Analyzed {i + 1} of {total} URLs")

                        st.session_state["bulk_results"] = pd.DataFrame(results)

        except Exception as error:
            st.error(f"Unable to read CSV: {error}")

    if "bulk_results" in st.session_state:
        result_df = st.session_state["bulk_results"]

        st.divider()
        st.subheader("📊 Bulk Analysis Results")

        total = len(result_df)
        phishing = int((result_df["prediction"] == "Phishing").sum())
        legitimate = int((result_df["prediction"] == "Legitimate").sum())

        col1, col2, col3 = st.columns(3)
        col1.metric("Total URLs", total)
        col2.metric("Potential Phishing", phishing)
        col3.metric("Classified Legitimate", legitimate)

        st.dataframe(result_df, use_container_width=True, hide_index=True)

        chart_df = pd.DataFrame(
            {
                "Category": ["Phishing", "Legitimate"],
                "Count": [phishing, legitimate],
            }
        )
        fig = px.pie(
            chart_df,
            names="Category",
            values="Count",
            title="URL Classification Distribution",
            hole=0.45,
        )
        st.plotly_chart(fig, use_container_width=True)

        csv_data = result_df.to_csv(index=False).encode("utf-8")
        st.download_button(
            "⬇️ Download Investigation Report",
            data=csv_data,
            file_name="phishguard_analysis_report.csv",
            mime="text/csv",
            use_container_width=True,
        )


# ---------------- MODEL PERFORMANCE ----------------

elif page == "Model Performance":
    st.subheader("📈 Model Performance & Evaluation")
    st.write(
        "Evaluation results from the trained Random Forest model. "
        "These values are loaded from the training reports generated locally."
    )

    if not MODEL_PATH.exists():
        st.error(
            "Trained model not found. Make sure "
            "`models/phishing_model.joblib` exists."
        )
    elif not METRICS_PATH.exists():
        st.error(
            "Training metrics not found. Make sure `reports/metrics.json` exists."
        )
    else:
        metrics = load_metrics()

        accuracy = metric_value(metrics, ["accuracy", "Accuracy"])
        precision = metric_value(metrics, ["precision", "Precision"])
        recall = metric_value(metrics, ["recall", "Recall"])
        f1 = metric_value(metrics, ["f1_score", "f1", "f1-score", "F1 Score"])

        m1, m2, m3, m4 = st.columns(4)
        m1.metric("Accuracy", display_percent(accuracy))
        m2.metric("Precision", display_percent(precision))
        m3.metric("Recall", display_percent(recall))
        m4.metric("F1 Score", display_percent(f1))

        st.divider()
        st.subheader("Confusion Matrix")

        confusion = find_metric(
            metrics,
            ["confusion_matrix", "confusion matrix", "Confusion Matrix"],
        )

        if confusion is not None:
            try:
                matrix = pd.DataFrame(
                    confusion,
                    index=["Actual Legitimate", "Actual Phishing"],
                    columns=["Predicted Legitimate", "Predicted Phishing"],
                )
                fig_cm = px.imshow(
                    matrix,
                    text_auto=True,
                    aspect="auto",
                    title="Actual vs Predicted Classifications",
                    color_continuous_scale="Blues",
                )
                st.plotly_chart(fig_cm, use_container_width=True)
            except Exception:
                st.warning(
                    "The confusion matrix exists, but its format could not be displayed."
                )
        else:
            st.info(
                "Confusion matrix data was not found in metrics.json. "
                "The other evaluation reports are still available below."
            )

        st.divider()
        st.subheader("Feature Importance")

        importance_df = load_feature_importance()
        if importance_df is not None and not importance_df.empty:
            # Support common column names produced by training scripts.
            lower_columns = {str(column).lower(): column for column in importance_df.columns}
            feature_col = next(
                (
                    lower_columns[name]
                    for name in ["feature", "features", "feature_name"]
                    if name in lower_columns
                ),
                importance_df.columns[0],
            )
            importance_col = next(
                (
                    lower_columns[name]
                    for name in ["importance", "importance_score", "feature_importance"]
                    if name in lower_columns
                ),
                importance_df.columns[-1],
            )

            plot_df = importance_df[[feature_col, importance_col]].copy()
            plot_df.columns = ["Feature", "Importance"]
            plot_df["Importance"] = pd.to_numeric(
                plot_df["Importance"], errors="coerce"
            )
            plot_df = plot_df.dropna().sort_values("Importance", ascending=True)

            if not plot_df.empty:
                fig_importance = px.bar(
                    plot_df,
                    x="Importance",
                    y="Feature",
                    orientation="h",
                    title="Relative Contribution of URL Features",
                )
                st.plotly_chart(fig_importance, use_container_width=True)
            else:
                st.warning("Feature importance file has no numeric importance values.")
        else:
            st.warning("Feature importance report was not found or is empty.")

        st.divider()
        st.subheader("Classification Report")

        report_df = load_classification_report()
        if report_df is not None and not report_df.empty:
            st.dataframe(report_df, use_container_width=True)
        else:
            st.warning("Classification report CSV was not found or is empty.")

        with st.expander("Training metrics (raw JSON)"):
            st.json(metrics)

        st.caption(
            "Metrics describe the saved test split from this training run. "
            "They are not a guarantee of performance on every real-world URL."
        )


# ---------------- ABOUT ----------------

elif page == "About":
    st.subheader("About PHISHGUARD")

    st.write(
        """
        PHISHGUARD is a cybersecurity project that demonstrates phishing URL
        analysis using a trained machine learning model.

        ### Core Capabilities

        - Individual URL analysis
        - Bulk CSV URL scanning
        - URL feature extraction
        - Random Forest classification
        - Suspicious indicator identification
        - Model evaluation and feature importance dashboard
        - Downloadable investigation reports

        ### Machine Learning

        The application uses a Random Forest classifier trained on URL-derived
        features. The trained model and evaluation reports are stored locally
        in the `models/` and `reports/` directories.

        ### Technology Stack

        - Python
        - Streamlit
        - Pandas
        - NumPy
        - Scikit-learn
        - Plotly

        ### Important Limitation

        PHISHGUARD is an educational demonstration. A URL classified as
        legitimate is not guaranteed to be safe, and a phishing prediction
        should be verified before taking action.
        """
    )

    st.info(
        "Never enter passwords, private tokens, or sensitive information "
        "into URLs submitted for analysis."
    )


# ---------------- FOOTER ----------------

st.divider()
st.caption("PHISHGUARD | Educational Cybersecurity Project | Version 2.0")

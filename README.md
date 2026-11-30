# 🛡️ PHISHGUARD
### Machine Learning–Powered Phishing URL Detection & Analysis

<p align="center">
  <a href="https://phishguard1.streamlit.app/"><strong>🚀 Live Demo</strong></a>
  &nbsp;·&nbsp;
  <a href="https://github.com/Pannu99yogesh/PHISHGUARD"><strong>Source Code</strong></a>
  &nbsp;·&nbsp;
  <a href="https://archive.ics.uci.edu/dataset/967/phiusil%2Bphishing%2Burl%2Bdataset"><strong>Dataset</strong></a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white" alt="Python">
  <img src="https://img.shields.io/badge/ML-Random%20Forest-2E8B57" alt="Random Forest">
  <img src="https://img.shields.io/badge/UI-Streamlit-FF4B4B?logo=streamlit&logoColor=white" alt="Streamlit">
  <img src="https://img.shields.io/badge/Status-Live-success" alt="Live">
  <img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="MIT License">
</p>

PHISHGUARD is a web-based cybersecurity project that analyzes URLs and estimates whether they exhibit characteristics associated with phishing. It combines URL feature engineering with a trained **Random Forest classifier** and presents the results through an interactive Streamlit dashboard.

> **Try it:** [https://phishguard1.streamlit.app/](https://phishguard1.streamlit.app/)

---

## 📸 Application Preview

Screenshots will be added to the repository in the `screenshots/` folder. The README is already wired to display them once the images are uploaded.

| Dashboard | Single URL Scanner |
|---|---|
| ![PHISHGUARD dashboard](screenshots/dashboard.png) | ![Single URL scanner](screenshots/single-url-scanner.png) |

| Bulk URL Scanner | Model Performance |
|---|---|
| ![Bulk URL scanner](screenshots/bulk-url-scanner.png) | ![Model performance](screenshots/model-performance.png) |

---

## ✨ Features

- **Quick URL analysis** — submit a URL from the dashboard for an immediate classification.
- **Single URL scanner** — inspect extracted URL characteristics and review rule-based indicators.
- **Bulk CSV scanning** — upload a CSV containing a `url` column to analyze multiple URLs in one run.
- **Downloadable reports** — export bulk analysis results as a CSV report.
- **Risk estimate** — view the model's estimated phishing probability.
- **Model evaluation dashboard** — explore evaluation metrics, a confusion matrix, feature importance, and the classification report.
- **Interactive interface** — navigate the analysis tools through a Streamlit web application.

## 🧠 How It Works

1. **URL input:** A user enters one URL or uploads a CSV file with a `url` column.
2. **Feature extraction:** PHISHGUARD derives 14 lexical and structural features from each URL.
3. **Classification:** The saved Random Forest model predicts one of two classes:
   - `0` — Legitimate
   - `1` — Phishing
4. **Risk estimate:** The application reports the model's estimated probability for the phishing class.
5. **Results:** The dashboard displays the prediction, URL features, indicators, and (for bulk scans) a downloadable CSV report.

### Features extracted

`url_length`, `hostname_length`, `path_length`, `dot_count`, `hyphen_count`, `at_count`, `question_count`, `equal_count`, `digit_count`, `https`, `has_ip`, `suspicious_words`, `double_slash`, and `subdomain_count`.

## 📊 Model Performance

The following results are read from the model evaluation report currently committed in this repository. The evaluation used a hostname-grouped train/test split.

| Metric | Result |
|---|---:|
| **Accuracy** | **96.95%** |
| **Precision (phishing class)** | **98.54%** |
| **Recall (phishing class)** | **95.30%** |
| **F1-score (phishing class)** | **96.89%** |
| Training samples | 32,071 |
| Test samples | 7,929 |

### Confusion matrix

Rows are actual classes and columns are predicted classes. Class order is `[Legitimate, Phishing]`.

|  | Predicted: Legitimate | Predicted: Phishing |
|---|---:|---:|
| **Actual: Legitimate** | 3,912 | 56 |
| **Actual: Phishing** | 186 | 3,775 |

These metrics describe the saved test split for this training run. They should not be interpreted as a guarantee of performance on new, live, or previously unseen phishing campaigns.

## 🧰 Technology Stack

| Area | Tools |
|---|---|
| Language | Python |
| Machine learning | scikit-learn, Random Forest |
| Data processing | Pandas, NumPy |
| Model persistence | Joblib |
| Web application | Streamlit |
| Charts and visualization | Plotly |

## 📁 Project Structure

```text
PHISHGUARD/
├── app.py                         # Streamlit user interface
├── detector.py                    # Feature extraction and URL analysis
├── train_model.py                 # Model training and evaluation pipeline
├── requirements.txt               # Python dependencies
├── .gitignore
│
├── data/
│   └── sample_urls.csv            # Small sample file for bulk scanning
│
├── models/
│   └── phishing_model.joblib      # Trained Random Forest model
│
├── reports/
│   ├── metrics.json               # Evaluation metrics and confusion matrix
│   ├── classification_report.csv  # Per-class evaluation report
│   └── feature_importance.csv     # Feature importance values
│
└── screenshots/                   # Application screenshots (to be added)
```

The original training dataset and local virtual environment are intentionally not included in the repository.

## ⚙️ Run Locally

### 1. Clone the repository

```bash
git clone https://github.com/Pannu99yogesh/PHISHGUARD.git
cd PHISHGUARD
```

### 2. Create and activate a virtual environment

**Windows PowerShell**
```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
```

**macOS / Linux**
```bash
python -m venv venv
source venv/bin/activate
```

### 3. Install dependencies

```bash
python -m pip install --upgrade pip
pip install -r requirements.txt
```

### 4. Start the application

```bash
streamlit run app.py
```

Streamlit will print a local address (usually http://localhost:8501) where the application can be opened in a browser.

### Train the model again (optional)

The pre-trained model is included in `models/phishing_model.joblib`, so retraining is not required to run the app.

To train a new model, download the **PhiUSIIL Phishing URL Dataset** from the [UCI Machine Learning Repository](https://archive.ics.uci.edu/dataset/967/phiusil%2Bphishing%2Burl%2Bdataset), place `PhiUSIIL_Phishing_URL_Dataset.csv` inside the local `data/` directory, then run:

```bash
python train_model.py
```

The training script writes the model to `models/` and evaluation reports to `reports/`. The raw dataset is excluded from Git.

## 📄 Bulk CSV Format

The bulk scanner expects a CSV file with a column named exactly `url`.

```csv
url
https://example.com
https://another-example.org/login
```

Additional columns may be present; PHISHGUARD uses the `url` column for analysis.

## 🔐 Responsible Use & Limitations

- PHISHGUARD is an educational and portfolio cybersecurity project, not a production-grade security gateway.
- A **Legitimate** prediction does not prove that a website is safe. A **Phishing** prediction is not definitive proof that a site is malicious.
- The model uses URL-derived lexical and structural features; it does not fetch webpages, inspect page content, validate certificates, or query live threat-intelligence feeds.
- Model probabilities are estimates and may be poorly calibrated. Do not treat the displayed score as a verified measure of real-world risk.
- Avoid submitting URLs containing private access tokens, password-reset links, session identifiers, or other sensitive information.
- Verify suspicious URLs using trusted security tools and independent sources before taking action.

## 📚 Dataset & Acknowledgements

This project uses the **PhiUSIIL Phishing URL (Website) Dataset** from the UCI Machine Learning Repository.

- Dataset: [PhiUSIIL Phishing URL Dataset — UCI](https://archive.ics.uci.edu/dataset/967/phiusil%2Bphishing%2Burl%2Bdataset)
- Authors: Arvind Prasad and Shalini Chandra
- Dataset labels: `0 = phishing`, `1 = legitimate` in the original source. The training pipeline maps these to the project convention documented above.
- License: [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)

Please cite the original dataset authors when reusing the dataset:

> Prasad, A. & Chandra, S. (2024). *PhiUSIIL Phishing URL (Website)* [Dataset]. UCI Machine Learning Repository. https://doi.org/10.1016/j.cose.2023.103545

## 👩‍💻 Author

**Pannu99yogesh**

- GitHub: [@Pannu99yogesh](https://github.com/Pannu99yogesh)
- Project repository: [Pannu99yogesh/PHISHGUARD](https://github.com/Pannu99yogesh/PHISHGUARD)
- Live application: [phishguard1.streamlit.app](https://phishguard1.streamlit.app/)

---

<p align="center">
  <strong>PHISHGUARD</strong> · Learn, detect, and investigate suspicious URLs.
</p>

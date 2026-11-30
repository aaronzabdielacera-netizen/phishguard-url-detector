# PhishGuard ML: Detection and Classification of Phishing URLs Using Machine Learning Techniques

CSC 120 – Intelligent Systems, Final Project
College of Engineering and Information Technology, Caraga State University – Cabadbaran Campus

A lightweight phishing URL detector that uses only **17 lexical features computed from the URL text**. It doesn't download the page and doesn't use third-party lookups. We compare Logistic Regression, Decision Tree and Random Forest on detection quality and on resource cost, pick a champion with a weighted score, and serve it in a Flask web application.

## Results

The models were trained on a balanced sample of 20,000 PhiUSIIL URLs: 16,000 for training and 4,000 for testing, stratified, seed 42. The champion was chosen with **5-fold cross-validation on the training set only**. The test set was used once, for final evaluation.

| Model | CV accuracy (train) | Test accuracy | Precision | Recall | Model size | Composite score |
|---|---|---|---|---|---|---|
| Logistic Regression | 81.64 ± 0.63 % | 82.08 % | 90.68 % | 71.50 % | 2.36 KB | 39.51 |
| **Decision Tree (champion)** | 84.36 ± 0.63 % | **84.60 %** | 94.02 % | 73.90 % | 77.18 KB | **97.40** |
| Random Forest | 84.54 ± 0.59 % | 84.58 % | 94.30 % | 73.60 % | 7,321 KB | 59.80 |

The Decision Tree is as accurate as the Random Forest but about **95× smaller**. A majority-class baseline would score 50 %. Timings depend on the machine, so the scores may vary slightly between runs.

## Repository structure

```
classifier_training.ipynb    Training, cross-validation, champion selection, model export
PhiUSIIL_URL_Balanced.csv    Balanced 20,000-URL sample with the 17 features (input to the notebook)
phishing_model.joblib        Exported champion model (Decision Tree)
model_metadata.json          Metrics and feature names used by the web app
feature_extractor.py         Computes the 17 features from a URL (same definitions as training)
app.py                       Flask backend: /api/predict, /api/batch, /api/metrics
index.html, app.js, styles.css   Web interface
docs/                        Manuscript (PDF, DOCX) and presentation slides
requirements.txt             Python package versions
```

## Setup

Requires Python 3.12.

```bash
python -m venv venv
# Windows
venv\Scripts\activate
# macOS / Linux
source venv/bin/activate

pip install -r requirements.txt
```

## Reproduce the results

1. Open `classifier_training.ipynb` in Jupyter or VS Code and select the `venv` kernel.
2. Run all cells. The notebook prints the tables above, picks the champion, and rewrites `phishing_model.joblib` and `model_metadata.json`.

The last two cells contain a supplementary check on bare-domain URLs only (about 67.4 % accuracy). See Limitations.

## Run the web application

```bash
venv\Scripts\python app.py        # Windows
python app.py                     # macOS / Linux, with venv activated
```

The terminal should print `Successfully loaded Scikit-Learn model.` Then open **http://127.0.0.1:5000** and paste a URL.

- The app scores the **domain part** of the URL and returns the phishing probability. It labels a URL phishing at 0.50 or above, and also gives a risk level and rule-based warning signs (explanations only; they don't override the model).
- The batch scanner accepts up to 50 URLs.
- Flask must be running. Opening `index.html` directly will show a "backend offline" message.

Example outputs (also Table VI in the paper):

| URL | P(phishing) | Result |
|---|---|---|
| github.com/anthropics | 22.4 % | Legitimate ✔ |
| paypal-verification-account-update.xyz/login.php | 100.0 % | Phishing ✔ |
| 192.168.1.50/banking/signin.html | 100.0 % | Phishing ✔ |
| secure-amazon-login.top/verify | 0.0 % | Legitimate ✘ (missed: the model sees structure, not brand words) |

## Dataset

**PhiUSIIL Phishing URL Dataset** by A. Prasad and S. Chandra, UCI Machine Learning Repository, licensed **CC BY 4.0**.
Paper: *Computers & Security*, vol. 136, 103545, 2024, doi:10.1016/j.cose.2023.103545.

The full dataset (235,795 URLs, about 57 MB) isn't included in this repository. Download it from the UCI Machine Learning Repository. `PhiUSIIL_URL_Balanced.csv` was built from it as follows:
1. Removed 425 duplicate URLs.
2. Stripped the `http(s)://` prefix and the `www.` label.
3. Computed the 17 features with the same definitions as `feature_extractor.py`.
4. Sampled 10,000 legitimate and 10,000 phishing URLs.

## Limitations

- **Accuracy ceiling of about 86 %:** 15,355 of the 20,000 rows share their feature vector with another row, and 261 of these groups have both labels.
- **Homepage-only legitimate sample:** none of the legitimate URLs has a path, while 59.5 % of the phishing URLs do. The benchmark may therefore overstate accuracy on ordinary links. This is why the app scores the domain only. A preliminary domain-only check gives about 67.4 % accuracy.
- **Recall of about 74 %:** use the tool as a first-line filter together with other defenses, not as the only one.
- Single dataset, no hyperparameter tuning, single-run timings.

## Ethics and AI use

- **Privacy:** the app analyzes the URL text only, never opens the page, and doesn't store submitted URLs.
- **Responsible use:** results are decision support with a probability, a risk level and explanations, not a guarantee.
- **AI use:** a generative AI assistant (Claude, Anthropic) was used to review the notebook and application code, suggest fixes, and help draft the manuscript and slides. The authors ran the experiments, checked every reported number against the notebook outputs, and take responsibility for the content.

## Contributions

| Member | Contribution |
|---|---|
| **Joedel Ceasar J. Acera** | Developed the system from start to finish: data preparation, feature extraction, training notebook, model selection and export, Flask backend, and web interface. |
| **Aaron Zabdiel J. Acera** | Wrote the IMRAD manuscript and prepared the presentation slides; checked the reported results against the notebook. |

Development was done locally and uploaded to GitHub at the end of the project, so all commits are recent.

## Authors

- Aaron Zabdiel J. Acera: aaronzabdiel.acera@csucc.edu.ph
- Joedel Ceasar J. Acera: joedelceasar.acera@csucc.edu.ph

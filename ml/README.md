# ML Training Guide

This project can train three connected models from the imported MySQL dataset:

- `RandomForestClassifier`
- `GradientBoostingClassifier`
- `IsolationForest`

## Why these three

- Random Forest: strong baseline for structured behavioral features
- Gradient Boosting: often improves precision on tabular risk data
- Isolation Forest: useful when insider-threat labels are not directly available

## Important constraint

Your current dataset does **not** include a direct insider-threat label. Because of that, the training script:

1. Builds per-user email behavior features from `email_events`
2. Joins psychometric traits from `psychometric_profiles`
3. Creates a **pseudo-label** (`normal`, `suspicious`, `high_risk`) from behavioral heuristics
4. Trains the supervised models on those pseudo-labels
5. Trains Isolation Forest as an unsupervised anomaly detector

If you later add a real label column, update the script to train directly on that label instead of the pseudo-label.

## 1. Install Python packages

If `pip` is missing on your machine:

```powershell
python -m ensurepip --upgrade
```

Then install the ML dependencies:

```powershell
python -m pip install -r ml\requirements.txt
```

## 2. Make sure MySQL has the imported data

You should already have:

- `psychometric_profiles`
- `email_events`

If not, import them first with:

```powershell
.\scripts\import-dataset.ps1 -User root -Password YOUR_PASSWORD
```

## 3. Train the models

```powershell
python ml\train_models.py --user root --password YOUR_PASSWORD --database cognitoshield
```

Optional:

```powershell
python ml\train_models.py `
  --host localhost `
  --port 3306 `
  --user root `
  --password YOUR_PASSWORD `
  --database cognitoshield `
  --output-dir ml\models
```

## 4. Output files

Training writes:

- `ml/models/random_forest.joblib`
- `ml/models/gradient_boosting.joblib`
- `ml/models/isolation_forest.joblib`
- `ml/models/training_metrics.json`

## 5. What the script learns from

The feature set combines:

- psychometric traits: openness, conscientiousness, extroversion, agreeableness, neuroticism
- email behavior: total emails, total attachment count, total email size, average email size
- operational patterns: unique PCs, off-hours activity, BCC usage, CC usage, content length, active days
- engineered rates: off-hours ratio, attachment ratio, BCC ratio, CC ratio, emails per day

## 6. How to connect it to the app

The clean next step is:

1. Keep training in Python
2. Save the best model artifact in `ml/models`
3. Expose a Python inference endpoint
4. Call that endpoint from `POST /ml-detect` in the Node server

That gives you:

- Node.js for the dashboard and APIs
- Python for model training and scoring

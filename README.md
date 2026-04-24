# CognitoShield - Insider Threat Detection System

CognitoShield is a full-stack demo web application for monitoring user activity, scoring anomalies, and surfacing insider threat alerts through a responsive admin dashboard.

## Stack

- Frontend: HTML, CSS, JavaScript, Chart.js
- Backend: Node.js, Express
- Database: MySQL schema included
- Security: Password hashing, bearer-token auth for the app, HTTP Basic auth support for direct API access

## Project Structure

```text
client/
  index.html
  dashboard.html
  activity.html
  alerts.html
  reports.html
  css/
  js/
server/
  server.js
  routes/
  controllers/
  middleware/
  services/
database/
  schema.sql
```

## Run the App

1. Install dependencies:

```bash
npm install
```

2. Start in demo mode:

```bash
npm start
```

3. Open [http://localhost:3000](http://localhost:3000)

4. Login with any seeded account:

- Email: `priya.nair@cognitoshield.io`
- Password: `Shield@2026`

If port `3000` is already in use on your machine, start on a different port:

```powershell
$env:PORT=3010
npm.cmd start
```

## Optional MySQL Mode

1. Create the database using `database/schema.sql`
2. Copy `.env.example` to `.env`
3. Set:

```env
USE_MYSQL=true
MYSQL_HOST=localhost
MYSQL_PORT=3306
MYSQL_USER=root
MYSQL_PASSWORD=your_password
MYSQL_DATABASE=cognitoshield
```

4. Restart the server

If `USE_MYSQL=false`, the server uses the same seeded demo data in memory so the app still works immediately.

## API Endpoints

- `POST /login`
- `GET /users`
- `GET /activities`
- `GET /alerts`
- `POST /detect-threat`
- `POST /ml-detect`
- `GET /health`

All endpoints except `/login` and `/health` require authentication.

## Import the Dataset Zip into MySQL

The dataset zip you provided contains:

- `email.csv`: large email activity log
- `psychometric.csv`: user psychometric profile data

I added MySQL-ready dataset tables in `database/dataset_schema.sql` and a bulk import script at `scripts/import-dataset.ps1`.

Run it like this:

```powershell
.\scripts\import-dataset.ps1 -User root -Password YOUR_PASSWORD
```

Optional parameters:

```powershell
.\scripts\import-dataset.ps1 `
  -ZipPath "C:\Users\Akash\Downloads\archive (1).zip" `
  -User root `
  -Password YOUR_PASSWORD `
  -Database cognitoshield `
  -Host localhost `
  -Port 3306
```

This imports into:

- `psychometric_profiles`
- `email_events`
- `vw_email_user_activity_summary`

## Train ML Models on the Imported Dataset

I added an ML pipeline in `ml/train_models.py` that trains three connected models from the imported MySQL data:

- Random Forest
- Gradient Boosting
- Isolation Forest

The current dataset does not include a direct insider-threat label, so the script first creates a pseudo-label from behavioral heuristics such as:

- off-hours activity
- large attachment and email volume
- BCC-heavy communication
- multi-PC usage
- psychometric traits like high neuroticism and low conscientiousness

Install dependencies:

```powershell
python -m ensurepip --upgrade
python -m pip install -r ml\requirements.txt
```

Train:

```powershell
python ml\train_models.py --user root --password YOUR_PASSWORD --database cognitoshield
```

Artifacts are written to:

- `ml/models/random_forest.joblib`
- `ml/models/gradient_boosting.joblib`
- `ml/models/isolation_forest.joblib`
- `ml/models/training_metrics.json`

See `ml/README.md` for the full flow.

## Direct API Auth

You can either:

- Login through the UI and use the returned bearer token
- Use HTTP Basic auth with username `admin` and password `ShieldAdmin!2026`

## Features

- Multi-page security operations UI
- Insider threat scoring engine
- Threat level classification
- Search and filtering
- Real-time alert polling
- CSV export and print-to-PDF support
- Admin action panel

## Threat Scoring Rules

- Unusual login time adds risk
- Large data transfer increases anomaly score
- Unknown devices are treated as high risk indicators
- Sensitive file access raises severity

Threat classes:

- `0-30`: Normal
- `31-70`: Suspicious
- `71-100`: High Risk

# CaptureMoments

**CaptureMoments** is an AWS-powered photographer booking web application built with **Python Flask**, **Jinja templates**, **Amazon DynamoDB**, **Amazon SNS**, **Amazon EC2**, **AWS IAM**, and **Amazon CloudWatch** for the SmartBridge AWS Certification Project.

It runs in two modes:
- **Local Mode (Mac / Development):** Runs immediately with zero AWS credentials using persistent SQLite (`data/capturemoments.db`) and a simulated email outbox (`/local-emails`).
- **AWS Mode (EC2 Production):** Connects to Amazon DynamoDB, Amazon SNS, and Amazon CloudWatch via `boto3` using an EC2 IAM Role.

---

## Folder Structure

```text
CaptureMoments/
├── app.py                     # Complete Flask backend (config, auth, storage, SNS, routes, CLI)
├── requirements.txt           # Python dependencies
├── .env.example               # Environment variable template (copy to .env, never commit .env)
├── .gitignore                 # Excludes .venv, .env, data/, logs/, *.db, media/uploads/
├── PROJECT_BRIEF.md           # Requirements, acceptance check, and resume checklist
├── PROJECT_DOCUMENTATION.md   # Full college report, AWS Console guide, and 5-min demo script
├── DEPLOYMENT_GUIDE.md        # Quick EC2 deployment reference
├── README.md                  # Mac setup & GitHub Desktop guide
├── media/
│   ├── images/                # Portfolio photos & ivory aperture-C logo
│   └── uploads/               # Admin-uploaded photos (git-ignored)
├── templates/                 # All HTML templates + shared CSS/JS partials
├── deploy/                    # IAM policy, systemd service, Nginx & CloudWatch configs
└── tests/
    └── test_capturemoments.py # Automated unit, concurrency & AWS Stubber tests
```

---

## Running on Your Mac (First-Time Setup)

Open **Terminal** inside the `CaptureMoments` folder and run:

1. **Create and activate a virtual environment, then install dependencies:**
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   pip install -r requirements.txt
   ```

2. **Load demo photographers and future time slots (safe to re-run):**
   ```bash
   .venv/bin/flask --app app seed-demo
   ```

3. **Create your first admin account:**
   ```bash
   .venv/bin/flask --app app create-admin
   ```
   *(Enter an email, name, and password of at least 8 characters when prompted.)*

4. **Start the website (using port `5050` or `5051` so it doesn't conflict with macOS AirPlay on port `5000`):**
   ```bash
   PORT=5051 .venv/bin/python app.py
   ```
   Open `http://127.0.0.1:5051` in your browser.

---

## Restarting Tomorrow

```bash
cd /Users/jairajvardhan/CaptureMoments
PORT=5051 .venv/bin/python app.py
```

---

## Running the Automated Tests

```bash
.venv/bin/python -m unittest discover -s tests -v
```

---

## Pushing to GitHub with GitHub Desktop

Before committing, make sure `.gitignore` is in place so private files (`.env`, `.venv/`, `data/`, `logs/`, `*.db`, `media/uploads/`, and any AWS credentials) are **never** uploaded.

1. Open **GitHub Desktop** on your Mac.
2. Choose **File → Add Local Repository…** and select `/Users/jairajvardhan/CaptureMoments`.
   - If GitHub Desktop says it is not a Git repository yet, click **create a repository** in the prompt (keep the folder name `CaptureMoments`).
3. Inspect the **Changes** list on the left:
   - Confirm `.env`, `.venv/`, `data/`, `logs/`, and `*.db` do **not** appear.
4. Enter a summary message (e.g., `Complete CaptureMoments SmartBridge project`) and click **Commit to main**.
5. Click **Publish repository** (or **Push origin**) in the top toolbar to upload to your GitHub account.

For full AWS Console setup and EC2 deployment steps, see [PROJECT_DOCUMENTATION.md](PROJECT_DOCUMENTATION.md).

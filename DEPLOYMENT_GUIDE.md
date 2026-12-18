# CaptureMoments — GitHub & AWS Deployment Guide

This step-by-step guide walks you through saving your project to GitHub and deploying CaptureMoments to **Amazon EC2** with **Amazon DynamoDB**, **Amazon SNS**, **AWS IAM**, and **Amazon CloudWatch**.

> **Safety reminder:** Never create billable AWS resources unless you intend to run and test them, and follow the **Cleanup** section at the end when your demo or SmartBridge grading is done so you do not keep paying for idle servers.

---

## Part 1: Push Your Project to GitHub (From Your Mac)

1. **Check what `.gitignore` hides:**  
   Your `.gitignore` already excludes `.venv/`, `__pycache__/`, `.env`, `data/`, `logs/`, `*.db`, and `static/uploads/`. That ensures passwords, local test databases, and secret keys are **never** pushed to GitHub.

2. **Initialize Git and make your first commit** (run inside `/Users/jairajvardhan/CaptureMoments`):
   ```bash
   git init
   git branch -M main
   git status
   ```
   Verify that `.env`, `.venv/`, and `data/` do **not** appear in `git status`.

3. **Stage and commit your code:**
   ```bash
   git add .
   git commit -m "Build CaptureMoments photographer booking app"
   ```

4. **Create a repository on GitHub and push:**
   - Go to [github.com/new](https://github.com/new) and create a repository named `CaptureMoments` (leave "Add a README" unchecked).
   - Copy the repository URL GitHub gives you, then run:
     ```bash
     git remote add origin https://github.com/YOUR_USERNAME/CaptureMoments.git
     git push -u origin main
     ```

---

## Part 2: Create the AWS Resources (One-Time Setup)

Pick one AWS region (for example `ap-south-1` Mumbai or `us-east-1` N. Virginia) and keep all services in that same region.

### 1. Create the SNS Topic (for Client & Photographer Emails)
1. Open **Amazon SNS** in the AWS Console → **Topics** → **Create topic**.
2. Choose **Standard**, name it `CaptureMoments-BookingNotifications`, and click **Create topic**.
3. Copy the **Topic ARN** (looks like `arn:aws:sns:ap-south-1:123456789012:CaptureMoments-BookingNotifications`).

### 2. Create the Least-Privilege IAM Role for EC2
1. Open **AWS IAM** → **Policies** → **Create policy** → **JSON**.
2. Paste the contents of `deploy/iam-policy.json`, replacing `REGION` and `ACCOUNT_ID` with your actual AWS region and 12-digit AWS account ID.
3. Name the policy `CaptureMomentsAppPolicy`.
4. Go to **Roles** → **Create role** → **AWS service** → **EC2** → attach `CaptureMomentsAppPolicy` (and `CloudWatchAgentServerPolicy` if you install the CloudWatch Agent on EC2).
5. Name the role `CaptureMomentsEC2Role`.

> Notice: Your EC2 server uses this IAM Role automatically—you **never** put `AWS_ACCESS_KEY_ID` or `AWS_SECRET_ACCESS_KEY` into `.env` or Git!

### 3. Launch the Amazon EC2 Instance
1. Open **Amazon EC2** → **Launch instance**:
   - **Name:** `capturemoments-web`
   - **AMI:** Amazon Linux 2023 (`t2.micro` or `t3.micro` Free Tier eligible)
   - **Key pair:** Create or select your `.pem` SSH key
   - **Network / Security Group:** Allow **SSH (22)** from *My IP*, and **HTTP (80)** from *Anywhere (`0.0.0.0/0`)* (plus HTTPS 443 if you add a domain + SSL later)
   - **Advanced details → IAM instance profile:** Select `CaptureMomentsEC2Role`
2. Click **Launch instance** and note its **Public IPv4 address**.

### 4. Create the 4 DynamoDB Tables
You can create them automatically using the built-in Flask command once you SSH into EC2 (temporarily grant `dynamodb:CreateTable` and `dynamodb:ListTables` during setup, or create the 4 tables in the DynamoDB Console):
- `CaptureMoments_Users` (Partition key: `email` [String])
- `CaptureMoments_Photographers` (Partition key: `photographer_id` [String])
- `CaptureMoments_Availability` (Partition key: `photographer_id` [String], Sort key: `slot_id` [String])
- `CaptureMoments_Bookings` (Partition key: `booking_id` [String], Billing mode: On-demand), plus 3 Global Secondary Indexes:
  - `client_email-created_at-index` (`client_email` HASH, `created_at` RANGE)
  - `slot_date-start_time-index` (`slot_date` HASH, `start_time` RANGE)
  - `photographer_id-slot_date-index` (`photographer_id` HASH, `slot_date` RANGE)

Or run `.venv/bin/flask --app app init-aws-tables` from your EC2 shell (with temporary `CreateTable` + `ListTables` permission on your admin setup user/role).

---

## Part 3: Deploy & Run on Amazon EC2 (Gunicorn + Nginx)

SSH into your EC2 instance and run:

```bash
sudo dnf update -y
sudo dnf install -y python3 python3-pip git nginx amazon-cloudwatch-agent

sudo mkdir -p /opt/capturemoments
sudo chown ec2-user:ec2-user /opt/capturemoments
git clone https://github.com/YOUR_USERNAME/CaptureMoments.git /opt/capturemoments

cd /opt/capturemoments
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
mkdir -p logs static/uploads
```

Create `/opt/capturemoments/.env` (never commit this file):

```bash
python3 -c "import secrets; print('FLASK_SECRET_KEY=' + secrets.token_hex(32))" > /opt/capturemoments/.env
cat << 'EOF' >> /opt/capturemoments/.env
APP_MODE=aws
APP_ENV=production
SESSION_COOKIE_SECURE=false
AWS_REGION=ap-south-1
DYNAMODB_TABLE_PREFIX=CaptureMoments_
SNS_TOPIC_ARN=arn:aws:sns:ap-south-1:YOUR_ACCOUNT_ID:CaptureMoments-BookingNotifications
CLOUDWATCH_ENABLED=true
CLOUDWATCH_LOG_GROUP=/capturemoments/app
CLOUDWATCH_LOG_STREAM=ec2-web
CLOUDWATCH_NAMESPACE=CaptureMoments
EOF
chmod 600 /opt/capturemoments/.env
```

Initialize DynamoDB tables (if not created in console), seed sample photographers, and create your first admin account:

```bash
cd /opt/capturemoments
.venv/bin/flask --app app init-aws-tables
.venv/bin/flask --app app seed-demo
.venv/bin/flask --app app create-admin
```

Start Gunicorn + Nginx + CloudWatch Agent:

```bash
sudo cp /opt/capturemoments/deploy/capturemoments.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now capturemoments

sudo cp /opt/capturemoments/deploy/nginx-capturemoments.conf /etc/nginx/conf.d/capturemoments.conf
sudo nginx -t && sudo systemctl enable --now nginx

sudo /opt/aws/amazon-cloudwatch-agent/bin/amazon-cloudwatch-agent-ctl \
  -a fetch-config -m ec2 -s \
  -c file:/opt/capturemoments/deploy/cloudwatch-agent-config.json
```

---

## Part 4: Verification Checklist on AWS

1. **Web & Health Check:** Visit `http://YOUR_EC2_PUBLIC_IP/health` (or `https://YOUR_DOMAIN/health` once TLS/HTTPS is attached) — it should return `{"mode": "aws", "notifications": "aws_sns", "status": "ok", "storage": "aws_dynamodb"}`.
2. **HTTPS & Secure Session Cookies:** `config.py` defaults `SESSION_COOKIE_SECURE=true` when `APP_ENV=production`. Attach an Application Load Balancer (ALB) or Certbot/Let's Encrypt TLS certificate on Nginx so browsers receive session cookies exclusively over HTTPS. (Only set `SESSION_COOKIE_SECURE=false` temporarily if testing plain HTTP on an EC2 IP.)
3. **Encryption at Rest (What Is Default vs. What Needs AWS Verification):**
   - **Amazon DynamoDB:** Server-side encryption at rest using AWS-owned KMS keys is **enabled by default** on all new DynamoDB tables (`CaptureMoments_Users`, `CaptureMoments_Photographers`, `CaptureMoments_Availability`, `CaptureMoments_Bookings`). If your college rubric requires customer-managed KMS keys (CMK), verify or switch `SSESpecification` to a KMS CMK in the DynamoDB Console (**Additional settings → Encryption at rest**).
   - **Amazon EC2 EBS Root Volume & Logs:** EBS volumes are **not encrypted by default** unless account-level EBS encryption is enabled. Verify in **EC2 → Volumes** that your root volume has **Encrypted: Yes** (or enable "Always encrypt new EBS volumes" in EC2 Settings before launching).
   - **Amazon SNS & CloudWatch Logs:** Verify in the SNS Topic (**Encryption**) and CloudWatch Log Group (`/capturemoments/app`) whether KMS encryption is enabled if required, and confirm no raw client emails or phone numbers appear in CloudWatch Logs (the app masks client emails in log events).
4. **SNS Email Confirmation Flow:**
   - Register a client account with a real email you control (or click **SNS Invite** on a photographer in `/admin/photographers`).
   - Open that email inbox and click **Confirm subscription** from AWS Notifications.
   - Click **Check Confirmation Status** in the app—status changes to **confirmed**.
   - Book a session and verify that **only** the booked client and photographer receive the confirmation emails.
3. **Double-Booking Protection:** Open the same open slot in two browsers and confirm simultaneously—only one succeeds, and the second browser displays the "slot was just taken" screen with remaining options.
4. **CloudWatch Monitoring:** Open **Amazon CloudWatch → Log groups → `/capturemoments/app`** to view structured app events and errors, and check **Metrics → Custom Namespaces → `CaptureMoments`** (`BookingSucceeded`, `DoubleBookingPrevented`, `NotificationFailed`, `ApplicationError`) plus `CaptureMoments/EC2` instance CPU/memory/disk health. Create a CloudWatch Alarm on `ApplicationError >= 1` or `StatusCheckFailed` to alert you by email.

---

## Part 5: Cleanup (When You Finish Testing / Grading)

To avoid ongoing AWS charges after your demonstration:
1. **Terminate EC2:** EC2 Console → select `capturemoments-web` → **Instance state → Terminate instance**.
2. **Delete DynamoDB Tables:** DynamoDB Console → delete `CaptureMoments_Users`, `CaptureMoments_Photographers`, `CaptureMoments_Availability`, and `CaptureMoments_Bookings`.
3. **Delete SNS Topic:** SNS Console → delete `CaptureMoments-BookingNotifications`.
4. **Delete CloudWatch Log Group & Alarms:** CloudWatch Console → delete `/capturemoments/app` and any alarms.
5. **Delete IAM Role & Policy:** IAM Console → delete `CaptureMomentsEC2Role` and `CaptureMomentsAppPolicy`.

import requests
import json
import os
from datetime import datetime

# ---------------------------
# Optional AWS / GCP imports
# ---------------------------
try:
    import boto3
    HAS_BOTO3 = True
except ImportError:
    HAS_BOTO3 = False
    boto3 = None

try:
    from google.cloud import pubsub_v1
    HAS_GCP = True
except ImportError:
    HAS_GCP = False
    pubsub_v1 = None

# ---------------------------
# USER CONFIGURATION
# ---------------------------

DOMAINS_TO_MONITOR = [
    "google.com",
    "github.com"
]

CRT_SH_URL = "https://crt.sh/?q=%.{domain}&output=json"

SEEN_DB_FILE = "seen_certs.json"

# -------- AWS SNS --------
SNS_TOPIC_ARN = "arn:aws:sns:us-east-1:123456789012:MyTopic"
AWS_REGION = "us-east-1"

# -------- GCP Pub/Sub --------
GCP_PROJECT_ID = "my-project-id"
GCP_TOPIC_ID = "my-topic-id"

# ---------------------------
# AWS / GCP client creation
# ---------------------------

sns_client = None
if HAS_BOTO3:
    try:
        sns_client = boto3.client("sns", region_name=AWS_REGION)
    except Exception as e:
        print("AWS SNS not initialized:", e)
        sns_client = None

publisher = None
topic_path = None
if HAS_GCP:
    try:
        publisher = pubsub_v1.PublisherClient()
        topic_path = publisher.topic_path(GCP_PROJECT_ID, GCP_TOPIC_ID)
    except Exception as e:
        print("GCP Pub/Sub not initialized:", e)
        publisher = None
        topic_path = None


# ---------------------------
# Utility: load seen certs
# ---------------------------

def load_seen_db():
    if not os.path.exists(SEEN_DB_FILE):
        return set()

    try:
        with open(SEEN_DB_FILE, "r") as f:
            data = json.load(f)
            return set(data)
    except Exception:
        return set()


# ---------------------------
# Utility: save seen certs
# ---------------------------

def save_seen_db(seen_set):
    with open(SEEN_DB_FILE, "w") as f:
        json.dump(list(seen_set), f, indent=2)


# ---------------------------
# Poll crt.sh
# ---------------------------

def poll_ct_logs(domain):
    url = CRT_SH_URL.format(domain=domain)

    try:
        response = requests.get(url, timeout=20)
        if response.status_code == 200:
            return response.json()
    except Exception as e:
        print(f"[ERROR] crt.sh fetch failed for {domain}: {e}")

    return []


# ---------------------------
# Build unique ID for cert
# ---------------------------

def build_cert_uid(cert):
    # crt.sh provides 'id' most of the time
    if "id" in cert:
        return str(cert["id"])

    # fallback
    parts = [
        cert.get("issuer_name", ""),
        cert.get("common_name", ""),
        cert.get("not_before", "")
    ]
    return "|".join(parts)


# ---------------------------
# Alert sending
# ---------------------------

def send_alert(cert, domain):
    common_name = cert.get("common_name", "unknown")
    issuer = cert.get("issuer_name", "unknown")
    not_before = cert.get("not_before", "unknown")

    message = (
        f"New certificate detected for domain: {domain}\n"
        f"Common Name: {common_name}\n"
        f"Issuer: {issuer}\n"
        f"Not Before: {not_before}\n"
        f"Detection Time (UTC): {datetime.utcnow().isoformat()}"
    )

    print("\n========== ALERT ==========")
    print(message)
    print("===========================\n")

    # ---- AWS SNS ----
    if sns_client is not None:
        try:
            sns_client.publish(
                TopicArn=SNS_TOPIC_ARN,
                Message=message,
                Subject="Certificate Transparency Alert"
            )
            print("[AWS SNS] Alert sent")
        except Exception as e:
            print("[AWS SNS] Failed:", e)
    else:
        print("[AWS SNS] Skipped")

    # ---- GCP Pub/Sub ----
    if publisher is not None and topic_path is not None:
        try:
            publisher.publish(
                topic_path,
                message.encode("utf-8")
            )
            print("[GCP Pub/Sub] Alert sent")
        except Exception as e:
            print("[GCP Pub/Sub] Failed:", e)
    else:
        print("[GCP Pub/Sub] Skipped")


# ---------------------------
# Suspicious logic (simple)
# ---------------------------

def is_suspicious(cert, domain):
    cn = cert.get("common_name", "")
    if not cn.endswith(domain):
        return True
    return False


# ---------------------------
# Main logic
# ---------------------------

def main():

    print("Starting Certificate Transparency monitoring...")

    seen = load_seen_db()
    newly_seen = set(seen)

    for domain in DOMAINS_TO_MONITOR:

        print(f"\nChecking domain: {domain}")

        certs = poll_ct_logs(domain)

        if not certs:
            print("No certificates returned.")
            continue

        for cert in certs:

            uid = build_cert_uid(cert)

            if uid in seen:
                continue

            # New certificate found
            newly_seen.add(uid)

            suspicious = is_suspicious(cert, domain)

            if suspicious:
                print("[!] Suspicious certificate pattern detected")

            send_alert(cert, domain)

    save_seen_db(newly_seen)

    print("\nMonitoring run completed.")


if __name__ == "__main__":
    main()

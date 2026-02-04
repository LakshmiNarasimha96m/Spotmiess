# Spotmies - SSL Certificate Monitoring Tool

A Python tool that monitors SSL/TLS certificates for specified domains using the crt.sh database. Spotmies automatically detects new certificates and can send notifications via AWS SNS or Google Cloud Pub/Sub.

## Features

✅ Monitor SSL certificates for multiple domains  
✅ Automatically track certificate issuance from crt.sh  
✅ Store certificate history locally with JSON database  
✅ Send alerts via AWS SNS  
✅ Send alerts via Google Cloud Pub/Sub  
✅ Flexible configuration system  
✅ Easy to integrate into monitoring pipelines  

## Requirements

- Python 3.7+
- `requests` library

### Optional Dependencies

- `boto3` - For AWS SNS notifications
- `google-cloud-pubsub` - For Google Cloud Pub/Sub notifications

## Installation

1. Clone the repository:
```bash
git clone https://github.com/LakshmiNarasimha96m/Spotmiess.git
cd Spotmiess
```

2. Create a virtual environment (recommended):
```bash
python -m venv venv
source venv/Scripts/activate  # On Windows
```

3. Install dependencies:
```bash
pip install requests
```

4. (Optional) Install AWS or GCP support:
```bash
pip install boto3  # For AWS SNS
pip install google-cloud-pubsub  # For Google Cloud Pub/Sub
```

## Configuration

Edit the configuration section in `spotmies.py`:

```python
# Domains to monitor
DOMAINS_TO_MONITOR = [
    "google.com",
    "github.com",
    "example.com"
]

# AWS SNS Configuration (optional)
SNS_TOPIC_ARN = "arn:aws:sns:us-east-1:123456789012:MyTopic"
AWS_REGION = "us-east-1"

# GCP Pub/Sub Configuration (optional)
GCP_PROJECT_ID = "my-project-id"
GCP_TOPIC_ID = "my-topic-id"
```

## Usage

Run the monitor:
```bash
python spotmies.py
```

The tool will:
1. Query crt.sh for certificates of the configured domains
2. Compare with previously seen certificates in `seen_certs.json`
3. Detect new certificates
4. Send notifications (if configured)
5. Update the local certificate database

## Database Format

Certificates are stored in `seen_certs.json`:
```json
{
  "domain.com": {
    "cert_hash": {
      "timestamp": "2025-02-05T10:30:00",
      "issuer": "Let's Encrypt",
      "validity": "2025-05-06"
    }
  }
}
```

## AWS SNS Setup

1. Create an SNS topic in AWS
2. Update `SNS_TOPIC_ARN` with your topic ARN
3. Ensure AWS credentials are configured (via environment variables or `~/.aws/credentials`)

## GCP Pub/Sub Setup

1. Create a Pub/Sub topic in Google Cloud
2. Update `GCP_PROJECT_ID` and `GCP_TOPIC_ID`
3. Set `GOOGLE_APPLICATION_CREDENTIALS` environment variable to your service account key

## License

This project is open source and available under the MIT License.

## Author

Lakshmi Narasimha

## Support

For issues, questions, or suggestions, please create an issue on GitHub.

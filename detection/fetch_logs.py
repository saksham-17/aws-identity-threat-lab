import os
import subprocess
import sys

# Project directory
PROJECT_DIR = os.path.dirname(os.path.abspath(__file__))
TERRAFORM_DIR = os.path.join(PROJECT_DIR, "terraform")

# Destination directory
DESTINATION = os.path.join(PROJECT_DIR, "detection", "sample_logs", "raw")

AWS_PROFILE = "lab-admin"


def terraform_output(name):
    """Get a value from Terraform outputs."""
    result = subprocess.run(
        ["terraform", "output", "-raw", name],
        cwd=TERRAFORM_DIR,
        capture_output=True,
        text=True,
        check=True,
    )
    return result.stdout.strip()


def main():
    try:
        print("[+] Getting Terraform outputs...")

        bucket = terraform_output("bucket_name")
        account_id = terraform_output("account_id")

        print(f"[+] S3 Bucket: {bucket}")
        print(f"[+] AWS Account: {account_id}")

        # Create destination directory
        os.makedirs(DESTINATION, exist_ok=True)

        # S3 CloudTrail path
        s3_path = f"s3://{bucket}/AWSLogs/{account_id}/CloudTrail/"

        print(f"[+] Downloading CloudTrail logs from {s3_path}")

        subprocess.run(
            ["aws", "s3", "sync", s3_path, DESTINATION, "--profile", AWS_PROFILE], check=True
        )

        print(f"[+] Logs downloaded to: {DESTINATION}")

    except subprocess.CalledProcessError as e:
        print(f"[-] Command failed: {e}")
        sys.exit(1)

    except Exception as e:
        print(f"[-] Error: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()

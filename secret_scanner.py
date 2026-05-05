import argparse
import logging
import re
from pathlib import Path


# Logging setup
logging.basicConfig(
    filename="secret_scanner.log",
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s"
)


SECRET_PATTERNS = {
    "AWS Access Key": r"AKIA[0-9A-Z]{16}",
    "Google API Key": r"AIza[0-9A-Za-z\-_]{35}",
    "GitHub Token": r"ghp_[0-9A-Za-z]{36}",
    "Slack Token": r"xox[baprs]-[0-9A-Za-z-]{10,48}",
    "Stripe Secret Key": r"sk_live_[0-9A-Za-z]{24}",
    "Private Key": r"-----BEGIN (RSA |DSA |EC |OPENSSH )?PRIVATE KEY-----",
    "Generic Password": r"(?i)(password|passwd|pwd)\s*=\s*['\"]?[^'\"\s]+['\"]?"
}


def scan_file(file_path):
    findings = []

    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as file:
            for line_number, line in enumerate(file, start=1):
                for secret_type, pattern in SECRET_PATTERNS.items():
                    matches = re.finditer(pattern, line)

                    for match in matches:
                        findings.append({
                            "file": str(file_path),
                            "line": line_number,
                            "type": secret_type,
                            "match": match.group()
                        })

    except Exception as error:
        logging.error(f"Could not scan {file_path}: {error}")

    return findings


def scan_path(path):
    path = Path(path)
    all_findings = []

    if path.is_file():
        logging.info(f"Scanning file: {path}")
        all_findings.extend(scan_file(path))

    elif path.is_dir():
        logging.info(f"Scanning directory: {path}")
        for file_path in path.rglob("*"):
            if file_path.is_file():
                all_findings.extend(scan_file(file_path))

    else:
        print("Error: The path does not exist.")
        logging.error(f"Invalid path: {path}")

    return all_findings


def print_report(findings):
    print("\nSECRET SCANNER REPORT")
    print("=" * 50)

    if not findings:
        print("No possible secrets found.")
        return

    for item in findings:
        print(f"File: {item['file']}")
        print(f"Line: {item['line']}")
        print(f"Type: {item['type']}")
        print(f"Matched String: {item['match']}")
        print("-" * 50)

    print(f"Total findings: {len(findings)}")


def main():
    parser = argparse.ArgumentParser(
        description="Secret Scanner - scans files or directories for hardcoded secrets."
    )

    parser.add_argument(
        "path",
        help="File or directory path to scan"
    )

    args = parser.parse_args()

    logging.info("Secret Scanner started.")
    findings = scan_path(args.path)
    print_report(findings)
    logging.info(f"Scan completed. Findings: {len(findings)}")


if __name__ == "__main__":
    main()
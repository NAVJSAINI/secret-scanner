# Secret Scanner

## Project Description

Secret Scanner is a Python command-line tool that scans files or directories for possible hardcoded secrets. It uses regular expressions to detect common secret patterns such as API keys, passwords, tokens, private keys, and cloud service keys.

This project was created for the Module 8 Final Project.

## Features

- Accepts a file or directory path as input
- Uses regex patterns to detect possible secrets
- Reports filename, line number, secret type, and matched string
- Includes logging
- Uses argparse for a clear command-line interface

## Secret Patterns Used

The scanner checks for these patterns:

1. AWS Access Key
2. Google API Key
3. GitHub Token
4. Slack Token
5. Stripe Secret Key
6. Private Key
7. Generic Password

## How Detection Works

The program reads each file line by line. For each line, it checks the line against multiple regular expression patterns. If a pattern matches, the scanner records the file name, line number, type of secret, and the matched string.

Regex scanning is useful for finding common secret formats, but it may not catch every possible secret. It can also sometimes report false positives.

## How to Run

Scan one file:

```bash
python secret_scanner.py test_secrets.txt
```

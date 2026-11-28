"""
Configuration module for Deletion Audit Agent.
Centralizes relative file paths, environment variable access, and execution parameters.
"""

import os
from pathlib import Path
from dotenv import load_dotenv

# Load local .env if present
load_dotenv()

# Relative base directories
BASE_DIR = Path(".")
DATASET_DIR = BASE_DIR / "dataset"
EVIDENCE_DIR = DATASET_DIR / "evidence"
CACHE_DIR = BASE_DIR / "cache"

# Core CSV dataset paths
DELETION_REQUESTS_PATH = DATASET_DIR / "deletion_requests.csv"
SAMPLE_REQUESTS_PATH = DATASET_DIR / "sample_deletion_requests.csv"
SAMPLE_OUTPUT_PATH = DATASET_DIR / "sample_output.csv"
USER_IDENTITIES_PATH = DATASET_DIR / "user_identities.csv"
USER_AUDIT_LOG_PATH = DATASET_DIR / "user_audit_log.csv"
SYSTEM_ACTIVITY_PATH = DATASET_DIR / "system_activity.csv"
DELETION_RULES_PATH = DATASET_DIR / "deletion_rules.csv"
EVIDENCE_FILES_PATH = DATASET_DIR / "evidence_files.csv"
DEFAULT_OUTPUT_PATH = BASE_DIR / "output.csv"

# OCR and tool settings
TESSERACT_CMD = os.getenv("TESSERACT_CMD", "tesseract")
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "")

# Ensure cache directory exists
CACHE_DIR.mkdir(parents=True, exist_ok=True)


class Config:
    BASE_DIR = BASE_DIR
    DATASET_DIR = DATASET_DIR
    EVIDENCE_DIR = EVIDENCE_DIR
    CACHE_DIR = CACHE_DIR
    DELETION_REQUESTS_PATH = DELETION_REQUESTS_PATH
    SAMPLE_REQUESTS_PATH = SAMPLE_REQUESTS_PATH
    SAMPLE_OUTPUT_PATH = SAMPLE_OUTPUT_PATH
    USER_IDENTITIES_PATH = USER_IDENTITIES_PATH
    USER_AUDIT_LOG_PATH = USER_AUDIT_LOG_PATH
    SYSTEM_ACTIVITY_PATH = SYSTEM_ACTIVITY_PATH
    DELETION_RULES_PATH = DELETION_RULES_PATH
    EVIDENCE_FILES_PATH = EVIDENCE_FILES_PATH
    DEFAULT_OUTPUT_PATH = DEFAULT_OUTPUT_PATH
    TESSERACT_CMD = TESSERACT_CMD
    GEMINI_API_KEY = GEMINI_API_KEY

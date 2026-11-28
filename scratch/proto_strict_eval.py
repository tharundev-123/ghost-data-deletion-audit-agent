import glob
import json
import os
import re
import sys
sys.path.insert(0, ".")

from code.modules.loader import DataLoader
from code.modules.identity_resolver import IdentityResolver
from code.modules.status_decider import StatusDecider
from code.modules.exposure_scanner import ExposureScanner
from code.modules.remediation_planner import RemediationPlanner
from code.modules.rule_engine import RuleEngine

loader = DataLoader("dataset")
resolver = IdentityResolver(loader.load_user_identities(), loader.load_user_audit_log())
requests = loader.load_requests("sample_deletion_requests.csv")
rules = loader.load_deletion_rules()
manifest = {m.file_id: m for m in loader.load_evidence_manifest()}

# Let's inspect how many verification steps match strictly

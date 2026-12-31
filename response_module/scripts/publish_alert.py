"""Atomically publish one validated alert for a --watch worker; trusted OS spool only."""

import argparse
import sys
import uuid
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT))

from app.models.alert import Alert
from app.utils import atomic_write, canonical, read_json

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("file", type=Path)
parser.add_argument("--project", type=Path, default=PROJECT)
args = parser.parse_args()
alert = Alert.parse(read_json(args.file))
destination = args.project.resolve() / "data/alerts/inbox" / (uuid.uuid4().hex + ".json")
atomic_write(destination, canonical(alert.to_dict()) + "\n")
print(canonical({"published": str(destination), "alert_id": alert.alert_id}))

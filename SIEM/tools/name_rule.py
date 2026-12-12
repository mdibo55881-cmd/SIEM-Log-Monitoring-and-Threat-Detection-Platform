"""Give a pfSense rule a name that the dashboard shows as the block reason.
python tools/name_rule.py 1234567890 "منع فحص البورتات"
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from app import reasons  # noqa: E402

if len(sys.argv) != 3 or not sys.argv[1].isdigit():
    sys.exit('Usage: python tools/name_rule.py <rule ID> "<name>"')
rules = {}
if reasons.RULES_FILE.exists():
    rules = json.loads(reasons.RULES_FILE.read_text(encoding="utf-8-sig"))
rules[sys.argv[1]] = sys.argv[2]
reasons.RULES_FILE.write_text(json.dumps(rules, ensure_ascii=False, indent=2), encoding="utf-8")
print("Saved. Refresh the dashboard.")

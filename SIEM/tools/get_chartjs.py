"""Download Chart.js once so the dashboard works without internet.  Run:  python tools/get_chartjs.py"""
import urllib.request
from pathlib import Path

URL = "https://cdnjs.cloudflare.com/ajax/libs/Chart.js/4.4.1/chart.umd.js"
dest = Path(__file__).resolve().parent.parent / "app" / "static" / "vendor" / "chart.umd.js"
dest.parent.mkdir(parents=True, exist_ok=True)
dest.write_bytes(urllib.request.urlopen(URL, timeout=30).read())
print(f"Saved {dest} ({dest.stat().st_size // 1024} KB)")

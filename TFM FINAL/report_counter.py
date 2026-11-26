"""
Genera IDs de informe secuenciales en formato CTI-YYYY-NNN.
El contador persiste en report_counter.json y se reinicia cada año.
"""
import json
import os
from datetime import datetime

_COUNTER_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "report_counter.json")


def generar_report_id() -> str:
    year = datetime.now().year
    try:
        if os.path.exists(_COUNTER_FILE):
            with open(_COUNTER_FILE, encoding="utf-8") as f:
                data = json.load(f)
        else:
            data = {"counter": 0, "year": year}
        if data.get("year") != year:
            data = {"counter": 0, "year": year}
    except Exception:
        data = {"counter": 0, "year": year}

    data["counter"] += 1
    data["year"] = year

    with open(_COUNTER_FILE, "w", encoding="utf-8") as f:
        json.dump(data, f)

    return f"CTI-{year}-{data['counter']:03d}"

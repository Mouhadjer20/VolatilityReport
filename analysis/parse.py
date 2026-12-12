import json

def parse_records(output):
    try:
        value = json.loads((output or "").strip())
        if isinstance(value, list):
            return value
        if isinstance(value, dict):
            for k in ("rows", "data", "results"):
                if isinstance(value.get(k), list):
                    return value[k]
            return [value]
    except (json.JSONDecodeError, TypeError):
        pass
    return []

def get(record, *keys):
    if not isinstance(record, dict):
        return ""
    low = {str(k).lower(): v for k, v in record.items()}
    for key in keys:
        val = low.get(key.lower())
        if val is not None:
            return str(val)
    return ""

def pid(record):
    try:
        return int(get(record, "PID", "Pid", "ProcessId", "UniqueProcessId"))
    except (ValueError, TypeError):
        return None

def name(record):
    return get(record, "ImageFileName", "Process", "Name", "Image", "ProcessName")

def blob(record):
    return " ".join(f"{k}={v}" for k, v in record.items()).lower() if isinstance(record, dict) else str(record).lower()

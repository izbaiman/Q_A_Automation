import re
import os


def detect_intent_extras(smali_dir):
    """
    Scans smali files for Intent extra keys read by getString/getInt/getBooleanExtra.
    FIX #14: Bare except replaced with specific exception logging so errors
    are visible instead of silently swallowed.
    """
    extras  = {}
    pattern = re.compile(r'get(?:String|Int|Boolean)Extra\("([^"]+)"')

    if not os.path.isdir(smali_dir):
        print(f"[intent_utils] smali dir not found: {smali_dir}")
        return extras

    for root, _, files in os.walk(smali_dir):
        for f in files:
            if not f.endswith(".smali"):
                continue
            try:
                full_path = os.path.abspath(os.path.join(root, f))
                # Windows long-path prefix
                if os.name == "nt" and not full_path.startswith("\\\\?\\"):
                    full_path = "\\\\?\\" + full_path

                with open(full_path, "r", encoding="utf-8", errors="ignore") as fh:
                    content = fh.read()

                keys = pattern.findall(content)
                if keys:
                    cls = root.split("smali")[-1].replace(os.sep, ".")
                    extras[cls] = list(set(keys))

            except PermissionError as e:
                print(f"[intent_utils] Permission denied: {full_path} — {e}")
            except OSError as e:
                print(f"[intent_utils] OS error reading {full_path} — {e}")
            except Exception as e:
                print(f"[intent_utils] Unexpected error on {full_path} — {type(e).__name__}: {e}")

    return extras

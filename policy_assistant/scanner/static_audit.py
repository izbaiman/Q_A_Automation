"""Static binary & merged-manifest scanner.

Works on the compiled artifact (.apk or .aab), so it sees the *final merged* manifest,
including permissions and components injected by third-party SDKs.

Manifest parsing order:
  1. Built-in binary-XML (AXML) parser (no dependencies).
  2. androguard, if installed.
  3. `apkanalyzer manifest print`, if on PATH.
DEX parsing uses a built-in string-table reader; no Java tools are required for .apk input.
"""
from __future__ import annotations

import os
import re
import shutil
import struct
import subprocess
import tempfile
import xml.etree.ElementTree as ET
import zipfile
from datetime import date
from pathlib import Path
from typing import Any

from policy_assistant.scanner.common import declared_types, finding, is_declared

ANDROID_NS = "http://schemas.android.com/apk/res/android"

# android:* attribute resource ids, used when string-pool names are stripped/obfuscated.
ANDROID_ATTR_IDS = {
    0x01010003: "name",
    0x01010006: "permission",
    0x0101000F: "debuggable",
    0x01010010: "exported",
    0x0101020C: "minSdkVersion",
    0x01010270: "targetSdkVersion",
    0x0101021B: "versionCode",
    0x0101021C: "versionName",
    0x010104EC: "usesCleartextTraffic",
    0x01010599: "foregroundServiceType",
    0x01010024: "value",
    0x01010025: "resource",
    0x0101026C: "maxSdkVersion",
}

FGS_TYPE_FLAGS = {
    0x1: "dataSync", 0x2: "mediaPlayback", 0x4: "phoneCall", 0x8: "location",
    0x10: "connectedDevice", 0x20: "mediaProjection", 0x40: "camera", 0x80: "microphone",
    0x100: "health", 0x200: "remoteMessaging", 0x400: "systemExempted", 0x800: "shortService",
    0x40000000: "specialUse",
}


# --------------------------------------------------------------------------------------
# Binary XML (AXML) parser
# --------------------------------------------------------------------------------------
class AXMLError(ValueError):
    pass


def _read_string_pool(data: bytes, start: int) -> list[str]:
    _type, header_size, _size, count, _style_count, flags, strings_start, _styles_start = struct.unpack_from(
        "<HHIIIIII", data, start
    )
    is_utf8 = bool(flags & 0x100)
    offsets = struct.unpack_from(f"<{count}I", data, start + header_size)
    base = start + strings_start
    strings: list[str] = []
    for off in offsets:
        pos = base + off
        if is_utf8:
            # utf16 length (1 or 2 bytes), then utf8 byte length (1 or 2 bytes)
            n = data[pos]
            pos += 2 if n & 0x80 else 1
            blen = data[pos]
            if blen & 0x80:
                blen = ((blen & 0x7F) << 8) | data[pos + 1]
                pos += 2
            else:
                pos += 1
            strings.append(data[pos:pos + blen].decode("utf-8", errors="replace"))
        else:
            n = struct.unpack_from("<H", data, pos)[0]
            pos += 2
            if n & 0x8000:
                n = ((n & 0x7FFF) << 16) | struct.unpack_from("<H", data, pos)[0]
                pos += 2
            strings.append(data[pos:pos + n * 2].decode("utf-16-le", errors="replace"))
    return strings


def _typed_value(data_type: int, value: int, strings: list[str]) -> Any:
    if data_type == 0x03:  # string
        return strings[value] if value < len(strings) else ""
    if data_type == 0x12:  # boolean
        return value != 0
    if data_type == 0x10:  # int dec
        return value - (1 << 32) if value & 0x80000000 else value
    if data_type == 0x11:  # int hex
        return value
    if data_type in (0x01, 0x02):  # reference / attribute
        return f"@0x{value:08x}"
    if data_type == 0x04:  # float
        return struct.unpack("<f", struct.pack("<I", value))[0]
    return value


def parse_axml(data: bytes) -> dict[str, Any]:
    """Parse Android binary XML into {"tag", "attrs", "children"} dicts."""
    if len(data) < 8:
        raise AXMLError("file too small")
    file_type, header_size, file_size = struct.unpack_from("<HHI", data, 0)
    if file_type != 0x0003:
        raise AXMLError(f"not a binary XML file (type 0x{file_type:04x})")
    strings: list[str] = []
    res_ids: list[int] = []
    root: dict[str, Any] | None = None
    stack: list[dict[str, Any]] = []
    pos = header_size
    end = min(file_size, len(data))
    while pos + 8 <= end:
        ctype, chdr, csize = struct.unpack_from("<HHI", data, pos)
        if csize < 8:
            raise AXMLError("corrupt chunk size")
        if ctype == 0x0001:
            strings = _read_string_pool(data, pos)
        elif ctype == 0x0180:
            n = (csize - chdr) // 4
            res_ids = list(struct.unpack_from(f"<{n}I", data, pos + chdr))
        elif ctype == 0x0102:
            _ns, name_idx, attr_start, attr_size, attr_count = struct.unpack_from("<IIHHH", data, pos + 16)
            tag = strings[name_idx] if name_idx < len(strings) else "?"
            attrs: dict[str, Any] = {}
            apos = pos + 16 + attr_start
            for i in range(attr_count):
                a_ns, a_name, a_raw, _sz, _res0, a_type, a_data = struct.unpack_from(
                    "<IIIHBBI", data, apos + i * attr_size
                )
                name = strings[a_name] if a_name < len(strings) else ""
                if a_name < len(res_ids) and res_ids[a_name] in ANDROID_ATTR_IDS:
                    name = ANDROID_ATTR_IDS[res_ids[a_name]]
                if not name:
                    name = f"attr_{a_name}"
                if a_raw != 0xFFFFFFFF and a_raw < len(strings):
                    value: Any = strings[a_raw]
                else:
                    value = _typed_value(a_type, a_data, strings)
                attrs[name] = value
            node = {"tag": tag, "attrs": attrs, "children": []}
            if stack:
                stack[-1]["children"].append(node)
            elif root is None:
                root = node
            stack.append(node)
        elif ctype == 0x0103:
            if stack:
                stack.pop()
        pos += csize
    if root is None:
        raise AXMLError("no root element")
    return root


def parse_text_xml(text: str) -> dict[str, Any]:
    def convert(el: ET.Element) -> dict[str, Any]:
        attrs = {}
        for k, v in el.attrib.items():
            attrs[k.split("}", 1)[1] if k.startswith("{") else k] = v
        return {"tag": el.tag, "attrs": attrs, "children": [convert(c) for c in el]}

    return convert(ET.fromstring(text))


def parse_manifest_bytes(data: bytes) -> dict[str, Any]:
    stripped = data.lstrip()
    if stripped.startswith(b"<"):
        return parse_text_xml(data.decode("utf-8", errors="replace"))
    return parse_axml(data)


# --------------------------------------------------------------------------------------
# Manifest summary
# --------------------------------------------------------------------------------------
def _as_int(value: Any) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    try:
        return int(str(value), 0)
    except ValueError:
        return None


def _as_bool(value: Any) -> bool | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("true", "1", "0xffffffff", "-1")


def _fgs_types(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, int):
        return [name for flag, name in FGS_TYPE_FLAGS.items() if value & flag] or [hex(value)]
    return [v for v in str(value).split("|") if v]


def _intent_actions(comp: dict[str, Any]) -> list[tuple[set[str], set[str]]]:
    """(actions, categories) of each <intent-filter> of a component."""
    out = []
    for f in comp.get("children", []):
        if f.get("tag") == "intent-filter":
            kids = f.get("children", [])
            out.append(({str(k["attrs"].get("name")) for k in kids if k.get("tag") == "action"},
                        {str(k["attrs"].get("name")) for k in kids if k.get("tag") == "category"}))
    return out


def _is_launcher(comp: dict[str, Any]) -> bool:
    return any("android.intent.action.MAIN" in a and "android.intent.category.LAUNCHER" in c
               for a, c in _intent_actions(comp))


def _is_exported(comp: dict[str, Any]) -> bool:
    """android:exported, or, when it is not set, an intent filter (the default before Android 12)."""
    value = _as_bool(comp["attrs"].get("exported"))
    return value if value is not None else bool(_intent_actions(comp))


def summarize_manifest(root: dict[str, Any]) -> dict[str, Any]:
    package = root["attrs"].get("package", "")

    def qualify(name: str) -> str:
        if name.startswith("."):
            return package + name
        if "." not in name and package:
            return f"{package}.{name}"
        return name

    summary: dict[str, Any] = {
        "package": package,
        "version_code": root["attrs"].get("versionCode"),
        "version_name": root["attrs"].get("versionName"),
        "min_sdk": None,
        "target_sdk": None,
        "permissions": [],
        "debuggable": False,
        "uses_cleartext_traffic": None,
        "allow_backup": None,              # None = not set (Android then allows backup)
        "network_security_config": None,
        "exported_activities": [],         # other apps can open these (launcher screens left out)
        "activities": [],
        "services": [],
        "receivers": [],
        "providers": [],
        "meta_data": {},
    }
    for child in root["children"]:
        tag, attrs = child["tag"], child["attrs"]
        if tag == "uses-sdk":
            summary["min_sdk"] = _as_int(attrs.get("minSdkVersion"))
            summary["target_sdk"] = _as_int(attrs.get("targetSdkVersion"))
        elif tag in ("uses-permission", "uses-permission-sdk-23"):
            name = attrs.get("name")
            if name and name not in summary["permissions"]:
                summary["permissions"].append(name)
        elif tag == "application":
            summary["debuggable"] = bool(_as_bool(attrs.get("debuggable")))
            summary["uses_cleartext_traffic"] = _as_bool(attrs.get("usesCleartextTraffic"))
            summary["allow_backup"] = _as_bool(attrs.get("allowBackup"))
            nsc = attrs.get("networkSecurityConfig")
            summary["network_security_config"] = str(nsc) if nsc not in (None, "") else None
            for comp in child["children"]:
                ctag, cattrs = comp["tag"], comp["attrs"]
                name = qualify(str(cattrs.get("name", "")))
                if ctag in ("activity", "activity-alias"):
                    summary["activities"].append(name)
                    if _is_exported(comp) and not _is_launcher(comp):
                        summary["exported_activities"].append(name)
                elif ctag == "service":
                    service = {"name": name,
                               "foreground_service_types": _fgs_types(cattrs.get("foregroundServiceType"))}
                    if cattrs.get("permission"):
                        # e.g. BIND_ACCESSIBILITY_SERVICE / BIND_VPN_SERVICE: declares what the service is
                        service["permission"] = str(cattrs["permission"])
                    summary["services"].append(service)
                elif ctag == "receiver":
                    summary["receivers"].append(name)
                elif ctag == "provider":
                    summary["providers"].append(name)
                elif ctag == "meta-data":
                    summary["meta_data"][str(cattrs.get("name"))] = cattrs.get("value", cattrs.get("resource"))
    if summary["target_sdk"] is None and summary["min_sdk"] is not None:
        summary["target_sdk"] = summary["min_sdk"]  # Android default when targetSdk is omitted
    return summary


# --------------------------------------------------------------------------------------
# DEX string table reader
# --------------------------------------------------------------------------------------
def _uleb128(data: bytes, pos: int) -> tuple[int, int]:
    result = shift = 0
    while True:
        b = data[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not b & 0x80:
            return result, pos
        shift += 7


def dex_strings(data: bytes) -> list[str]:
    if len(data) < 0x70 or not data.startswith(b"dex\n"):
        return []
    count, offset = struct.unpack_from("<II", data, 0x38)
    out: list[str] = []
    for i in range(count):
        try:
            str_off = struct.unpack_from("<I", data, offset + 4 * i)[0]
            _, pos = _uleb128(data, str_off)
            endpos = data.index(b"\x00", pos)
            out.append(data[pos:endpos].decode("utf-8", errors="replace"))
        except (struct.error, ValueError, IndexError):
            break
    return out


def dex_method_refs(data: bytes, strings: list[str] | None = None) -> set[str] | None:
    """Every method the DEX references, as 'Lpkg/Class;->name'.

    Returns None when the method table is missing or unreadable, so callers can fall back to
    plain string matching. A bare method name is not enough: `getDeviceId` is also a method of
    KeyEvent and MotionEvent, which every game with controller support references.
    """
    if len(data) < 0x70 or not data.startswith(b"dex\n"):
        return None
    if strings is None:
        strings = dex_strings(data)
    type_count, type_off = struct.unpack_from("<II", data, 0x40)
    method_count, method_off = struct.unpack_from("<II", data, 0x58)
    if not type_count or not method_count:
        return None
    refs: set[str] = set()
    try:
        type_names = struct.unpack_from(f"<{type_count}I", data, type_off)
        for i in range(method_count):
            class_idx, _proto_idx, name_idx = struct.unpack_from("<HHI", data, method_off + 8 * i)
            refs.add(f"{strings[type_names[class_idx]]}->{strings[name_idx]}")
    except (struct.error, IndexError):
        return None
    return refs


def pretty_api(signature: str) -> str:
    """'Landroid/telephony/TelephonyManager;->getImei' -> 'android.telephony.TelephonyManager.getImei()'."""
    cls, sep, method = signature.partition("->")
    if cls.startswith("L") and cls.endswith(";"):
        cls = cls[1:-1].replace("/", ".")
    return f"{cls}.{method}()" if sep else cls


# --------------------------------------------------------------------------------------
# ELF PT_LOAD alignment (16 KB page size)
# --------------------------------------------------------------------------------------
ELF_MACHINES = {0x03: "x86", 0x28: "arm", 0x3E: "x86_64", 0xB7: "aarch64"}
PT_LOAD = 1


class ELFError(ValueError):
    pass


def elf_load_alignment(head: bytes) -> dict[str, Any]:
    """Parse an ELF header + program headers. Returns {bits, machine, load_aligns, min_load_align}.

    `head` must contain the ELF header and the whole program-header table.
    """
    if len(head) < 0x34 or head[:4] != b"\x7fELF":
        raise ELFError("not an ELF file")
    ei_class, ei_data = head[4], head[5]
    if ei_class not in (1, 2) or ei_data not in (1, 2):
        raise ELFError("unsupported ELF class/encoding")
    end = "<" if ei_data == 1 else ">"
    machine = struct.unpack_from(end + "H", head, 0x12)[0]
    if ei_class == 2:
        if len(head) < 0x40:
            raise ELFError("truncated ELF64 header")
        phoff = struct.unpack_from(end + "Q", head, 0x20)[0]
        phentsize, phnum = struct.unpack_from(end + "HH", head, 0x36)
        type_fmt, align_off, align_fmt = "I", 0x30, "Q"
    else:
        phoff = struct.unpack_from(end + "I", head, 0x1C)[0]
        phentsize, phnum = struct.unpack_from(end + "HH", head, 0x2A)
        type_fmt, align_off, align_fmt = "I", 0x1C, "I"
    if phnum == 0 or phoff + phentsize * phnum > len(head):
        raise ELFError("program header table missing or truncated")
    aligns = []
    for i in range(phnum):
        base = phoff + i * phentsize
        if struct.unpack_from(end + type_fmt, head, base)[0] == PT_LOAD:
            aligns.append(struct.unpack_from(end + align_fmt, head, base + align_off)[0])
    if not aligns:
        raise ELFError("no PT_LOAD segments")
    return {"bits": 64 if ei_class == 2 else 32, "machine": ELF_MACHINES.get(machine, hex(machine)),
            "load_aligns": aligns, "min_load_align": min(aligns)}


def _readelf_alignment(data: bytes) -> dict[str, Any]:
    """Fallback: `llvm-readelf -lW` / `readelf -lW` on a temp copy of the library."""
    exe = next((shutil.which(n) for n in ("llvm-readelf", "readelf", "llvm-readelf.exe") if shutil.which(n)), None)
    if not exe:
        raise ELFError("no readelf/llvm-readelf on PATH")
    with tempfile.NamedTemporaryFile(suffix=".so", delete=False) as tmp:
        tmp.write(data)
        tmp_path = tmp.name
    try:
        proc = subprocess.run([exe, "-hlW", tmp_path], capture_output=True, text=True, timeout=60)
    finally:
        os.unlink(tmp_path)
    if proc.returncode != 0:
        raise ELFError(proc.stderr.strip() or "readelf failed")
    aligns = [int(line.split()[-1], 16) for line in proc.stdout.splitlines() if line.strip().startswith("LOAD")]
    if not aligns:
        raise ELFError("readelf found no LOAD segments")
    bits = 64 if "ELF64" in proc.stdout else 32
    return {"bits": bits, "machine": "", "load_aligns": aligns, "min_load_align": min(aligns)}


ABIS_64BIT = ("arm64-v8a", "x86_64", "riscv64")


def stored_data_offset(zf: zipfile.ZipFile, info: zipfile.ZipInfo) -> int | None:
    """Byte offset of an entry's data inside the archive, read from its local file header."""
    fp = zf.fp
    if fp is None:
        return None
    pos = fp.tell()
    try:
        fp.seek(info.header_offset)
        header = fp.read(30)
        if len(header) < 30 or header[:4] != b"PK\x03\x04":
            return None
        name_len, extra_len = struct.unpack_from("<HH", header, 26)
        return info.header_offset + 30 + name_len + extra_len
    except (OSError, ValueError):
        return None
    finally:
        fp.seek(pos)


def is_64bit_lib(entry: dict[str, Any]) -> bool:
    """ELF class when it could be read, otherwise the ABI folder name."""
    if entry.get("bits") is not None:
        return entry["bits"] == 64
    return entry.get("abi") in ABIS_64BIT


def check_native_alignment(zf: zipfile.ZipFile, names: list[str], page_size: int = 16384) -> list[dict[str, Any]]:
    """Two 16 KB checks per library: ELF PT_LOAD alignment (`ok`) and, for libraries stored
    uncompressed, the position of their data in the APK (`zip_aligned`). Android maps stored
    libraries straight from the APK, so their data must start on a 16 KB boundary too.
    Compressed libraries are extracted at install time and have `zip_aligned` = None.
    """
    results = []
    for name in sorted(n for n in names if n.startswith("lib/") and n.endswith(".so")):
        parts = name.split("/")
        entry: dict[str, Any] = {"path": name, "lib": parts[-1], "abi": parts[1] if len(parts) > 2 else ""}
        zinfo = zf.getinfo(name)
        entry["stored"] = zinfo.compress_type == zipfile.ZIP_STORED
        entry["zip_offset"] = stored_data_offset(zf, zinfo) if entry["stored"] else None
        entry["zip_aligned"] = (entry["zip_offset"] % page_size == 0) if entry["zip_offset"] is not None else None
        with zf.open(name) as fh:
            head = fh.read(65536)
        try:
            try:
                info = elf_load_alignment(head)
                method = "python"
            except ELFError:
                if len(head) < 65536:
                    raise
                info = elf_load_alignment(zf.read(name))  # very large program-header offset
                method = "python"
        except ELFError as exc:
            try:
                info = _readelf_alignment(zf.read(name))
                method = "readelf"
            except ELFError:
                entry.update(ok=None, method="unverified", error=str(exc))
                results.append(entry)
                continue
        entry.update(info, method=method, ok=info["min_load_align"] >= page_size)
        results.append(entry)
    return results


# --------------------------------------------------------------------------------------
# AAB -> universal APK
# --------------------------------------------------------------------------------------
def _bundletool_cmd() -> list[str] | None:
    jar = os.environ.get("BUNDLETOOL_JAR")
    if jar and Path(jar).exists():
        return ["java", "-jar", jar]
    for name in ("bundletool", "bundletool.bat", "bundletool.cmd"):
        exe = shutil.which(name)
        if exe:
            return [exe]
    tools = Path(__file__).resolve().parent.parent / "tools"
    jars = sorted(tools.glob("bundletool*.jar")) if tools.exists() else []
    if jars:
        return ["java", "-jar", str(jars[-1])]
    return None


def aab_to_universal_apk(aab_path: str | Path, workdir: str | Path) -> Path:
    """Run `bundletool build-apks --mode=universal` and return the extracted universal.apk."""
    cmd = _bundletool_cmd()
    if not cmd:
        raise RuntimeError(
            "bundletool not found. Set BUNDLETOOL_JAR to the bundletool-all-*.jar path, "
            "put a bundletool wrapper on PATH, or drop the jar into ./tools/."
        )
    workdir = Path(workdir)
    workdir.mkdir(parents=True, exist_ok=True)
    apks = workdir / "universal.apks"
    full = cmd + ["build-apks", f"--bundle={aab_path}", f"--output={apks}", "--mode=universal", "--overwrite"]
    proc = subprocess.run(full, capture_output=True, text=True, timeout=600)
    if proc.returncode != 0:
        raise RuntimeError(f"bundletool failed ({proc.returncode}): {proc.stderr.strip() or proc.stdout.strip()}")
    with zipfile.ZipFile(apks) as zf:
        member = next((n for n in zf.namelist() if n.endswith("universal.apk")), None)
        if not member:
            raise RuntimeError("bundletool output did not contain universal.apk")
        out = workdir / "universal.apk"
        out.write_bytes(zf.read(member))
    return out


def prepare_apk(path: str | Path, workdir: str | Path | None = None) -> Path:
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(path)
    if path.suffix.lower() == ".aab":
        return aab_to_universal_apk(path, workdir or tempfile.mkdtemp(prefix="playaudit_"))
    return path


def _manifest_via_fallbacks(apk_path: Path) -> dict[str, Any]:
    try:
        from androguard.core.apk import APK  # type: ignore

        apk = APK(str(apk_path))
        xml = ET.tostring(apk.get_android_manifest_xml(), encoding="unicode")
        return parse_text_xml(xml)
    except Exception:
        pass
    exe = shutil.which("apkanalyzer") or shutil.which("apkanalyzer.bat")
    if exe:
        proc = subprocess.run([exe, "manifest", "print", str(apk_path)], capture_output=True, text=True, timeout=120)
        if proc.returncode == 0 and proc.stdout.strip().startswith("<"):
            return parse_text_xml(proc.stdout)
    raise RuntimeError("Could not parse AndroidManifest.xml (built-in parser, androguard and apkanalyzer all failed)")


# --------------------------------------------------------------------------------------
# Fact extraction
# --------------------------------------------------------------------------------------
def extract_facts(apk_path: str | Path, rules: dict[str, Any]) -> dict[str, Any]:
    apk_path = Path(apk_path)
    with zipfile.ZipFile(apk_path) as zf:
        names = zf.namelist()
        if "AndroidManifest.xml" not in names:
            raise RuntimeError(f"{apk_path.name} has no AndroidManifest.xml at the root; is it an APK?")
        raw_manifest = zf.read("AndroidManifest.xml")
        try:
            root = parse_manifest_bytes(raw_manifest)
        except Exception:
            root = _manifest_via_fallbacks(apk_path)
        manifest = summarize_manifest(root)

        strings: set[str] = set()
        method_refs: set[str] | None = set()  # None once any DEX has no readable method table
        for name in names:
            if re.fullmatch(r"classes\d*\.dex", name):
                dex = zf.read(name)
                table = dex_strings(dex)
                strings.update(table)
                refs = dex_method_refs(dex, table)
                if refs is None:
                    method_refs = None
                elif method_refs is not None:
                    method_refs |= refs

        native_libs = sorted({Path(n).name for n in names if n.startswith("lib/") and n.endswith(".so")})
        alignment = check_native_alignment(zf, names, rules["thresholds"].get("page_size_bytes", 16384))
        metadata_blob = b""
        for name in names:
            if name.endswith("global-metadata.dat"):
                metadata_blob += zf.read(name)

    return build_facts(manifest, strings, native_libs, rules, metadata_blob, str(apk_path), alignment, method_refs)


def build_facts(
    manifest: dict[str, Any],
    strings: set[str] | list[str],
    native_libs: list[str],
    rules: dict[str, Any],
    metadata_blob: bytes = b"",
    apk_path: str = "",
    native_alignment: list[dict[str, Any]] | None = None,
    method_refs: set[str] | None = None,
) -> dict[str, Any]:
    """Turn raw artifacts into normalised facts. Separated from I/O so tests can feed fixtures.

    `method_refs` is the set from `dex_method_refs`. When it is None (method table unreadable),
    'Class;->method' signatures fall back to "both strings are present in the DEX".
    """
    strings = set(strings)
    class_descs = [s for s in strings if s.startswith("L") and "/" in s]
    components = manifest.get("activities", []) + [s["name"] for s in manifest.get("services", [])] \
        + manifest.get("receivers", []) + manifest.get("providers", [])

    sdks: list[dict[str, Any]] = []
    for sdk in rules["sdk_catalog"]:
        evidence = []
        for prefix in sdk["prefixes"]:
            desc = "L" + prefix.replace(".", "/")
            hit = next((c for c in class_descs if c.startswith(desc)), None)
            if hit:
                evidence.append(f"dex:{hit.rstrip(';')}")
                break
        if not evidence:
            comp = next((c for c in components if any(c.startswith(p) for p in sdk["prefixes"])), None)
            if comp:
                evidence.append(f"manifest:{comp}")
        if not evidence and metadata_blob:
            marker = next((m for m in sdk.get("markers", []) if m.encode() in metadata_blob), None)
            if marker:
                evidence.append(f"il2cpp-metadata:{marker}")
        if evidence:
            sdks.append({"name": sdk["name"], "type": sdk["type"], "evidence": evidence[0],
                         "families_certified": sdk.get("families_certified", False),
                         "data_types": sdk.get("data_types", [])})

    engines = sorted({rules["native_engines"][lib] for lib in native_libs if lib in rules["native_engines"]})

    def referenced(sig: str) -> bool:
        if "->" not in sig:
            return sig in strings
        if method_refs is not None:
            return sig in method_refs
        cls, _, method = sig.partition("->")
        return cls in strings and method in strings

    sensitive_apis: dict[str, str] = {}
    for sig, rule_id in rules["sensitive_api_signatures"].items():
        if referenced(sig):
            sensitive_apis[sig] = rule_id

    return {
        "apk_path": apk_path,
        "manifest": manifest,
        "sdks": sdks,
        "native_libs": native_libs,
        "native_alignment": native_alignment or [],
        "engines": engines,
        "sensitive_apis": sensitive_apis,
        "dex_string_count": len(strings),
        "dex_method_ref_count": len(method_refs) if method_refs is not None else None,
    }


# --------------------------------------------------------------------------------------
# Policy checks on static facts
# --------------------------------------------------------------------------------------
def families_allowlist(config: dict[str, Any], rules: dict[str, Any]) -> set[str]:
    allow = config.get("families_sdk_allowlist")
    if allow is None:
        return {s["name"] for s in rules["sdk_catalog"] if s.get("families_certified")}
    return set(allow)


def allowlist_last_verified(config: dict[str, Any], rules: dict[str, Any]) -> tuple[str, str | None]:
    """Return (source, date string or None) for the allowlist actually in use."""
    # A config allowlist with its own date (even an empty one) wins; otherwise use the rulebook date.
    if config.get("families_sdk_allowlist") is not None and config.get("families_sdk_allowlist_last_verified") is not None:
        return "app_config.families_sdk_allowlist_last_verified", config.get("families_sdk_allowlist_last_verified") or None
    meta = rules.get("families_allowlist_meta") or {}
    return "rulebook.families_allowlist_meta.last_verified_date", meta.get("last_verified_date") or None


def allowlist_staleness(config: dict[str, Any], rules: dict[str, Any],
                        today: date | None = None) -> dict[str, Any] | None:
    """Return a finding if the Families allowlist is unverified or older than the configured max age."""
    today = today or date.today()
    max_age = int(rules["thresholds"].get("allowlist_max_age_days", 90))
    source, raw = allowlist_last_verified(config, rules)
    if not raw:
        return finding("SDK-004", "static", f"Families SDK allowlist has no last_verified_date ({source})",
                       allowlist_source=source, last_verified=None)
    try:
        verified = date.fromisoformat(str(raw))
    except ValueError:
        return finding("SDK-004", "static", f"Unreadable last_verified_date {raw!r} ({source})",
                       allowlist_source=source, last_verified=raw)
    age = (today - verified).days
    if age > max_age:
        return finding("SDK-004", "static", f"Families SDK allowlist last verified {raw} ({age} days ago, "
                       f"limit {max_age})", allowlist_source=source, last_verified=raw, age_days=age)
    return None


def security_findings(m: dict[str, Any], rules: dict[str, Any]) -> list[dict[str, Any]]:
    """Security hygiene (SEC-*): not Google Play policies, so INFO, and they never change the verdict."""
    out: list[dict[str, Any]] = []
    if m.get("allow_backup") is not False:
        how = "android:allowBackup=true" if m.get("allow_backup") else "android:allowBackup is not set (default true)"
        out.append(finding("SEC-001", "static", how))
    if not m.get("network_security_config"):
        out.append(finding("SEC-002", "static", "application has no android:networkSecurityConfig"))
    exported = m.get("exported_activities") or []
    if exported:
        short = [e.rsplit(".", 1)[-1] for e in exported]
        out.append(finding("SEC-003", "static", f"{len(exported)} activit{'y' if len(exported) == 1 else 'ies'} "
                           f"other apps can open: {', '.join(short[:12])}{' and more' if len(short) > 12 else ''}",
                           activities=exported))
    runtime = sorted(p for p in m.get("permissions", []) if p in set(rules.get("runtime_permissions", [])))
    if runtime:
        out.append(finding("SEC-004", "static", f"{len(runtime)} permission(s) the user is asked for: "
                           + ", ".join(p.rsplit(".", 1)[-1] for p in runtime), permissions=runtime))
    return out


def analyze_static(facts: dict[str, Any], config: dict[str, Any], rules: dict[str, Any],
                   data_safety: dict[str, Any] | None = None, today: date | None = None) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    m = facts["manifest"]
    th = rules["thresholds"]
    perms = set(m.get("permissions", []))
    audience = config.get("target_audience", "general")

    target = m.get("target_sdk")
    required = th["min_target_sdk"]
    warn_floor = th.get("target_sdk_warn_floor", required)
    if target is None:
        out.append(finding("TECH-004", "static", "No targetSdkVersion in merged manifest"))
    elif target < warn_floor:
        out.append(finding("TECH-001", "static", f"targetSdkVersion={target} (required >= {required})",
                           target_sdk=target, min_sdk=m.get("min_sdk")))
    elif target < required:
        out.append(finding("TECH-005", "static", f"targetSdkVersion={target} (API {required} required for "
                           "new releases/updates)", target_sdk=target))

    page = th.get("page_size_bytes", 16384)
    misaligned = [a for a in facts.get("native_alignment", []) if a.get("bits") == 64 and a.get("ok") is False]
    if misaligned:
        listed = ", ".join(f"{a['lib']} ({a['abi']}, {a['min_load_align'] // 1024 or a['min_load_align']}"
                           f"{' KB' if a['min_load_align'] >= 1024 else ' B'})" for a in misaligned[:12])
        more = f" and {len(misaligned) - 12} more" if len(misaligned) > 12 else ""
        out.append(finding("TECH-006", "static", f"{len(misaligned)} 64-bit .so not aligned to {page // 1024} KB: "
                           f"{listed}{more}", libraries=[a["path"] for a in misaligned]))
    zip_bad = [a for a in facts.get("native_alignment", [])
               if is_64bit_lib(a) and a.get("stored") and a.get("zip_aligned") is False]
    if zip_bad:
        listed = ", ".join(f"{a['lib']} ({a['abi']}, data at byte {a['zip_offset']})" for a in zip_bad[:12])
        more = f" and {len(zip_bad) - 12} more" if len(zip_bad) > 12 else ""
        out.append(finding("TECH-007", "static", f"{len(zip_bad)} uncompressed 64-bit .so not zip-aligned to "
                           f"{page // 1024} KB: {listed}{more}", libraries=[a["path"] for a in zip_bad]))
    abis = {a.get("abi") for a in facts.get("native_alignment", [])}
    missing_64 = [f"{a32} without {a64}" for a32, a64 in (("armeabi-v7a", "arm64-v8a"), ("x86", "x86_64"))
                  if a32 in abis and a64 not in abis]
    if missing_64:
        out.append(finding("TECH-008", "static", f"Native libraries for {', '.join(missing_64)}", abis=sorted(abis)))
    if m.get("debuggable"):
        out.append(finding("TECH-002", "static", "application android:debuggable=true"))
    if m.get("uses_cleartext_traffic") is True:
        out.append(finding("TECH-003", "static", "application android:usesCleartextTraffic=true"))
    elif m.get("uses_cleartext_traffic") is None and not m.get("network_security_config") \
            and target is not None and target < 28:
        out.append(finding("TECH-003", "static", f"usesCleartextTraffic is not set and targetSdkVersion={target} "
                           "(below 28 Android allows cleartext by default)"))
    out.extend(security_findings(m, rules))

    for perm in sorted(perms):
        rule_id = rules["sensitive_permissions"].get(perm)
        if rule_id:
            out.append(finding(rule_id, "static", f"Merged manifest requests {perm}", permission=perm))
    fgs = sorted(p for p in perms if p.startswith(rules["foreground_service_prefix"]))
    if fgs:
        typed = [s for s in m.get("services", []) if s.get("foreground_service_types")]
        out.append(finding("PERM-006", "static", f"Foreground service permissions: {', '.join(fgs)}",
                           permissions=fgs, services_with_types=typed))

    service_rules = rules.get("sensitive_service_permissions", {})
    for svc in m.get("services", []):
        rule_id = service_rules.get(svc.get("permission") or "")
        if rule_id:
            out.append(finding(rule_id, "static", f"Service {svc['name']} is protected by {svc['permission']}",
                               service=svc["name"], permission=svc["permission"]))

    # Families / kids checks
    if audience in ("kids", "mixed"):
        allow = families_allowlist(config, rules)
        for sdk in facts.get("sdks", []):
            if sdk["name"] in allow:
                continue
            if sdk["type"] == "ads" and audience == "kids":
                out.append(finding("SDK-001", "static", f"{sdk['name']} detected ({sdk['evidence']})", sdk=sdk["name"]))
            elif sdk["type"] == "ads":
                out.append(finding("SDK-003", "static",
                                   f"Mixed-audience app bundles non-certified ad SDK {sdk['name']}; "
                                   "it must not serve child users", sdk=sdk["name"]))
            elif sdk["type"] in ("analytics", "attribution"):
                out.append(finding("SDK-003", "static", f"{sdk['name']} detected ({sdk['evidence']})", sdk=sdk["name"]))
        if audience == "kids" and "com.google.android.gms.permission.AD_ID" in perms:
            out.append(finding("SDK-002", "static", "Merged manifest contains com.google.android.gms.permission.AD_ID"))
        stale = allowlist_staleness(config, rules, today)
        if stale:
            out.append(stale)
        location = sorted(perms.intersection(rules.get("location_permissions", [])))
        if audience == "kids" and location:
            out.append(finding("FAM-003", "static", f"Merged manifest requests {', '.join(location)}",
                               permissions=location))

    # Health Connect
    health_prefix = rules.get("health_permission_prefix")
    health = sorted(p for p in perms if health_prefix and p.startswith(health_prefix))
    if health:
        shown = ", ".join(p.rsplit(".", 1)[-1] for p in health[:8]) + (f" and {len(health) - 8} more" if len(health) > 8 else "")
        out.append(finding("PERM-014", "static", f"{len(health)} Health Connect permission(s): {shown}", permissions=health))

    # Payments
    payment_sdks = [s for s in facts.get("sdks", []) if s["type"] == "payments"]
    for sdk in payment_sdks:
        out.append(finding("PAY-001", "static", f"{sdk['name']} detected ({sdk['evidence']})", sdk=sdk["name"]))
    billing_version = str((m.get("meta_data") or {}).get(rules.get("billing_version_meta_data", ""), "") or "")
    major = re.match(r"\s*(\d+)", billing_version)
    minimum = th.get("min_billing_library_major")
    if major and minimum and int(major.group(1)) < int(minimum):
        out.append(finding("PAY-002", "static", f"Play Billing Library {billing_version} (version {minimum} or newer "
                           "is required)", version=billing_version, minimum=minimum))

    # Sensitive API signatures
    seen_rules: dict[str, list[str]] = {}
    for sig, rule_id in facts.get("sensitive_apis", {}).items():
        if rule_id.startswith("INFO"):
            continue
        seen_rules.setdefault(rule_id, []).append(sig)
    gates = rules.get("sensitive_api_permission_gates", {})
    for rule_id, sigs in sorted(seen_rules.items()):
        gate = gates.get(rule_id)
        held = sorted(perms.intersection(gate)) if gate else []
        if gate and not held:
            # The API throws SecurityException without one of these permissions, so a reference
            # (typically from a bundled support library) cannot return the data.
            continue
        evidence = f"DEX references {', '.join(pretty_api(s) for s in sorted(sigs))}"
        if held:
            evidence += f" and the manifest requests {', '.join(held)}"
        out.append(finding(rule_id, "static", evidence, signatures=sorted(sigs)))
    if ("getAdvertisingIdInfo" in facts.get("sensitive_apis", {})
            and "com.google.android.gms.permission.AD_ID" not in perms
            and (target or 0) >= 33 and audience != "kids"):
        out.append(finding("API-004", "static", "getAdvertisingIdInfo referenced but AD_ID permission absent"))

    # Static Data Safety consistency (only when a declaration was supplied)
    if data_safety is not None:
        declared = declared_types(data_safety)
        implied: dict[str, str] = {}
        for perm in perms:
            dt = rules["permission_data_types"].get(perm)
            if dt:
                implied.setdefault(dt, f"permission {perm}")
        for sdk in facts.get("sdks", []):
            for dt in sdk.get("data_types", []):
                implied.setdefault(dt, f"SDK {sdk['name']}")
        for dt, why in sorted(implied.items()):
            if not is_declared(dt, declared):
                out.append(finding("DS-002", "static", f"'{dt}' implied by {why} but not declared", data_type=dt))
    return out


def run_static_audit(path: str | Path, config: dict[str, Any], rules: dict[str, Any],
                     data_safety: dict[str, Any] | None = None, workdir: str | Path | None = None) -> dict[str, Any]:
    apk = prepare_apk(path, workdir)
    facts = extract_facts(apk, rules)
    facts["input_path"] = str(path)
    facts["analyzed_apk"] = str(apk)
    return {"facts": facts, "findings": analyze_static(facts, config, rules, data_safety)}


if __name__ == "__main__":  # pragma: no cover - convenience entrypoint
    import json
    import sys

    from policy_assistant.scanner.common import load_config, load_rules

    if len(sys.argv) < 2:
        print("usage: python -m scanner.static_audit <app.apk|app.aab> [app_config.json]")
        sys.exit(2)
    cfg = load_config(sys.argv[2] if len(sys.argv) > 2 else None)
    print(json.dumps(run_static_audit(sys.argv[1], cfg, load_rules()), indent=2))

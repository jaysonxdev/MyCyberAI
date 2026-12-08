"""Pure-Python parser for AndroidManifest.xml supporting both plain-text XML and Binary AXML.

Zero external dependencies, completely offline, secure against malformed XML/AXML.
"""

import struct
import xml.etree.ElementTree as ET
from typing import Dict, List, Optional, Any, Tuple
from dataclasses import dataclass, field


# AXML Chunk Constants
CHUNK_AXML_FILE = 0x0003
CHUNK_RESOURCE_MAP = 0x0180
CHUNK_STRING_POOL = 0x0001
CHUNK_XML_START_NAMESPACE = 0x0100
CHUNK_XML_END_NAMESPACE = 0x0101
CHUNK_XML_START_ELEMENT = 0x0102
CHUNK_XML_END_ELEMENT = 0x0103
CHUNK_XML_CDATA = 0x0104

# AXML Value Types
TYPE_NULL = 0x00
TYPE_REFERENCE = 0x01
TYPE_ATTRIBUTE = 0x02
TYPE_STRING = 0x03
TYPE_FLOAT = 0x04
TYPE_DIMENSION = 0x05
TYPE_FRACTION = 0x06
TYPE_FIRST_INT = 0x10
TYPE_INT_DEC = 0x10
TYPE_INT_HEX = 0x11
TYPE_INT_BOOLEAN = 0x12


@dataclass
class ParsedManifest:
    package_name: str = ""
    version_code: Optional[int] = None
    version_name: Optional[str] = None
    min_sdk_version: Optional[int] = None
    target_sdk_version: Optional[int] = None
    compile_sdk_version: Optional[int] = None
    is_debuggable: bool = False
    allows_backup: bool = True
    uses_cleartext_traffic: bool = False
    permissions: List[Dict[str, Any]] = field(default_factory=list)
    activities: List[Dict[str, Any]] = field(default_factory=list)
    services: List[Dict[str, Any]] = field(default_factory=list)
    receivers: List[Dict[str, Any]] = field(default_factory=list)
    providers: List[Dict[str, Any]] = field(default_factory=list)
    raw_xml_text: Optional[str] = None
    warnings: List[str] = field(default_factory=list)


MAX_MANIFEST_BYTES = 2 * 1024 * 1024
MAX_XML_NODES = 50_000

class BinaryAxmlParser:
    """Bounds-checked Android resource XML; never executes or resolves resources."""

    def __init__(self, data: bytes):
        self.data = data
        self.strings = []
        self.warnings = []

    def _string(self, index, nullable=False):
        if nullable and index == 0xffffffff:
            return ""
        if index >= len(self.strings):
            raise ValueError("AXML string index outside pool")
        return self.strings[index]

    def parse(self):
        data = self.data
        if len(data) < 8 or len(data) > MAX_MANIFEST_BYTES:
            raise ValueError("AXML size outside limits")
        kind, header, size = struct.unpack_from("<HHI", data)
        if kind != CHUNK_AXML_FILE or header != 8 or size != len(data):
            raise ValueError("Invalid AXML file header/length")
        offset = header
        stack = []
        root = None
        nodes = 0
        pool_seen = False
        while offset < size:
            if offset + 8 > size:
                raise ValueError("Truncated AXML chunk header")
            kind, header, length = struct.unpack_from("<HHI", data, offset)
            end = offset + length
            if header < 8 or length < header or end > size:
                raise ValueError("Invalid AXML chunk bounds")
            chunk = data[offset:end]
            if kind == CHUNK_STRING_POOL:
                if pool_seen or root is not None:
                    raise ValueError("Duplicate or misplaced AXML string pool")
                self._pool(chunk, header)
                pool_seen = True
            elif kind == CHUNK_XML_START_ELEMENT:
                if not pool_seen or len(chunk) < 36 or header not in (16, 36):
                    raise ValueError("Invalid AXML element header")
                _, name, start, stride, count, _, _, _ = struct.unpack_from("<IIHHHHHH", chunk, 16)
                legacy = header == 36 and start == 36 and stride == 20 and len(chunk) == 36 + count * 19
                attr_base = 36 if legacy else 16 + start
                actual_stride = 19 if legacy else stride
                if legacy:
                    self.warnings.append("Nonstandard legacy educational AXML layout; not a platform-valid APK manifest.")
                if start < 20 or stride < 20 or attr_base < 36 or attr_base + count * actual_stride > len(chunk):
                    raise ValueError("AXML attributes outside element chunk")
                elem = ET.Element(self._string(name))
                if not elem.tag:
                    raise ValueError("Empty AXML element name")
                for i in range(count):
                    pos = attr_base + i * actual_stride
                    if legacy:
                        ns, name, raw, value_size, zero, typ, value = struct.unpack_from("<IIIBBBI", chunk, pos)
                    else:
                        ns, name, raw, value_size, zero, typ, value = struct.unpack_from("<IIIHBBI", chunk, pos)
                    if value_size != 8 or zero != 0:
                        raise ValueError("Invalid AXML typed value")
                    uri = self._string(ns, True)
                    name = self._string(name)
                    key = "{" + uri + "}" + name if uri else name
                    if not name or key in elem.attrib:
                        raise ValueError("Empty or duplicate AXML attribute")
                    if raw != 0xffffffff:
                        self._string(raw)
                    if typ == TYPE_STRING:
                        text = self._string(value)
                    elif typ == TYPE_INT_BOOLEAN:
                        text = "true" if value else "false"
                    elif typ in (TYPE_INT_DEC, TYPE_INT_HEX):
                        text = str(value)
                    elif typ in (TYPE_REFERENCE, TYPE_ATTRIBUTE):
                        text = f"@0x{value:08x}"
                    elif typ == TYPE_NULL:
                        text = ""
                    else:
                        raise ValueError("Unsupported AXML value type")
                    elem.set(key, text)
                nodes += 1
                if nodes > MAX_XML_NODES or len(stack) >= 128:
                    raise ValueError("AXML tree exceeds resource limits")
                if stack:
                    stack[-1].append(elem)
                elif root is None:
                    root = elem
                else:
                    raise ValueError("Multiple AXML roots")
                stack.append(elem)
            elif kind == CHUNK_XML_END_ELEMENT:
                if header != 16 or len(chunk) < 24 or not stack:
                    raise ValueError("Unmatched AXML end element")
                name = self._string(struct.unpack_from("<I", chunk, 20)[0])
                if stack[-1].tag != name:
                    raise ValueError("Mismatched AXML end element")
                stack.pop()
            elif kind in (CHUNK_XML_START_NAMESPACE, CHUNK_XML_END_NAMESPACE):
                if header != 16 or len(chunk) < 24:
                    raise ValueError("Invalid AXML namespace chunk")
                self._string(struct.unpack_from("<I", chunk, 20)[0])
            elif kind == CHUNK_RESOURCE_MAP:
                if header != 8 or (length - 8) % 4:
                    raise ValueError("Invalid AXML resource map")
            else:
                raise ValueError("Unsupported AXML chunk type")
            offset = end
        if root is None or stack:
            raise ValueError("Missing root or unclosed AXML element")
        return root

    def _pool(self, chunk, header):
        if header < 28 or len(chunk) < header:
            raise ValueError("Truncated AXML string pool")
        count, styles, flags, start, style_start = struct.unpack_from("<IIIII", chunk, 8)
        table_end = header + 4 * (count + styles)
        limit = style_start if style_start else len(chunk)
        if count > MAX_XML_NODES or table_end > start or start > limit or limit > len(chunk):
            raise ValueError("Invalid AXML string pool bounds")
        strings = []
        decoded_budget = MAX_MANIFEST_BYTES * 4
        for i in range(count):
            pos = start + struct.unpack_from("<I", chunk, header + i * 4)[0]
            def length_at(pos, wide):
                step = 2 if wide else 1
                if pos + step > limit:
                    raise ValueError("Truncated AXML string length")
                value = struct.unpack_from("<H" if wide else "<B", chunk, pos)[0]
                pos += step
                mask = 0x8000 if wide else 0x80
                if value & mask:
                    if pos + step > limit:
                        raise ValueError("Truncated long AXML string length")
                    second = struct.unpack_from("<H" if wide else "<B", chunk, pos)[0]
                    value = ((value & (mask-1)) << (16 if wide else 8)) | second
                    pos += step
                return value, pos
            units, pos = length_at(pos, not bool(flags & 0x100))
            if flags & 0x100:
                length, pos = length_at(pos, False)
                terminator = 1
                encoding = "utf-8"
            else:
                length = units * 2
                terminator = 2
                encoding = "utf-16le"
            if pos + length + terminator > limit or chunk[pos+length:pos+length+terminator] != b"\0" * terminator:
                raise ValueError("AXML string extends beyond pool or lacks terminator")
            decoded_budget -= length
            if decoded_budget < 0:
                raise ValueError("AXML decoded string budget exceeded")
            try:
                text = chunk[pos:pos+length].decode(encoding)
            except UnicodeError as e:
                raise ValueError("Invalid AXML string encoding") from e
            if len(text.encode("utf-16le")) // 2 != units:
                raise ValueError("AXML string length mismatch")
            strings.append(text)
        self.strings = strings


def _strip_ns(tag: str) -> str:
    """Strip XML namespace prefix from tag name."""
    if "}" in tag:
        return tag.split("}", 1)[1]
    if ":" in tag:
        return tag.split(":", 1)[1]
    return tag


def _get_attr(elem: ET.Element, attr_name: str, default: Optional[str] = None) -> Optional[str]:
    """Get attribute ignoring namespace variations (android:name, name, etc.)."""
    android = elem.get("{http://schemas.android.com/apk/res/android}" + attr_name)
    plain = elem.get(attr_name)
    if android is not None and plain is not None and android != plain:
        raise ValueError("Conflicting Android attribute namespaces")
    return android if android is not None else (plain if plain is not None else default)



def _parse_bool(val: Optional[str], default: bool = False) -> bool:
    if val is None:
        return default
    value = val.strip().lower()
    if value not in ("true", "false", "1", "0", "yes", "no"):
        raise ValueError("Cannot resolve Android boolean resource or malformed value")
    return value in ("true", "1", "yes")


def _parse_int(val: Optional[str], default: Optional[int] = None) -> Optional[int]:
    if val is None:
        return default
    try:
        val_str = val.strip()
        if val_str.startswith("0x") or val_str.startswith("0X"):
            return int(val_str, 16)
        return int(val_str)
    except (ValueError, TypeError):
        return default


def parse_manifest_bytes(manifest_bytes: bytes) -> ParsedManifest:
    """Parse AndroidManifest.xml bytes, automatically detecting plain-text XML or AXML."""
    if len(manifest_bytes) > MAX_MANIFEST_BYTES:
        raise ValueError("Manifest exceeds size limit")
    if not manifest_bytes:
        raise ValueError("Empty manifest data")

    # Detect Binary XML vs Text XML
    is_binary = False
    if len(manifest_bytes) >= 4:
        first_two = struct.unpack_from("<H", manifest_bytes, 0)[0]
        if first_two == CHUNK_AXML_FILE:
            is_binary = True

    if is_binary:
        parser = BinaryAxmlParser(manifest_bytes)
        root = parser.parse()
        raw_text = None
    else:
        # Plain text XML
        try:
            raw_text = manifest_bytes.decode("utf-8")
        except UnicodeDecodeError:
            raw_text = manifest_bytes.decode("latin1", errors="replace")
        if "<!DOCTYPE" in raw_text.upper() or "<!ENTITY" in raw_text.upper():
            raise ValueError("Manifest entity/DTD declarations are not allowed")
        try:
            root = ET.fromstring(raw_text)
        except ET.ParseError as e:
            raise ValueError("Malformed manifest XML") from e

    if root.tag != "manifest":
        raise ValueError("APK XML root must be manifest")
    stack = [(root, 1)]
    nodes = 0
    while stack:
        node, depth = stack.pop()
        nodes += 1
        if depth > 128 or nodes > MAX_XML_NODES:
            raise ValueError("Manifest tree exceeds resource limits")
        stack.extend((child, depth+1) for child in node)

    if len(root.findall("uses-sdk")) > 1 or len(root.findall("application")) > 1:
        raise ValueError("Ambiguous duplicate SDK/application declarations")
    # Extract Manifest Data
    result = ParsedManifest(raw_xml_text=raw_text, warnings=parser.warnings if is_binary else [])
    result.package_name = root.get("package", "")
    result.version_code = _parse_int(_get_attr(root, "versionCode"))
    result.version_name = _get_attr(root, "versionName")
    result.compile_sdk_version = _parse_int(_get_attr(root, "compileSdkVersion"))

    sdk = root.find("uses-sdk")
    if sdk is not None:
        result.min_sdk_version = _parse_int(_get_attr(sdk, "minSdkVersion"))
        result.target_sdk_version = _parse_int(_get_attr(sdk, "targetSdkVersion"))
    if sdk is not None:
        for name in ("minSdkVersion", "targetSdkVersion"):
            raw = _get_attr(sdk, name)
            if raw is not None and _parse_int(raw) is None:
                raise ValueError("Unresolved SDK version; target-dependent defaults cannot be inferred")
    target = result.target_sdk_version or result.min_sdk_version or 1

    # uses-sdk
    for elem in root:
        if elem.tag != _strip_ns(elem.tag):
            raise ValueError("Unexpected namespaced manifest element")
        tag = elem.tag
        if tag == "uses-sdk":
            result.min_sdk_version = _parse_int(_get_attr(elem, "minSdkVersion"))
            result.target_sdk_version = _parse_int(_get_attr(elem, "targetSdkVersion"))

        # uses-permission
        elif tag in ("uses-permission", "uses-permission-sdk-23"):
            perm_name = _get_attr(elem, "name", "")
            if perm_name:
                max_sdk = _parse_int(_get_attr(elem, "maxSdkVersion"))
                result.permissions.append({
                    "name": perm_name,
                    "max_sdk": max_sdk
                })

        # application tag
        elif tag == "application":
            result.is_debuggable = _parse_bool(_get_attr(elem, "debuggable"), default=False)
            result.allows_backup = _parse_bool(_get_attr(elem, "allowBackup"), default=True)
            result.uses_cleartext_traffic = _parse_bool(_get_attr(elem, "usesCleartextTraffic"), default=target < 28)

            # Components
            for comp in elem:
                if comp.tag != _strip_ns(comp.tag):
                    raise ValueError("Unexpected namespaced component")
                comp_tag = comp.tag
                if comp_tag in ("activity", "activity-alias", "service", "receiver", "provider"):
                    name = _get_attr(comp, "name", "")
                    permission = _get_attr(comp, "permission", _get_attr(elem, "permission"))
                    exported_val = _get_attr(comp, "exported")

                    # Check intent-filters
                    intent_filters = []
                    has_intent_filter = False
                    for child in comp:
                        if _strip_ns(child.tag) == "intent-filter":
                            has_intent_filter = True
                            actions = [_get_attr(act, "name", "") for act in child if _strip_ns(act.tag) == "action"]
                            categories = [_get_attr(cat, "name", "") for cat in child if _strip_ns(cat.tag) == "category"]
                            intent_filters.append({"actions": actions, "categories": categories})

                    # If exported is not explicitly declared, default depends on intent-filters:
                    # In Android < 12 (API 31), if it has intent-filter, default is exported=True!
                    if exported_val is not None:
                        is_exported = _parse_bool(exported_val)
                    else:
                        if comp_tag == "provider":
                            is_exported = target <= 16
                        elif target >= 31 and has_intent_filter:
                            raise ValueError("Target 31+ component with intent filter requires explicit exported")
                        else:
                            is_exported = has_intent_filter

                    comp_dict = {
                        "name": name,
                        "type": comp_tag,
                        "exported": is_exported,
                        "permission": permission,
                        "intent_filters": intent_filters
                    }

                    if comp_tag in ("activity", "activity-alias"):
                        result.activities.append(comp_dict)
                    elif comp_tag == "service":
                        result.services.append(comp_dict)
                    elif comp_tag == "receiver":
                        result.receivers.append(comp_dict)
                    elif comp_tag == "provider":
                        # providers can have readPermission and writePermission
                        comp_dict["read_permission"] = _get_attr(comp, "readPermission")
                        comp_dict["write_permission"] = _get_attr(comp, "writePermission")
                        result.providers.append(comp_dict)

    return result

#!/usr/bin/env python3
"""Exe 5s Apps Registry Builder, PR Validator, Security Scanner & RBXMX->InstanceCodec JSON Converter.

Usage:
  python3 tools/build_registry.py --check   # Validate all apps, scan security, dry-run .rbxmx conversion (for PRs)
  python3 tools/build_registry.py --build   # Convert .rbxmx -> bundle.json and regenerate registry.json (for main)
"""
import argparse
import datetime
import hashlib
import json
import math
import os
import re
import sys
import xml.etree.ElementTree as ET
from collections import Counter

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
APPS_DIR = os.path.join(REPO_ROOT, "apps")
REGISTRY_PATH = os.path.join(REPO_ROOT, "registry.json")
REPO_SLUG = "razthexd/Exe5-Apps"

SEMVER_RE = re.compile(r"^\d+\.\d+(?:\.\d+)?$")
ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,40}$")
ASSET_RE = re.compile(r"^rbxassetid://\d+$")

# Security rules scanned against every .luau file and every Script/LocalScript/ModuleScript inside .rbxmx
DANGEROUS_PATTERNS = [
    (re.compile(r"\bgetfenv\s*\("), "Use of getfenv() is disallowed for App security."),
    (re.compile(r"\bsetfenv\s*\("), "Use of setfenv() is disallowed for App security."),
    (re.compile(r"\bloadstring\s*\("), "Use of loadstring() is disallowed for App security."),
    (re.compile(r"\brequire\s*\(\s*\d{5,}\s*\)"), "External numeric require(assetId) is disallowed."),
    (re.compile(r"require\s*\(\s*0x[0-9a-fA-F]+\s*\)"), "Obfuscated hex require() is disallowed."),
    (re.compile(r"(?:\\\d{2,3}){12,}"), "Obfuscated decimal-escaped bytecode strings are disallowed."),
    (re.compile(r"(?:\\x[0-9a-fA-F]{2}){12,}"), "Obfuscated hex-escaped strings are disallowed."),
]

ALLOWED_CATEGORIES = {"Utility", "Moderation", "Fun", "Analytics", "UI", "Automation", "Security"}

SKIP_PROPS = {
    "Name", "AttributesSerialize", "Capabilities", "DefinesCapabilities",
    "HistoryId", "UniqueId", "SourceAssetId", "Tags", "ScriptGuid",
    "LinkedSource", "RootLocalizationTable", "NextSelectionDown",
    "NextSelectionLeft", "NextSelectionRight", "NextSelectionUp",
    "SelectionImageObject", "SelectionBehaviorDown", "SelectionBehaviorLeft",
    "SelectionBehaviorRight", "SelectionBehaviorUp", "SelectionGroup",
    "SelectionOrder", "Interactable", "LocalizationMatchIdentifier",
    "LocalizationMatchedSourceText", "GuiState", "Sandboxed", "ElasticBehavior",
    "ScrollingDirection", "HorizontalScrollBarInset", "VerticalScrollBarInset",
    "VerticalScrollBarPosition", "ScrollBarImageTransparency",
    "TopImageContent", "MidImageContent", "BottomImageContent",
    "TopImage", "MidImage", "BottomImage", "HoverImageContent",
    "PressedImageContent", "HoverImage", "PressedImage", "ResampleMode",
    "AudioFidelity", "FormFactor", "formFactorRaw",
    "BackParamA", "BackParamB", "BackSurfaceInput",
    "BottomParamA", "BottomParamB", "BottomSurfaceInput",
    "FrontParamA", "FrontParamB", "FrontSurfaceInput",
    "LeftParamA", "LeftParamB", "LeftSurfaceInput",
    "RightParamA", "RightParamB", "RightSurfaceInput",
    "TopParamA", "TopParamB", "TopSurfaceInput",
    "PivotOffset", "CollisionGroup", "CollisionGroupId",
    "AudioCanCollide", "EnableFluidForces", "Massless", "RootPriority",
    "CustomPhysicalProperties", "Font",
}

CONTENT_RENAME = {
    "ImageContent": "Image",
    "MeshContent": "MeshId",
    "TextureContent": "Texture",
    "TextureIdContent": "TextureId",
    "SoundIdContent": "SoundId",
    "CursorIconContent": "CursorIcon",
    "IconContent": "Icon",
    "size": "Size",
    "shape": "Shape",
}

TOKEN_ENUM = {
    "AutomaticCanvasSize": "AutomaticSize", "AutomaticSize": "AutomaticSize",
    "AspectType": "AspectType", "ApplyStrokeMode": "ApplyStrokeMode",
    "BorderMode": "BorderMode", "DominantAxis": "DominantAxis",
    "EasingDirection": "EasingDirection", "EasingStyle": "EasingStyle",
    "EmissionDirection": "NormalId", "Face": "NormalId",
    "FillDirection": "FillDirection", "FlexMode": "UIFlexMode",
    "FlipbookLayout": "ParticleFlipbookLayout", "FlipbookMode": "ParticleFlipbookMode",
    "HorizontalAlignment": "HorizontalAlignment", "HorizontalFlex": "UIFlexAlignment",
    "ItemLineAlignment": "ItemLineAlignment", "LineJoinMode": "LineJoinMode",
    "Material": "Material", "MeshType": "MeshType",
    "Orientation": "ParticleOrientation", "RenderFidelity": "RenderFidelity",
    "RunContext": "RunContext", "SafeAreaCompatibility": "SafeAreaCompatibility",
    "ScaleType": "ScaleType", "ScreenInsets": "ScreenInsets",
    "Shape": "PartType", "ShapeInOut": "ParticleEmitterShapeInOut",
    "ShapeStyle": "ParticleEmitterShapeStyle", "SizeConstraint": "SizeConstraint",
    "SortOrder": "SortOrder", "StartCorner": "StartCorner",
    "Style": "ButtonStyle", "TextTruncate": "TextTruncate",
    "TextXAlignment": "TextXAlignment", "TextYAlignment": "TextYAlignment",
    "VerticalAlignment": "VerticalAlignment", "VerticalFlex": "UIFlexAlignment",
    "ZIndexBehavior": "ZIndexBehavior", "BackSurface": "SurfaceType",
    "BottomSurface": "SurfaceType", "FrontSurface": "SurfaceType",
    "LeftSurface": "SurfaceType", "RightSurface": "SurfaceType",
    "TopSurface": "SurfaceType", "RollOffMode": "RollOffMode",
}

NON_ACTIVE_BY_DEFAULT = {"Frame", "TextLabel", "ImageLabel", "CanvasGroup", "ViewportFrame"}
NON_CLIPS_BY_DEFAULT = {"Frame", "TextLabel", "ImageLabel", "TextButton", "ImageButton", "TextBox"}


def rnum(v: float):
    if math.isnan(v):
        return 0
    if math.isinf(v):
        return "inf" if v > 0 else "-inf"
    r = round(v, 4)
    return int(round(r)) if abs(r - round(r)) < 1e-4 else r


def is_default(cls: str, prop: str, val) -> bool:
    checks = {
        ("Archivable", True), ("AutoLocalize", True), ("Visible", True),
        ("Rotation", 0), ("LayoutOrder", 0), ("ZIndex", 1),
        ("BorderMode", 0), ("BorderSizePixel", 1), ("AutomaticSize", 0),
        ("SizeConstraint", 0), ("ImageTransparency", 0), ("TextTransparency", 0),
        ("TextStrokeTransparency", 1), ("TextWrapped", False), ("TextScaled", False),
        ("RichText", False), ("AutoButtonColor", True), ("Modal", False),
        ("SliceScale", 1), ("ScaleType", 0), ("GroupTransparency", 0),
        ("LineHeight", 1), ("MaxVisibleGraphemes", -1), ("TextDirection", 0),
        ("TextTruncate", 0), ("MultiLine", False), ("ShowNativeInput", True),
        ("TextEditable", True), ("PlaceholderText", ""), ("Image", ""),
        ("Wraps", False), ("HorizontalFlex", 0), ("VerticalFlex", 0),
        ("ItemLineAlignment", 0),
    }
    if not isinstance(val, list) and (prop, val) in checks:
        return True
    if prop == "Active" and val is False and cls in NON_ACTIVE_BY_DEFAULT:
        return True
    if prop == "Selectable" and val is False and cls in NON_ACTIVE_BY_DEFAULT:
        return True
    if prop == "ClipsDescendants" and val is False and cls in NON_CLIPS_BY_DEFAULT:
        return True
    if prop == "BackgroundTransparency" and val == 0 and cls != "CanvasGroup":
        return True
    if prop == "Scale" and val == 1 and cls == "UIScale":
        return True
    if prop in ("AnchorPoint", "ImageRectOffset", "ImageRectSize", "Offset", "MinSize", "MaxSize") and val == ["v2", 0, 0]:
        return True
    if prop == "Position" and val == ["u2", 0, 0, 0, 0]:
        return True
    if prop == "TileSize" and val == ["u2", 1, 0, 1, 0]:
        return True
    if prop == "SliceCenter" and val == ["rc", 0, 0, 0, 0]:
        return True
    if prop in ("ImageColor3", "GroupColor3") and val == ["c3", 255, 255, 255]:
        return True
    if prop == "BorderColor3" and val == ["c3", 27, 42, 53]:
        return True
    if prop == "TextStrokeColor3" and val == ["c3", 0, 0, 0]:
        return True
    if prop in ("PaddingTop", "PaddingBottom", "PaddingLeft", "PaddingRight") and val == ["u", 0, 0]:
        return True
    return False


def parse_prop(el: ET.Element):
    tag = el.tag
    name = el.attrib.get("name", "")
    if name in SKIP_PROPS:
        return None, None
    name = CONTENT_RENAME.get(name, name)

    if tag in ("string", "ProtectedString"):
        return name, el.text or ""
    if tag == "bool":
        return name, (el.text == "true")
    if tag in ("int", "int64"):
        return name, int(el.text or "0")
    if tag in ("float", "double"):
        return name, rnum(float(el.text or "0"))
    if tag == "token":
        if name not in TOKEN_ENUM:
            return None, None
        return name, ["e", TOKEN_ENUM[name], int(el.text or "0")]
    if tag == "Color3":
        r = round(float(el.findtext("R", "0")) * 255)
        g = round(float(el.findtext("G", "0")) * 255)
        b = round(float(el.findtext("B", "0")) * 255)
        return name, ["c3", r, g, b]
    if tag == "Color3uint8":
        v = int(el.text or "0")
        return name, ["c3", (v >> 16) & 255, (v >> 8) & 255, v & 255]
    if tag == "UDim2":
        return name, [
            "u2",
            rnum(float(el.findtext("XS", "0"))),
            int(round(float(el.findtext("XO", "0")))),
            rnum(float(el.findtext("YS", "0"))),
            int(round(float(el.findtext("YO", "0")))),
        ]
    if tag == "UDim":
        return name, ["u", rnum(float(el.findtext("S", "0"))), int(round(float(el.findtext("O", "0"))))]
    if tag == "Vector2":
        return name, ["v2", rnum(float(el.findtext("X", "0"))), rnum(float(el.findtext("Y", "0")))]
    if tag == "Vector3":
        return name, ["v3", rnum(float(el.findtext("X", "0"))), rnum(float(el.findtext("Y", "0"))), rnum(float(el.findtext("Z", "0")))]
    if tag == "Rect2D":
        mn, mx = el.find("min"), el.find("max")
        return name, [
            "rc",
            rnum(float(mn.findtext("X", "0"))) if mn is not None else 0,
            rnum(float(mn.findtext("Y", "0"))) if mn is not None else 0,
            rnum(float(mx.findtext("X", "0"))) if mx is not None else 0,
            rnum(float(mx.findtext("Y", "0"))) if mx is not None else 0,
        ]
    if tag == "CoordinateFrame":
        keys = ("X", "Y", "Z", "R00", "R01", "R02", "R10", "R11", "R12", "R20", "R21", "R22")
        return name, ["cf"] + [rnum(float(el.findtext(k, "0"))) for k in keys]
    if tag == "Font":
        fam_el = el.find("Family")
        fam = (fam_el.findtext("url") or fam_el.findtext("uri") or "") if fam_el is not None else ""
        w = int(el.findtext("Weight", "400"))
        st = el.findtext("Style", "Normal")
        return name, ["fn", fam, w, 1 if st == "Italic" else 0]
    if tag == "Content":
        return name, el.findtext("uri") or el.findtext("url") or ""
    if tag == "ColorSequence":
        nums = [rnum(float(x)) for x in (el.text or "").split()]
        pts = []
        for i in range(0, len(nums) - 4, 5):
            pts.extend([nums[i], round(nums[i + 1] * 255), round(nums[i + 2] * 255), round(nums[i + 3] * 255)])
        return name, ["cs"] + pts
    if tag == "NumberSequence":
        return name, ["ns"] + [rnum(float(x)) for x in (el.text or "").split()]
    if tag == "NumberRange":
        nums = [rnum(float(x)) for x in (el.text or "").split()]
        return (name, ["nr", nums[0], nums[1]]) if len(nums) >= 2 else (None, None)
    if tag == "Ref":
        txt = (el.text or "").strip()
        return (name, ["ref", txt]) if (txt and txt != "null") else (None, None)
    return None, None


def scan_luau_security(label: str, code: str, errors: list):
    for pat, msg in DANGEROUS_PATTERNS:
        if pat.search(code):
            errors.append(f"[SECURITY] {label}: {msg}")


def convert_rbxmx_to_json(rbxmx_path: str, app_id: str, errors: list) -> str:
    tree = ET.parse(rbxmx_path)
    root = tree.getroot()
    top_items = root.findall("Item")
    if not top_items:
        raise ValueError(f"{rbxmx_path}: no top-level <Item> found")

    # Wrap multiple top-level items into a root Folder automatically
    if len(top_items) == 1:
        top = top_items[0]
    else:
        top = ET.Element("Item", {"class": "Folder", "referent": "RBX_APP_ROOT"})
        props = ET.SubElement(top, "Properties")
        ET.SubElement(props, "string", {"name": "Name"}).text = app_id
        for it in top_items:
            top.append(it)

    str_counts = Counter()

    def collect_strings(val):
        if isinstance(val, str) and 4 <= len(val) <= 120:
            str_counts[val] += 1
        elif isinstance(val, list):
            for x in val[1:]:
                collect_strings(x)

    ref_to_id = {}
    next_id = 0

    def walk(item: ET.Element):
        nonlocal next_id
        cls = item.attrib["class"]
        props_el = item.find("Properties")
        name = ""
        if props_el is not None:
            for p in props_el:
                if p.attrib.get("name") == "Name":
                    name = p.text or ""
                    break

        my_id = next_id
        next_id += 1
        ref = item.attrib.get("referent")
        if ref:
            ref_to_id[ref] = my_id

        str_counts[cls] += 1
        props = []
        if props_el is not None:
            for p in props_el:
                pname, pval = parse_prop(p)
                if pname is None:
                    continue
                if pname == "Source" and cls in ("Script", "LocalScript", "ModuleScript"):
                    scan_luau_security(f"{os.path.basename(rbxmx_path)}::{name}", str(pval), errors)
                if is_default(cls, pname, pval):
                    continue
                str_counts[pname] += 1
                collect_strings(pval)
                props.append((pname, pval))

        children = [walk(ch) for ch in item.findall("Item")]
        return {"id": my_id, "c": cls, "n": name, "p": props, "ch": children}

    parsed_tree = walk(top)
    pool = [s for s, cnt in str_counts.most_common() if cnt >= 2]
    pool_idx = {s: i + 1 for i, s in enumerate(pool)}

    def intern_str(s: str):
        return pool_idx[s] if s in pool_idx else s

    def encode_val(v):
        if isinstance(v, str):
            return ["@", pool_idx[v]] if v in pool_idx else v
        if isinstance(v, list):
            tag = v[0]
            if tag == "ref":
                rid = ref_to_id.get(v[1])
                return ["ref", rid] if rid is not None else None
            if tag == "fn":
                return ["fn", intern_str(v[1]), v[2], v[3]]
            if tag == "e":
                return ["e", intern_str(v[1]), v[2]]
            return v
        return v

    def encode_node(node):
        p_flat = []
        for k, v in node["p"]:
            ev = encode_val(v)
            if ev is None:
                continue
            p_flat.append(intern_str(k))
            p_flat.append(ev)
        ch_enc = [encode_node(c) for c in node["ch"]]
        arr = [intern_str(node["c"]), node["n"]]
        if p_flat or ch_enc:
            arr.append(p_flat)
        if ch_enc:
            arr.append(ch_enc)
        return arr

    payload = {"v": 1, "app": app_id, "s": pool, "r": encode_node(parsed_tree)}
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


def process_apps(build_mode: bool) -> int:
    if not os.path.isdir(APPS_DIR):
        print(f"ERROR: Missing {APPS_DIR}")
        return 1

    errors = []
    registry_entries = []

    for folder_name in sorted(os.listdir(APPS_DIR)):
        app_dir = os.path.join(APPS_DIR, folder_name)
        if not os.path.isdir(app_dir) or folder_name.startswith("."):
            continue

        manifest_path = os.path.join(app_dir, "app.json")
        if not os.path.isfile(manifest_path):
            errors.append(f"apps/{folder_name}: missing app.json")
            continue

        try:
            with open(manifest_path, "r", encoding="utf-8") as f:
                m = json.load(f)
        except Exception as exc:
            errors.append(f"apps/{folder_name}/app.json: invalid JSON ({exc})")
            continue

        app_id = str(m.get("id", "")).strip()
        if app_id != folder_name or not ID_RE.match(app_id):
            errors.append(f"apps/{folder_name}/app.json: 'id' must match folder name and pattern {ID_RE.pattern}")
        for req_field in ("name", "author", "version", "description"):
            if not isinstance(m.get(req_field), str) or not m[req_field].strip():
                errors.append(f"apps/{folder_name}/app.json: missing required string '{req_field}'")

        ver = str(m.get("version", "")).strip()
        if not SEMVER_RE.match(ver):
            errors.append(f"apps/{folder_name}/app.json: invalid version '{ver}' (use e.g. 1.0.0)")

        min_build = m.get("minBuild")
        if not isinstance(min_build, (int, float)) or min_build <= 0:
            errors.append(f"apps/{folder_name}/app.json: 'minBuild' must be a positive number (e.g. 520)")

        icon = str(m.get("icon", "rbxassetid://97261141732706")).strip()
        if not ASSET_RE.match(icon):
            errors.append(f"apps/{folder_name}/app.json: 'icon' must be a valid rbxassetid://<digits>")

        logo = str(m.get("logo", "")).strip()
        if logo and not ASSET_RE.match(logo):
            errors.append(f"apps/{folder_name}/app.json: 'logo' must be a valid rbxassetid://<digits>")

        category = str(m.get("category", "Utility")).strip()
        if category not in ALLOWED_CATEGORIES:
            errors.append(f"apps/{folder_name}/app.json: invalid category '{category}' (allowed: {sorted(ALLOWED_CATEGORIES)})")

        # Detect .rbxmx bundle OR Luau script files
        rbxmx_files = [fn for fn in sorted(os.listdir(app_dir)) if fn.lower().endswith(".rbxmx")]
        fmt = m.get("format") or ("bundle" if rbxmx_files else "luau")
        entry = {
            "id": app_id,
            "name": m.get("name", "").strip(),
            "author": m.get("author", "").strip(),
            "version": ver,
            "minBuild": min_build,
            "category": category,
            "description": m.get("description", "").strip(),
            "changelog": str(m.get("changelog", "")).strip(),
            "icon": icon,
            "format": fmt,
            "verified": True,
        }
        if logo:
            entry["logo"] = logo
        if isinstance(m.get("authorId"), int) and m["authorId"] > 0:
            entry["authorId"] = m["authorId"]
        if m.get("featured") is True:
            entry["featured"] = True
        if m.get("isNew") is True or m.get("new") is True:
            entry["isNew"] = True

        if fmt == "bundle":
            if len(rbxmx_files) == 0 and not os.path.isfile(os.path.join(app_dir, "bundle.json")):
                errors.append(f"apps/{folder_name}: format='bundle' requires a .rbxmx (or bundle.json) file")
            elif rbxmx_files:
                rbxmx_path = os.path.join(app_dir, rbxmx_files[0])
                try:
                    bundle_json = convert_rbxmx_to_json(rbxmx_path, app_id, errors)
                    if build_mode:
                        out_bundle = os.path.join(app_dir, "bundle.json")
                        with open(out_bundle, "w", encoding="utf-8") as bf:
                            bf.write(bundle_json)
                        print(f"Converted apps/{folder_name}/{rbxmx_files[0]} -> bundle.json ({len(bundle_json):,} bytes)")
                    entry["bundle"] = f"apps/{folder_name}/bundle.json"
                    entry["sha256"] = hashlib.sha256(bundle_json.encode("utf-8")).hexdigest()[:16]
                except Exception as exc:
                    errors.append(f"apps/{folder_name}/{rbxmx_files[0]}: failed to convert ({exc})")
            else:
                entry["bundle"] = f"apps/{folder_name}/bundle.json"
        else:
            files_cfg = m.get("files") if isinstance(m.get("files"), dict) else {}
            if not files_cfg:
                # Auto-discover standard filenames if omitted
                for key, fname in (("server", "server.luau"), ("client", "client.luau"), ("publicClient", "public_client.luau"), ("shared", "shared.luau")):
                    if os.path.isfile(os.path.join(app_dir, fname)):
                        files_cfg[key] = fname
            if not files_cfg:
                errors.append(f"apps/{folder_name}: format='luau' requires at least one of server.luau / client.luau / public_client.luau / shared.luau")
            resolved = {}
            for key, rel in files_cfg.items():
                if key not in ("server", "client", "publicClient", "shared"):
                    errors.append(f"apps/{folder_name}: unsupported file key '{key}'")
                    continue
                fp = os.path.join(app_dir, rel)
                if not os.path.isfile(fp):
                    errors.append(f"apps/{folder_name}: declared file '{rel}' not found")
                    continue
                with open(fp, "r", encoding="utf-8") as sf:
                    code = sf.read()
                scan_luau_security(f"apps/{folder_name}/{rel}", code, errors)
                resolved[key] = f"apps/{folder_name}/{rel}"
            entry["files"] = resolved

        registry_entries.append(entry)
        print(f"Validated app '{app_id}' v{ver} (minBuild {min_build}, format={fmt})")

    if errors:
        print("\nVALIDATION FAILED:")
        for e in errors:
            print("  -", e)
        return 1

    if build_mode:
        registry = {
            "schema": 1,
            "repo": REPO_SLUG,
            "updatedAt": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "apps": registry_entries,
        }
        with open(REGISTRY_PATH, "w", encoding="utf-8") as rf:
            json.dump(registry, rf, ensure_ascii=False, indent=2)
            rf.write("\n")
        print(f"\nGenerated {REGISTRY_PATH} with {len(registry_entries)} app(s).")
    else:
        print(f"\nCheck PASSED for {len(registry_entries)} app(s).")
    return 0


def main():
    parser = argparse.ArgumentParser(description="Exe 5s Apps registry builder & PR validator")
    parser.add_argument("--check", action="store_true", help="Validate manifests, scan security, dry-run .rbxmx conversion")
    parser.add_argument("--build", action="store_true", help="Convert .rbxmx -> bundle.json and regenerate registry.json")
    args = parser.parse_args()
    if not args.check and not args.build:
        args.check = True
    sys.exit(process_apps(build_mode=args.build))


if __name__ == "__main__":
    main()

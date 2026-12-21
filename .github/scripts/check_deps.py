#!/usr/bin/env python3
"""Zero-token external dependency updater for gnadgnaoh/Magic_V2Ray.

Checks latest STABLE versions only (strict X.Y or X.Y.Z; ignores alpha/beta/rc/dev/mN/preview):
- androidx.webkit:webkit (Google Maven)
- org.lsposed.hiddenapibypass:hiddenapibypass (Maven Central)
- dev.rikka.shizuku:api & provider (Maven Central, kept in lockstep)
- com.github.topjohnwu.libsu:core (GitHub Releases)
- com.github.MuntashirAkon:libadb-android (GitHub Releases)
- Gradle wrapper (services.gradle.org/versions/current)

Updates app/build.gradle and gradle/wrapper/gradle-wrapper.properties in place (LF line endings)
unless --dry-run is passed. Prints a concise comma-separated summary of bumped dependencies
to stdout (empty if everything is already up to date).
"""

import json
import re
import sys
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path.cwd().resolve()
BUILD_GRADLE = ROOT / "app" / "build.gradle"
GRADLE_PROPS = ROOT / "gradle" / "wrapper" / "gradle-wrapper.properties"
HTTP_TIMEOUT = 15
STABLE_RE = re.compile(r"^\d+\.\d+(?:\.\d+)?$")


def parse_ver(v):
    return tuple(int(p) for p in v.split("."))


def fetch_text(url):
    headers = {"User-Agent": "magic-v2ray-dep-sync"}
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT) as r:
        return r.read().decode("utf-8", errors="replace")


def latest_maven_stable(metadata_url):
    try:
        xml_txt = fetch_text(metadata_url)
        root = ET.fromstring(xml_txt)
        versions = [
            el.text.strip()
            for el in root.findall("./versioning/versions/version")
            if el.text and STABLE_RE.match(el.text.strip())
        ]
        if not versions:
            return None
        return max(versions, key=parse_ver)
    except Exception:
        return None


def has_maven_version(metadata_url, ver):
    try:
        xml_txt = fetch_text(metadata_url)
        root = ET.fromstring(xml_txt)
        return any(el.text and el.text.strip() == ver for el in root.findall("./versioning/versions/version"))
    except Exception:
        return False


def latest_github_stable(repo):
    try:
        data = json.loads(fetch_text(f"https://api.github.com/repos/{repo}/releases/latest"))
        if data.get("prerelease") or data.get("draft"):
            return None
        tag = (data.get("tag_name") or "").strip().lstrip("vV")
        return tag if STABLE_RE.match(tag) else None
    except Exception:
        return None


def latest_gradle_stable():
    try:
        data = json.loads(fetch_text("https://services.gradle.org/versions/current"))
        ver = (data.get("version") or "").strip()
        if data.get("snapshot") or data.get("milestoneFor") or data.get("rcFor"):
            return None
        return ver if STABLE_RE.match(ver) else None
    except Exception:
        return None


def bump_gradle_dep(text, group_artifact, new_ver):
    pat = re.compile(rf"({re.escape(group_artifact)}:)(\d+\.\d+(?:\.\d+)?)")
    m = pat.search(text)
    if not m:
        return text, None
    cur_ver = m.group(2)
    if parse_ver(new_ver) <= parse_ver(cur_ver):
        return text, None
    updated = pat.sub(lambda mm: mm.group(1) + new_ver, text)
    return updated, f"{group_artifact.split(':')[-1]} {cur_ver}->{new_ver}"


def main():
    dry_run = "--dry-run" in sys.argv[1:]
    bumps = []

    if BUILD_GRADLE.is_file():
        orig = BUILD_GRADLE.read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
        txt = orig

        checks = [
            ("androidx.webkit:webkit", lambda: latest_maven_stable(
                "https://dl.google.com/dl/android/maven2/androidx/webkit/webkit/maven-metadata.xml"
            )),
            ("org.lsposed.hiddenapibypass:hiddenapibypass", lambda: latest_maven_stable(
                "https://repo1.maven.org/maven2/org/lsposed/hiddenapibypass/hiddenapibypass/maven-metadata.xml"
            )),
            ("com.github.topjohnwu.libsu:core", lambda: latest_github_stable("topjohnwu/libsu")),
            ("com.github.MuntashirAkon:libadb-android", lambda: latest_github_stable("MuntashirAkon/libadb-android")),
        ]
        for ga, getter in checks:
            nv = getter()
            if nv:
                txt, msg = bump_gradle_dep(txt, ga, nv)
                if msg:
                    bumps.append(msg)

        # Shizuku api & provider must stay on the same version
        shiz_api_meta = "https://repo1.maven.org/maven2/dev/rikka/shizuku/api/maven-metadata.xml"
        shiz_prov_meta = "https://repo1.maven.org/maven2/dev/rikka/shizuku/provider/maven-metadata.xml"
        shiz_ver = latest_maven_stable(shiz_api_meta)
        if shiz_ver and has_maven_version(shiz_prov_meta, shiz_ver):
            m_cur = re.search(r"dev\.rikka\.shizuku:api:(\d+\.\d+(?:\.\d+)?)", txt)
            if m_cur and parse_ver(shiz_ver) > parse_ver(m_cur.group(1)):
                cur_s = m_cur.group(1)
                txt = re.sub(
                    r"(dev\.rikka\.shizuku:(?:api|provider):)\d+\.\d+(?:\.\d+)?",
                    lambda mm: mm.group(1) + shiz_ver,
                    txt,
                )
                bumps.append(f"shizuku {cur_s}->{shiz_ver}")

        if not dry_run and txt != orig:
            with open(BUILD_GRADLE, "w", encoding="utf-8", newline="\n") as f:
                f.write(txt)

    if GRADLE_PROPS.is_file():
        orig_g = GRADLE_PROPS.read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
        nv_g = latest_gradle_stable()
        if nv_g:
            m_g = re.search(r"(gradle-)(\d+\.\d+(?:\.\d+)?)(-bin\.zip)", orig_g)
            if m_g and parse_ver(nv_g) > parse_ver(m_g.group(2)):
                cur_g = m_g.group(2)
                new_g = orig_g[: m_g.start(2)] + nv_g + orig_g[m_g.end(2) :]
                if not dry_run:
                    with open(GRADLE_PROPS, "w", encoding="utf-8", newline="\n") as f:
                        f.write(new_g)
                bumps.append(f"gradle {cur_g}->{nv_g}")

    if bumps:
        print(", ".join(bumps))
    return 0


if __name__ == "__main__":
    sys.exit(main())

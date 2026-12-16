#!/usr/bin/env python3
"""
Build-time Kali Rolling host-interacting tool taxonomy auditor.

Queries `docker.io/kalilinux/kali-rolling` (via Podman) for packages in Kali's
host-interacting offensive metapackages (excluding passive OSINT, forensics,
offline RE/cracking, and reporting tools) and cross-references them against
`opsec/internal/kb/taxonomy.go` + `builtin.go` to surface coverage gaps.
"""
import json
import os
import re
import subprocess
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
KB_DIR = os.path.normpath(os.path.join(SCRIPT_DIR, "..", "internal", "kb"))

# Host-interacting Kali metapackages (explicitly excluding forensics, RE, reporting, social/hardware-only)
HOST_METAPACKAGES = [
    "kali-tools-top10",
    "kali-tools-information-gathering",
    "kali-tools-vulnerability",
    "kali-tools-web",
    "kali-tools-database",
    "kali-tools-passwords",
    "kali-tools-exploitation",
    "kali-tools-post-exploitation",
    "kali-tools-sniffing-spoofing",
    "kali-tools-802-11",
    "kali-tools-bluetooth",
    "kali-tools-voip",
    "kali-tools-fuzzing",
]

# Non-host-interacting packages (offline crackers, wordlists, passive OSINT, local privesc,
# runtimes/libs, web servers, GUI wrappers, exploit-db local archives) intentionally excluded.
NON_HOST_EXCLUDES = {
    "afl++", "apache2", "blue-hydra", "bluelog", "cewl", "chntpw", "cmospwd",
    "crackle", "creddump7", "crunch", "darkstat", "default-mysql-server", "dmitry",
    "driftnet", "exe2hexbat", "exploitdb", "fcrackzip", "gpp-decrypt", "gvm",
    "hash-identifier", "hashcat", "hashcat-utils", "hashid", "hydra-gtk", "iw",
    "john", "johnny", "kali-tools-gpu", "libfindrtp", "lynis", "maltego",
    "maskprocessor", "mdbtools", "metagoofil", "msfpc", "netmask", "ophcrack",
    "ophcrack-cli", "owasp-mantra-ff", "pack", "pack2", "pdfcrack", "peass",
    "php", "php-mysql", "pipal", "rainbowcrack", "rarcrack", "rcracki-mt",
    "recon-ng", "rsmangler", "rtpinsertsound", "rtpmixsound", "samdump2",
    "seclists", "shellnoob", "shellter", "sqlitebrowser", "statsprocessor",
    "theharvester", "truecrack", "twofi", "ubertooth", "unix-privesc-check",
    "urlcrazy", "veil", "wordlists", "zenmap",
}

# Kali apt package name -> canonical binary name(s) in taxonomy.go / builtin.go
PKG_ALIAS_MAP = {
    "metasploit-framework": "msfconsole",
    "impacket-scripts": "impacket-psexec",
    "httpx-toolkit": "httpx-toolkit",
    "certipy-ad": "certipy",
    "ettercap-graphical": "ettercap",
    "freerdp-x11": "xfreerdp",
    "freerdp3-x11": "xfreerdp3",
    "set": "setoolkit",
    "webshells": "weevely",
    "iputils-arping": "arping",
    "ncat": "ncat",
    "netcat-traditional": "nc",
    "python3-lsassy": "lsassy",
    "python3-dploot": "dploot",
    "python3-ldapdomaindump": "ldapdomaindump",
    "bluez": "hcitool",
}


def load_covered_tools():
    covered = set()
    prefixes = set()
    for fname in ("taxonomy.go", "builtin.go"):
        path = os.path.join(KB_DIR, fname)
        with open(path, "r", encoding="utf-8") as f:
            text = f.read()
        # Extract quoted strings inside Tools: []string{...}, Prefixes: []string{...}, Tool: "...", Aliases: []string{...}
        for m in re.finditer(r'Tools:\s*\[\]string\{([^}]*)\}', text, re.S):
            for s in re.findall(r'"([^"]+)"', m.group(1)):
                covered.add(s.lower())
        for m in re.finditer(r'(?:Tool)?Prefixes:\s*\[\]string\{([^}]*)\}', text, re.S):
            for s in re.findall(r'"([^"]+)"', m.group(1)):
                prefixes.add(s.lower())
        for m in re.finditer(r'Tool:\s*"([^"]+)"', text):
            covered.add(m.group(1).lower())
        for m in re.finditer(r'Aliases:\s*\[\]string\{([^}]*)\}', text, re.S):
            for s in re.findall(r'"([^"]+)"', m.group(1)):
                covered.add(s.lower())
    # Also include common OS network bins already covered in compiled KB (ncat, nc, socat, ssh, curl)
    covered.update({"ncat", "nc", "socat"})
    return covered, prefixes


def query_kali_metapackages(image="docker.io/kalilinux/kali-rolling"):
    metas = " ".join(HOST_METAPACKAGES)
    script = f"""
    apt-get update -qq >/dev/null 2>&1
    for m in {metas}; do
      apt-cache depends --no-breaks --no-replaces --no-enhances "$m" 2>/dev/null \
        | grep -E "Depends:|Recommends:" | awk '{{print $2}}'
    done | sort -u
    """
    proc = subprocess.run(
        ["podman", "run", "--rm", image, "bash", "-c", script],
        capture_output=True,
        text=True,
        check=True,
    )
    return sorted({line.strip() for line in proc.stdout.splitlines() if line.strip() and not line.startswith("<")})


def main():
    covered, prefixes = load_covered_tools()
    pkgs = query_kali_metapackages()

    relevant = [p for p in pkgs if p not in NON_HOST_EXCLUDES]
    matched = []
    missing = []
    for p in relevant:
        canon = PKG_ALIAS_MAP.get(p, p).lower()
        if canon in covered or p.lower() in covered or any(canon.startswith(pref) for pref in prefixes):
            matched.append(p)
        else:
            missing.append(p)

    report = {
        "taxonomy_tool_count": len(covered),
        "taxonomy_prefixes": sorted(prefixes),
        "kali_meta_total_packages": len(pkgs),
        "kali_host_interacting_packages": len(relevant),
        "covered_count": len(matched),
        "coverage_pct": round(100.0 * len(matched) / max(1, len(relevant)), 1),
        "missing": missing,
    }
    print(json.dumps(report, indent=2))
    return 0 if not missing else 1


if __name__ == "__main__":
    sys.exit(main())

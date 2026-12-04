"""External recon tool registry and execution.

Tools are user-installed binaries (subfinder, theHarvester). ReconBubble never
downloads or installs them automatically -- the UI only shows install hints.
Execution is locked down: fixed argv templates, strict target validation,
no shell, process-group kill on timeout.
"""
from __future__ import annotations

import hashlib
import http.client
import ipaddress
import os
import random
import re
import shutil
import signal
import socket
import ssl
import stat
import subprocess
import tempfile
import threading
import time
import urllib.request
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

import yaml

from . import netproxy

# Strict target validation: lowercase FQDN, labels start alphanumeric,
# never begins with "-" so the target can't be parsed as an option.
TARGET_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)

# Lenient FQDN extraction for tool stdout (theHarvester mixes prose in output).
FQDN_RE = re.compile(
    r"(?i)\b([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)\b"
)

VERSION_RE = re.compile(r"(\d+\.\d+(?:\.\d+){0,2})")

RAW_CAP = 20000

# Default TLS ports probed by cero (HTTPS, alt-HTTPS, and TLS mail ports).
# Note: port 80 is non-TLS, so it will not yield certificates.
_CERO_DEFAULT_PORTS = "443,8443,465,587,993,995"


@dataclass(frozen=True)
class ToolSpec:
    name: str  # stable API/UI key
    label: str
    argv: list  # template parts; {bin} and {target} are substituted
    timeout: int
    network_note: str
    install_commands: dict  # method -> shell command hint
    repo_url: str = ""  # upstream project link, shown on the /tools page
    bin_names: tuple = ()  # binary names to locate, in priority order
    builtin: bool = False  # True = implemented in-process (no external binary)
    input_mode: str = "target"  # "target" (argv {target}) or "hosts_ports" (stdin host list + ports)
    wordlist_default: str = ""  # default wordlist for {wordlist} argv slot; UI shows an editable pre-filled box
    category: str = "subdomain"  # UI grouping on the /tools page ("subdomain" | "smb" | "osint")


def _bin_hint(bin_dir: str) -> str:
    return (
        f"or place the binary in the workspace bin directory: {bin_dir} "
        "(ReconBubble checks there first)"
    )


def build_tools(bin_dir: str | Path) -> dict:
    bin_dir = str(bin_dir)
    return {
        "subfinder": ToolSpec(
            name="subfinder",
            label="subfinder",
            argv=["{bin}", "-d", "{target}", "-silent"],
            timeout=300,
            bin_names=("subfinder",),
            repo_url="https://github.com/projectdiscovery/subfinder",
            network_note=(
                "Passive: queries the projectdiscovery cloud API for "
                "subdomains. The target domain is sent to projectdiscovery.io."
            ),
            install_commands={
                "brew": "brew install subfinder",
                "go": "go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest",
                "manual": (
                    "Download a release binary from "
                    "https://github.com/projectdiscovery/subfinder/releases "
                    + _bin_hint(bin_dir)
                ),
            },
        ),
        "theharvester": ToolSpec(
            name="theharvester",
            label="theHarvester",
            argv=["{bin}", "-d", "{target}", "-b", "all"],
            timeout=300,
            # "theHarvester" is the real binary (Kali apt, pip); lowercase
            # "theharvester" is the Homebrew name, but on Kali it is a
            # deprecated no-op wrapper, so try the canonical name first.
            bin_names=("theHarvester", "theharvester"),
            repo_url="https://github.com/laramies/theHarvester",
            network_note=(
                "Passive: queries public search engines (Google, Bing, "
                "DuckDuckGo, ...), certificates, and DNS for subdomains."
            ),
            install_commands={
                "brew": "brew install theharvester",
                "apt": "sudo apt install theharvester",
                "manual": (
                    "Download a release binary from "
                    "https://github.com/laramies/theharvester/releases "
                    + _bin_hint(bin_dir)
                ),
            },
        ),
        "web_sources": ToolSpec(
            name="web_sources",
            label="Web Sources",
            argv=[],
            timeout=120,
            bin_names=(),
            builtin=True,
            install_commands={},
            network_note=(
                "Passive: queries crt.sh, crt.name, and urlscan.io for "
                "certificate records and public scan data revealing "
                "subdomains. No API key required; the target domain is sent "
                "to these public sites."
            ),
        ),
        "cero": ToolSpec(
            name="cero",
            label="Cero",
            argv=["{bin}", "-d", "-c", "1000", "-p", _CERO_DEFAULT_PORTS],
            timeout=300,
            bin_names=("cero",),
            repo_url="https://github.com/glebarez/cero",
            builtin=False,
            input_mode="hosts_ports",
            network_note=(
                "Active: connects to each selected host over TLS and scrapes "
                "the SAN domain names from its certificate. The selected "
                "hostnames/IPs/CIDRs are probed directly (no API key). "
                f"Default ports: {_CERO_DEFAULT_PORTS}."
            ),
            install_commands={
                "go": "go install github.com/glebarez/cero@latest",
                "manual": (
                    "Build from https://github.com/glebarez/cero and place the "
                    "binary in PATH " + _bin_hint(bin_dir)
                ),
            },
        ),
        "gau": ToolSpec(
            name="gau",
            label="GAU (Get All URLs)",
            argv=["{bin}", "--subs", "{target}"],
            timeout=300,
            bin_names=("gau",),
            repo_url="https://github.com/lc/gau",
            network_note=(
                "Passive: queries the Wayback Machine, Common Crawl and "
                "AlienVault OTX for known URLs of the target and its "
                "subdomains; subdomains are extracted from URL hostnames. "
                "The target domain is sent to these public services."
            ),
            install_commands={
                "brew": "brew install gau",
                "go": "go install github.com/lc/gau/v2/cmd/gau@latest",
                "manual": (
                    "Download a release binary from "
                    "https://github.com/lc/gau/releases "
                    + _bin_hint(bin_dir)
                ),
            },
        ),
        "assetfinder": ToolSpec(
            name="assetfinder",
            label="assetfinder",
            argv=["{bin}", "--subs-only", "{target}"],
            timeout=300,
            bin_names=("assetfinder",),
            repo_url="https://github.com/tomnomnom/assetfinder",
            network_note=(
                "Passive: queries certificate transparency (crt.sh, "
                "certspotter) and other public subdomain sources; the "
                "target domain is sent to these public services."
            ),
            install_commands={
                "go": "go install github.com/tomnomnom/assetfinder@latest",
                "manual": (
                    "Download a release binary from "
                    "https://github.com/tomnomnom/assetfinder/releases "
                    + _bin_hint(bin_dir)
                ),
            },
        ),
        "gobuster": ToolSpec(
            name="gobuster",
            label="gobuster (DNS)",
            argv=[
                "{bin}", "dns", "--domain", "{target}",
                "-w", "{wordlist}", "-t", "50", "-q", "--timeout", "5s",
            ],
            timeout=600,
            bin_names=("gobuster",),
            repo_url="https://github.com/OJ/gobuster",
            wordlist_default=(
                "https://raw.githubusercontent.com/Kahvi-0/SubEnoom/main/sublist.txt"
            ),
            network_note=(
                "Active: brute-forces DNS records (A/AAAA) for the target "
                "using a wordlist. The wordlist may be a local file path or "
                "an HTTP(S) URL that ReconBubble downloads to a temp file "
                "before running; the default is the SubEnoom subdomain list. "
                "The target domain is resolved by your DNS provider."
            ),
            install_commands={
                "brew": "brew install gobuster",
                "apt": "sudo apt install gobuster",
                "go": "go install github.com/OJ/gobuster/v3/cmd/gobuster@latest",
                "manual": (
                    "Download a release binary from "
                    "https://github.com/OJ/gobuster/releases "
                    + _bin_hint(bin_dir)
                ),
            },
        ),
        "gobuster_vhost": ToolSpec(
            name="gobuster_vhost",
            label="gobuster (VHost)",
            # No argv template: vhost runs are built per-socket in
            # run_vhost_socket (one gobuster invocation per ip:port).
            argv=[],
            timeout=600,
            bin_names=("gobuster",),
            repo_url="https://github.com/OJ/gobuster",
            input_mode="sockets",
            wordlist_default=(
                "https://raw.githubusercontent.com/Kahvi-0/SubEnoom/main/sublist.txt"
            ),
            network_note=(
                "Active: brute-forces virtual hostnames against selected "
                "ip:port sockets from your scan results (useful for services "
                "without public DNS). By default it replays every subdomain "
                "you have already discovered in the database against each "
                "socket; you can swap in a custom wordlist (file path or "
                "URL) instead. The socket list defaults to open TCP services "
                "on common HTTP ports. Each socket gets a baseline signature "
                "(random Host probes); gobuster candidates matching it are "
                "dropped, and every remaining hit is verified against a "
                "random-Host response before import."
            ),
            install_commands={
                "brew": "brew install gobuster",
                "apt": "sudo apt install gobuster",
                "go": "go install github.com/OJ/gobuster/v3/cmd/gobuster@latest",
                "manual": (
                    "Download a release binary from "
                    "https://github.com/OJ/gobuster/releases "
                    + _bin_hint(bin_dir)
                ),
            },
        ),
        "waybackurls": ToolSpec(
            name="waybackurls",
            label="waybackurls",
            # Subdomains are included by default; the only flag is -no-subs.
            argv=["{bin}", "{target}"],
            timeout=300,
            bin_names=("waybackurls",),
            repo_url="https://github.com/tomnomnom/waybackurls",
            network_note=(
                "Passive: queries the Wayback Machine CDX API for all "
                "archived URLs of the target and its subdomains; subdomains "
                "are extracted from URL hostnames. The target domain is "
                "sent to web.archive.org."
            ),
            install_commands={
                "brew": "brew install waybackurls",
                "go": "go install github.com/tomnomnom/waybackurls@latest",
                "manual": (
                    "Download a release binary from "
                    "https://github.com/tomnomnom/waybackurls/releases "
                    + _bin_hint(bin_dir)
                ),
            },
        ),
        "dnsx_reverse": ToolSpec(
            name="dnsx_reverse",
            label="dnsx (Reverse DNS)",
            # No argv template: the run is built per-job in run_rev_dns
            # (one dnsx -ptr call over all selected IPs via stdin).
            argv=[],
            timeout=300,
            bin_names=("dnsx",),
            repo_url="https://github.com/projectdiscovery/dnsx",
            input_mode="ips",
            network_note=(
                "Active: queries PTR (reverse DNS) records for each selected "
                "IP with `dnsx -ptr` against a set of public resolvers "
                "(built-in: Cloudflare, Google, Quad9, OpenDNS, AdGuard, "
                "Hetzner; override with your own comma-separated list). "
                "Found FQDNs are imported as discovered subdomains; IPs "
                "without a PTR record yield nothing."
            ),
            install_commands={
                "brew": "brew install dnsx",
                "go": "go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest",
                "manual": (
                    "Download a release binary from "
                    "https://github.com/projectdiscovery/dnsx/releases "
                    + _bin_hint(bin_dir)
                ),
            },
        ),
        "libreoffice": ToolSpec(
            name="libreoffice",
            label="LibreOffice",
            argv=[],
            timeout=300,
            category="smb",
            bin_names=("soffice", "libreoffice"),
            network_note=(
                "Not a scanning tool — LibreOffice is used by the SMB file "
                "preview to convert Office documents (.doc, .docx, ...) to "
                "PDF in the background. Native PDFs preview fine without it. "
                "No network access."
            ),
            install_commands={
                "apt": "sudo apt install libreoffice-writer",
                "brew": "brew install --cask libreoffice",
                "flatpak": "flatpak install flathub org.libreoffice.LibreOffice",
            },
        ),
        "prowler": ToolSpec(
            name="prowler",
            label="Prowler",
            # No argv template: the run is built per-job in run_prowler
            # (`prowler full <target> -o <tmpdir>` plus optional flags).
            argv=[],
            timeout=3600,
            category="osint",
            bin_names=("prowler",),
            repo_url="https://github.com/waffl3ss/Prowler",
            network_note=(
                "Active: full multi-phase OSINT sweep -- DNS/CT-log discovery, "
                "zone transfer and SMTP enumeration, a browser-driven web scan "
                "(Chromium via go-rod) collecting web app URLs and cloud "
                "keywords, and document metadata extraction. Results are "
                "auto-ingested: domains, zone transfers, SMTP, web URLs, "
                "document names/software, and usernames. The scan phase "
                "requires a Chrome/Chromium binary discoverable on this host."
            ),
            install_commands={
                "go": (
                    "git clone https://github.com/waffl3ss/Prowler && cd Prowler "
                    "&& go build -o prowler ." + _bin_hint(bin_dir)
                ),
            },
        ),
        "bbot": ToolSpec(
            name="bbot",
            label="BBOT",
            # No argv template: the run is built per-job in run_bbot
            # (`bbot -t <targets> -o <tmpdir> [-p preset] [-m modules] -y`).
            argv=[],
            timeout=3600,
            category="osint",
            bin_names=("bbot",),
            repo_url="https://github.com/blacklanternsecurity/bbot",
            network_note=(
                "Active: broad OSINT sweep -- subdomain/DNS enumeration, "
                "cloud assets, web URLs, emails, users, technologies, DNS "
                "records and web screenshots. Results are auto-ingested into "
                "subdomains, hosts, services, URLs, emails, users, cloud "
                "items/buckets, findings, technologies, repositories, IP "
                "ranges and screenshots. Accepts multiple targets (1-20) "
                "per run; a preset or explicit module list is optional."
            ),
            install_commands={
                "pipx": "pipx install bbot",
                "pip": "pip install bbot",
            },
        ),
        "tls_certs": ToolSpec(
            name="tls_certs",
            label="TLS Certificates",
            argv=[],
            timeout=600,
            bin_names=(),
            builtin=True,
            input_mode="hosts_ports",
            install_commands={},
            network_note=(
                "Active: connects to each selected host over TLS and records "
                "the presented certificate (subject, issuer, serial, SANs, "
                "validity window, SHA-256 fingerprint). Certificates are "
                "stored in the TLS Certificates page; no API key required."
            ),
        ),
    }


def _extra_bin_dirs() -> list[Path]:
    """Common user-install locations for binaries (e.g. `go install`).

    Probed only after the workspace bin dir and PATH, so these locations
    never shadow a binary found in either of those scopes.
    """
    seen: set[Path] = set()
    dirs: list[Path] = []
    home = Path.home()
    gopath = os.environ.get("GOPATH", "").strip()
    candidates = (
        home / "go" / "bin",
        Path(gopath).expanduser() / "bin" if gopath else None,
        home / "bin",
    )
    for d in candidates:
        if d is None:
            continue
        try:
            d = d.expanduser().resolve()
        except OSError:
            continue
        if d in seen:
            continue
        seen.add(d)
        if d.is_dir():
            dirs.append(d)
    return dirs


def find_tool(name: str, spec: ToolSpec, bin_dir: Path | None = None) -> Path | None:
    """Locate the tool binary: workspace bin dir first, then PATH, then
    common user-install locations (e.g. `go install` into ~/go/bin).

    Tries every known binary name (spec.bin_names, in priority order) in each
    scope, so a user-provided binary in bin_dir always wins over system PATH.
    """
    names = spec.bin_names or (spec.name,)
    if bin_dir:
        for n in names:
            candidate = bin_dir / n
            if candidate.is_file() and os.access(candidate, os.X_OK):
                return candidate
    for n in names:
        found = shutil.which(n)
        if found:
            return Path(found)
    for d in _extra_bin_dirs():
        for n in names:
            candidate = d / n
            if candidate.is_file() and os.access(candidate, os.X_OK):
                return candidate
    return None


_version_cache: dict = {}


def tool_version(path: Path) -> str:
    """Best-effort version string, cached per binary path + mtime."""
    try:
        mtime = path.stat().st_mtime
    except OSError:
        return ""
    key = str(path)
    cached = _version_cache.get(key)
    if cached and cached[0] == mtime:
        return cached[1]
    version = ""
    for flag in ("-version", "--version"):
        try:
            r = subprocess.run(
                [str(path), flag],
                capture_output=True,
                text=True,
                timeout=10,
                start_new_session=True,
            )
        except Exception:
            continue
        out = (r.stdout or "") + (r.stderr or "")
        m = VERSION_RE.search(out)
        if m:
            version = m.group(1)
            break
    _version_cache[key] = (mtime, version)
    return version


def validate_target(target: str) -> str:
    t = (target or "").strip().lower().strip(".")
    if not t:
        raise ValueError("target is required")
    if len(t) > 253:
        raise ValueError("target too long (max 253 chars)")
    if not TARGET_RE.match(t):
        raise ValueError("invalid target: expected a domain like example.com")
    return t


def validate_wordlist(value: str) -> str:
    """Validate a wordlist reference: an http(s) URL or an existing local file.

    The value becomes a single argv element (no shell), so the checks here
    are for typos and missing files. URL wordlists are downloaded to a temp
    file by _materialize_wordlist before the tool runs (gobuster only reads
    local files).
    """
    v = (value or "").strip()
    if not v:
        raise ValueError("wordlist is required: enter a URL or a local file path")
    if len(v) > 2048:
        raise ValueError("wordlist reference too long (max 2048 chars)")
    if re.search(r"[\s;&|`$<>()]", v):
        raise ValueError("wordlist may not contain whitespace or shell metacharacters")
    if v.lower().startswith(("http://", "https://")):
        return v
    p = Path(v).expanduser()
    if not p.is_file():
        raise ValueError(f"wordlist file not found: {p}")
    return str(p)


# URL wordlists: the tool binaries read local files only, so HTTP(S)
# wordlists are downloaded to a temp file first. Downloads are cached per
# URL for a short TTL so a multi-target job fetches the list once.
_WORDLIST_MAX_BYTES = 20 * 1024 * 1024
_WORDLIST_URL_TTL = 3600.0
_WORDLIST_CACHE: dict[str, tuple[str, float]] = {}
_WORDLIST_CACHE_LOCK = threading.Lock()


def _materialize_wordlist(url: str) -> str:
    """Download a wordlist URL to a temp file and return its local path.

    Honors RECONBUBBLE_PROXY for https URLs (see netproxy). Raises
    ValueError when the download fails or the payload is unusable.
    """
    now = time.monotonic()
    with _WORDLIST_CACHE_LOCK:
        hit = _WORDLIST_CACHE.get(url)
        if hit and now - hit[1] < _WORDLIST_URL_TTL and Path(hit[0]).is_file():
            return hit[0]
        stale = hit[0] if hit else None
    try:
        if netproxy.proxy_settings() and url.lower().startswith("https://"):
            text = netproxy.https_get(
                url,
                timeout=60,
                headers={"User-Agent": "Mozilla/5.0 (ReconBubble)"},
                max_bytes=_WORDLIST_MAX_BYTES,
            )
            data = text.encode("utf-8")
        else:
            req = urllib.request.Request(
                url, headers={"User-Agent": "Mozilla/5.0 (ReconBubble)"}
            )
            with urllib.request.urlopen(req, timeout=60) as resp:
                data = resp.read(_WORDLIST_MAX_BYTES + 1)
    except ValueError:
        raise
    except Exception as e:
        raise ValueError(
            f"could not download wordlist {url}: {str(e).strip()[:200]}"
        )
    if len(data) > _WORDLIST_MAX_BYTES:
        raise ValueError("wordlist too large (max 20 MB)")
    if not data.strip():
        raise ValueError(f"wordlist download was empty: {url}")
    if data.lstrip()[:1] == b"<":
        raise ValueError(f"wordlist download looks like an HTML page: {url}")
    fd, path = tempfile.mkstemp(prefix="reconbubble_wordlist_", suffix=".txt")
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    with _WORDLIST_CACHE_LOCK:
        _WORDLIST_CACHE[url] = (path, now)
    if stale:
        try:
            os.unlink(stale)
        except OSError:
            pass
    return path


def extract_fqdns(output: str, target: str) -> list:
    """Unique FQDNs from tool output that equal or are under the target."""
    found = []
    seen = set()
    suffix = "." + target
    for line in (output or "").splitlines():
        for m in FQDN_RE.finditer(line):
            cand = m.group(1).lower().rstrip(".")
            if (cand == target or cand.endswith(suffix)) and cand not in seen:
                seen.add(cand)
                found.append(cand)
    return found


# ---- API key support -------------------------------------------------------
#
# subfinder: custom provider config via SUBFINDER_PROVIDER_CONFIG env var.
# theHarvester: no env var for keys -- it reads $HOME/.theHarvester/api-keys.yaml
# first, so we run it with an isolated HOME containing a generated file.

# Fallback lists, used when the installed tools can't be introspected.
# (Match subfinder v2.14.0 / theHarvester 4.x as shipped on common distros.)
# subfinder: only providers whose KeyRequirement is Required/Optional accept
# keys; the rest (crtsh, digitorus, ...) ignore any key given to them.
_SUBFINDER_DEFAULT_PROVIDERS = (
    "alienvault", "bevigil", "bufferover", "builtwith", "c99",
    "censys", "certspotter", "chaos", "chinaz", "digitalyama",
    "dnsdb", "dnsdumpster", "dnsrepo", "domainsproject", "driftnet",
    "fofa", "fullhunt", "github", "hackertarget", "intelx",
    "leakix", "merklemap", "netlas", "onyphe", "profundis",
    "pugrecon", "quake", "reconeer", "redhuntlabs", "robtex",
    "rsecloud", "securitytrails", "shodan", "submd", "threatbook",
    "urlscan", "virustotal", "whoisxmlapi", "windvane", "zoomeyeapi",
)

_THEHARVESTER_DEFAULT_SOURCES = {
    "bevigil": ["key"],
    "bing": ["key"],
    "bufferoverun": ["key"],
    "builtwith": ["key"],
    "censys": ["id", "secret"],
    "criminalip": ["key"],
    "dehashed": ["key"],
    "dnsdumpster": ["key"],
    "fullhunt": ["key"],
    "github": ["key"],
    "haveibeenpwned": ["key"],
    "hunter": ["key"],
    "hunterhow": ["key"],
    "intelx": ["key"],
    "leaklookup": ["key"],
    "netlas": ["key"],
    "onyphe": ["key"],
    "pentestTools": ["key"],
    "projectDiscovery": ["key"],
    "rocketreach": ["key"],
    "securityscorecard": ["key"],
    "securityTrails": ["key"],
    "shodan": ["key"],
    "tomba": ["key", "secret"],
    "venacus": ["key"],
    "virustotal": ["key"],
    "whoisxml": ["key"],
    "zoomeye": ["key"],
}


def _load_yaml_dict(path: Path) -> dict:
    try:
        data = yaml.safe_load(path.read_text(errors="ignore")) or {}
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _theharvester_template_candidates() -> list:
    cands = [
        Path.home() / ".theHarvester" / "api-keys.yaml",
        Path("/etc/theHarvester/api-keys.yaml"),
    ]
    try:
        import theHarvester

        pkg = Path(theHarvester.__file__).parent
        cands += [pkg / "data" / "api-keys.yaml", pkg / "api-keys.yaml"]
    except Exception:
        pass
    return cands


def theharvester_key_sources() -> dict:
    """{source: [fields]} for the installed theHarvester (fallback: built-in)."""
    for p in _theharvester_template_candidates():
        try:
            if not p.is_file():
                continue
            ak = _load_yaml_dict(p).get("apikeys")
            if isinstance(ak, dict) and ak:
                out = {}
                for k, v in ak.items():
                    fields = sorted(str(f) for f in (v or {}).keys()) if isinstance(v, dict) else []
                    out[str(k)] = fields or ["key"]
                # Keep any built-in sources the installed template lacks.
                for k, v in _THEHARVESTER_DEFAULT_SOURCES.items():
                    out.setdefault(str(k), list(v))
                return out
        except Exception:
            continue
    return {k: list(v) for k, v in _THEHARVESTER_DEFAULT_SOURCES.items()}


_subfinder_ls_cache: set | None = None


def _subfinder_ls_key_providers() -> set:
    """Providers the installed subfinder accepts keys for (via `subfinder -ls`).

    Lines ending in '*' (required key) or '~' (optional key). Cached per
    process; empty set when subfinder is missing or fails (caller falls
    back to the built-in list).
    """
    global _subfinder_ls_cache
    if _subfinder_ls_cache is not None:
        return _subfinder_ls_cache
    names: set = set()
    exe = shutil.which("subfinder")
    if exe:
        try:
            out = subprocess.run(
                [exe, "-ls", "-duc", "-nc"],
                capture_output=True, text=True, timeout=15,
            ).stdout
            for line in out.splitlines():
                parts = line.strip().rsplit(" ", 1)
                if len(parts) == 2 and parts[1] in ("*", "~") and parts[0]:
                    names.add(parts[0].strip().lower())
        except Exception:
            names = set()
    _subfinder_ls_cache = names
    return names


def subfinder_provider_names() -> list:
    """Provider names that accept API keys in the installed subfinder.

    Prefers live `subfinder -ls` output (so it tracks the installed
    version); falls back to the built-in v2.14.0 list, and always unions
    in the user's provider config so custom providers keep working.
    """
    names = set(_subfinder_ls_key_providers() or _SUBFINDER_DEFAULT_PROVIDERS)
    p = Path.home() / ".config" / "subfinder" / "provider-config.yaml"
    if p.is_file():
        for k in _load_yaml_dict(p).keys():
            k = str(k).strip().lower()
            if k:
                names.add(k)
    return sorted(names)


def tool_key_registry() -> dict:
    """tool -> {key_name: [fields]} (legacy per-tool view; kept for compat)."""
    return {
        "subfinder": {n: ["key"] for n in subfinder_provider_names()},
        "theharvester": theharvester_key_sources(),
    }


# ---- Service-based API keys -----------------------------------------------
#
# A "service" is a credential provider (shodan, censys, ...). One set of values
# is stored per service and fanned out to every tool that consumes it, in that
# tool's own source name and field layout. Most services need a single "key";
# a few need more (censys, tomba) and may map differently per tool.
#
# Catalog entry: {fields: [..], tools: {tool: {source, map}}}. `map` is
# {service_field: tool_field}; for single-key services it is the identity map.

def _svc(fields, *tool_specs) -> dict:
    """Build one catalog entry.

    Each tool_spec is either "tool:source" (identity field map, for single-key
    services) or a (tool, source, {service_field: tool_field}) tuple.
    tools[tool] is always a list of {source, map} entries: a tool that
    consumes the service through several sources (e.g. bbot's modules)
    carries multiple entries.
    """
    tools: dict = {}
    for spec in tool_specs:
        if isinstance(spec, str):
            tool, source = spec.split(":", 1)
            entry = {"source": source, "map": {f: f for f in fields}}
        else:
            tool, source, fmap = spec
            entry = {"source": source, "map": dict(fmap)}
        tools.setdefault(tool, []).append(entry)
    return {"fields": [str(f) for f in fields], "tools": tools}


# (canonical service, [fields], *tool_specs)
_SERVICE_TABLE = [
    # shared single-key services
    ("shodan", ["key"], "subfinder:shodan", "theharvester:shodan",
     ("bbot", "shodan_dns", {"key": "api_key"})),
    ("virustotal", ["key"], "subfinder:virustotal", "theharvester:virustotal",
     ("bbot", "virustotal", {"key": "api_key"})),
    ("github", ["key"], "subfinder:github", "theharvester:github",
     ("bbot", "github_usersearch", {"key": "api_key"}),
     ("bbot", "github_org", {"key": "api_key"}),
     ("bbot", "github_codesearch", {"key": "api_key"}),
     ("bbot", "github_workflows", {"key": "api_key"}),
     ("bbot", "git_clone", {"key": "api_key"})),
    ("bevigil", ["key"], "subfinder:bevigil", "theharvester:bevigil",
     ("bbot", "bevigil", {"key": "api_key"})),
    ("builtwith", ["key"], "subfinder:builtwith", "theharvester:builtwith",
     ("bbot", "builtwith", {"key": "api_key"})),
    ("fullhunt", ["key"], "subfinder:fullhunt", "theharvester:fullhunt",
     ("bbot", "fullhunt", {"key": "api_key"})),
    ("netlas", ["key"], "subfinder:netlas", "theharvester:netlas"),
    ("onyphe", ["key"], "subfinder:onyphe", "theharvester:onyphe"),
    ("intelx", ["key"], "subfinder:intelx", "theharvester:intelx"),
    ("dnsdumpster", ["key"], "subfinder:dnsdumpster", "theharvester:dnsdumpster",
     ("bbot", "dnsdumpster", {"key": "api_key"})),
    ("securitytrails", ["key"], "subfinder:securitytrails", "theharvester:securityTrails",
     ("bbot", "securitytrails", {"key": "api_key"})),
    ("bufferover", ["key"], "subfinder:bufferover", "theharvester:bufferoverun",
     ("bbot", "bufferoverrun", {"key": "api_key"})),
    ("whoisxml", ["key"], "subfinder:whoisxmlapi", "theharvester:whoisxml"),
    ("zoomeye", ["key"], "subfinder:zoomeyeapi", "theharvester:zoomeye"),
    # shared, per-tool field layout differs
    ("censys", ["id", "secret", "pattern"],
     ("subfinder", "censys", {"pattern": "key"}),
     ("theharvester", "censys", {"id": "id", "secret": "secret"}),
     ("bbot", "censys_dns", {"pattern": "api_key"}),
     ("bbot", "censys_ip", {"pattern": "api_key"})),
    # subfinder-only
    ("alienvault", ["key"], "subfinder:alienvault",
     ("bbot", "otx", {"key": "api_key"})),
    ("c99", ["key"], "subfinder:c99",
     ("bbot", "c99", {"key": "api_key"})),
    ("certspotter", ["key"], "subfinder:certspotter",
     ("bbot", "certspotter", {"key": "api_key"})),
    ("chaos", ["key"], "subfinder:chaos",
     ("bbot", "chaos", {"key": "api_key"})),
    ("chinaz", ["key"], "subfinder:chinaz"),
    ("digitalyama", ["key"], "subfinder:digitalyama"),
    ("dnsdb", ["key"], "subfinder:dnsdb"),
    ("dnsrepo", ["key"], "subfinder:dnsrepo"),
    ("domainsproject", ["key"], "subfinder:domainsproject"),
    ("driftnet", ["key"], "subfinder:driftnet"),
    ("fofa", ["key"], "subfinder:fofa"),
    ("hackertarget", ["key"], "subfinder:hackertarget"),
    ("leakix", ["key"], "subfinder:leakix",
     ("bbot", "leakix", {"key": "api_key"})),
    ("merklemap", ["key"], "subfinder:merklemap"),
    ("profundis", ["key"], "subfinder:profundis"),
    ("passivetotal", ["key"], "subfinder:passivetotal"),
    ("binaryedge", ["key"], "subfinder:binaryedge"),
    ("pugrecon", ["key"], "subfinder:pugrecon"),
    ("quake", ["key"], "subfinder:quake"),
    ("reconeer", ["key"], "subfinder:reconeer"),
    ("redhuntlabs", ["key"], "subfinder:redhuntlabs"),
    ("robtex", ["key"], "subfinder:robtex"),
    ("rsecloud", ["key"], "subfinder:rsecloud"),
    ("submd", ["key"], "subfinder:submd"),
    ("threatbook", ["key"], "subfinder:threatbook"),
    ("urlscan", ["key"], "subfinder:urlscan"),
    ("windvane", ["key"], "subfinder:windvane"),
    # theHarvester-only
    ("bing", ["key"], "theharvester:bing"),
    ("criminalip", ["key"], "theharvester:criminalip"),
    ("dehashed", ["key"], "theharvester:dehashed",
     ("bbot", "dehashed", {"key": "api_key"})),
    ("haveibeenpwned", ["key"], "theharvester:haveibeenpwned"),
    ("hunter", ["key"], "theharvester:hunter",
     ("bbot", "hunterio", {"key": "api_key"})),
    ("hunterhow", ["key"], "theharvester:hunterhow"),
    ("leaklookup", ["key"], "theharvester:leaklookup"),
    ("pentesttools", ["key"], "theharvester:pentestTools"),
    ("projectdiscovery", ["key"], "theharvester:projectDiscovery"),
    ("rocketreach", ["key"], "theharvester:rocketreach"),
    ("securityscorecard", ["key"], "theharvester:securityscorecard"),
    ("tomba", ["key", "secret"],
     ("theharvester", "tomba", {"key": "key", "secret": "secret"})),
    ("venacus", ["key"], "theharvester:venacus"),
    # bbot-only (no subfinder/theHarvester counterpart)
    ("gitlab", ["key"],
     ("bbot", "gitlab_com", {"key": "api_key"}),
     ("bbot", "gitlab_onprem", {"key": "api_key"})),
    ("postman", ["key"],
     ("bbot", "postman", {"key": "api_key"}),
     ("bbot", "postman_download", {"key": "api_key"})),
    ("ip2location", ["key"],
     ("bbot", "ip2location", {"key": "api_key"})),
    ("ipstack", ["key"],
     ("bbot", "ipstack", {"key": "api_key"})),
    ("subdomainradar", ["key"],
     ("bbot", "subdomainradar", {"key": "api_key"})),
    ("trickest", ["key"],
     ("bbot", "trickest", {"key": "api_key"})),
    ("wpscan", ["key"],
     ("bbot", "wpscan", {"key": "api_key"})),
    ("otilabs", ["key"],
     ("bbot", "otilabs", {"key": "api_key"})),
    ("shodan_enterprise", ["key"],
     ("bbot", "shodan_enterprise", {"key": "api_key"})),
]

SERVICE_CATALOG = {
    name: _svc(fields, *specs) for name, fields, *specs in _SERVICE_TABLE
}

# Every bbot module that takes an `api_key` in its config section (union of
# bbot 2.8.6 and 3.1.0; module name == source file stem). build_tool_env emits
# a preset with all of these so the generated file documents every key bbot
# can use; module *config* sections are not validated against installed
# modules in either version, so the full template is safe.
BBOT_KEY_MODULES = (
    "bevigil", "bufferoverrun", "builtwith", "c99", "certspotter",
    "censys_dns", "censys_ip", "chaos", "dehashed", "dnsdumpster",
    "fullhunt", "git_clone", "github_codesearch", "github_org",
    "github_usersearch", "github_workflows", "gitlab_com", "gitlab_onprem",
    "hunterio", "ip2location", "ipstack", "leakix", "otilabs", "otx",
    "postman", "postman_download", "securitytrails", "shodan_dns",
    "shodan_enterprise", "subdomainradar", "trickest", "virustotal", "wpscan",
)

# Reverse lookups: source name in a tool -> (service, {tool_field: service_field})
_reverse_map_cache: dict = {}


def _reverse_map(tool: str) -> dict:
    if tool not in _reverse_map_cache:
        rev: dict = {}
        for service, entry in SERVICE_CATALOG.items():
            for t in entry["tools"].get(tool) or ():
                inv = {tf: sf for sf, tf in t["map"].items()}
                rev[t["source"]] = (service, inv)
        _reverse_map_cache[tool] = rev
    return _reverse_map_cache[tool]


def keys_for_tool(tool: str, service_keys: dict) -> dict:
    """Map stored service keys to one tool's {source: {field: value}}.

    service_keys: {service: {field: value}}. Returns the shape build_tool_env
    expects, dropping services the tool doesn't use or with no stored values.
    A service feeding a tool through several sources (e.g. one GitHub token
    into five bbot modules) contributes to each of them.
    """
    out: dict = {}
    for service, fields in (service_keys or {}).items():
        entry = SERVICE_CATALOG.get(str(service))
        if not entry:
            continue
        for tmap in entry["tools"].get(tool) or ():
            mapped = {}
            for svc_field, tool_field in tmap["map"].items():
                v = (fields or {}).get(svc_field)
                if v:
                    mapped[str(tool_field)] = str(v)
            if mapped:
                out.setdefault(tmap["source"], {}).update(mapped)
    return out


def service_key_registry() -> dict:
    """service -> {fields, tools: {tool: [source, ...]}} for the API-keys UI."""
    return {
        name: {
            "fields": entry["fields"],
            "tools": {
                tool: [t["source"] for t in specs]
                for tool, specs in entry["tools"].items()
            },
        }
        for name, entry in sorted(SERVICE_CATALOG.items())
    }


def _bbot_flat_modules(data: dict) -> bool:
    """True for a bare {module: {api_key: ...}} mapping (a bbot config pasted
    without its top-level structure, or a preset's `config:` block)."""
    vals = list(data.values())
    if not vals or any(not isinstance(v, dict) for v in vals):
        return False
    return any("api_key" in v for v in vals)


def parse_tool_config(content: str) -> dict:
    """Parse a pasted tool config file into {service: {field: value}}.

    Auto-detects the format:
      * theHarvester api-keys.yaml: top-level `apikeys:` -> {source: {field: value}}
      * bbot bbot.yml / preset: `modules:` -> {module: {api_key: value}}
      * subfinder provider-config.yaml: flat {source: [value, ...]}

    Returns {tool, services, skipped} where skipped lists source names present
    in the file but not in the catalog (no canonical service to fill).
    """
    try:
        data = yaml.safe_load(content)
    except Exception as e:
        raise ValueError(f"not valid YAML: {e}")
    if not isinstance(data, dict) or not data:
        raise ValueError("expected a non-empty YAML mapping")
    if isinstance(data.get("apikeys"), dict):
        tool, sources = "theharvester", data["apikeys"]
    elif isinstance(data.get("modules"), dict):
        tool, sources = "bbot", data["modules"]
    elif _bbot_flat_modules(data):
        tool, sources = "bbot", data
    else:
        tool, sources = "subfinder", data
    if not isinstance(sources, dict) or not sources:
        raise ValueError(f"no {tool} sources found in the config")

    rev = _reverse_map(tool)
    # Case-insensitive source lookup: configs written by hand (or by other
    # tools) may use different casing than the catalog's canonical names.
    rev_lc = {k.lower(): v for k, v in rev.items()}
    services: dict = {}
    skipped: list = []
    for source, raw in sources.items():
        if tool == "theharvester":
            if not isinstance(raw, dict):
                continue
            nonempty = {
                str(f): str(v) for f, v in raw.items()
                if v not in (None, "")
            }
            if not nonempty:
                continue
            hit = rev_lc.get(str(source).strip().lower())
            if not hit:
                skipped.append(str(source))
                continue
            service, inv = hit
            inv_lc = {k.lower(): v for k, v in inv.items()}
            svc_fields = {inv_lc[tf.lower()]: v for tf, v in nonempty.items()
                          if tf.lower() in inv_lc}
        elif tool == "bbot":
            if not isinstance(raw, dict):
                continue
            nonempty = {
                str(f): str(v) for f, v in raw.items()
                if v not in (None, "")
            }
            if "api_key" not in nonempty:
                continue
            hit = rev_lc.get(str(source).strip().lower())
            if not hit:
                skipped.append(str(source))
                continue
            service, inv = hit
            svc_fields = {sf: nonempty[tf] for tf, sf in inv.items()
                          if tf in nonempty}
            if service == "censys":
                # bbot stores censys as one "id:secret" value; split it so
                # the same service also works for theHarvester.
                cid, _, csecret = svc_fields.get("pattern", "").partition(":")
                if cid and "id" not in svc_fields:
                    svc_fields["id"] = cid
                if csecret and "secret" not in svc_fields:
                    svc_fields["secret"] = csecret
        else:  # subfinder: positional list of values
            if isinstance(raw, str):
                raw = [raw]
            if not isinstance(raw, list):
                continue
            vals = [str(v) for v in raw if v not in (None, "")]
            if not vals:
                continue
            hit = rev_lc.get(str(source).strip().lower())
            if not hit:
                skipped.append(str(source))
                continue
            service, inv = hit
            svc_fields = {}
            for i, v in enumerate(vals):
                items = list(inv.items())
                if i < len(items):
                    svc_fields[items[i][1]] = v
        if svc_fields:
            services[service] = svc_fields
    return {"tool": tool, "services": services, "skipped": skipped}


def _cleanup_tmp(paths: list) -> None:
    for p in paths:
        try:
            if p.is_dir():
                shutil.rmtree(p, ignore_errors=True)
            elif p.exists():
                p.unlink()
        except Exception:
            pass


# ---- bbot native secrets file ------------------------------------------------
# bbot (2.8+ and 3.x) reads ~/.config/bbot/secrets.yml on every run and
# auto-creates a fully-commented template on first run. ReconBubble mirrors
# the stored bbot API keys into that file so manual `bbot` CLI runs pick them
# up too. The per-run temp preset (a file literally named secrets.yaml, passed
# via -p after the user preset) guarantees stored keys still win at run time,
# since bbot's load order is bbot.yml -> secrets.yml -> presets -> CLI.


def bbot_secrets_path() -> Path:
    """bbot's native secrets file. BBOT_SECRETS_FILE overrides (for tests)."""
    override = os.environ.get("BBOT_SECRETS_FILE")
    if override:
        return Path(override)
    return Path.home() / ".config" / "bbot" / "secrets.yml"


def _bbot_secrets_load(path: Path) -> dict | None:
    """Existing secrets-file content as a dict: {} when the file is missing
    or is the all-commented template bbot auto-generates (safe_load -> None);
    None when the file exists but does not parse as a mapping (corrupt)."""
    if not path.is_file():
        return {}
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except Exception:
        return None
    if data is None:
        return {}
    return data if isinstance(data, dict) else None


def _bbot_secrets_data(path: Path, keys: dict) -> dict:
    """Existing file content with `keys` ({module: {api_key: value}}) merged
    under `modules:`. Returns {} when the existing file is corrupt."""
    data = _bbot_secrets_load(path)
    if data is None:
        data = {}
    modules = data.get("modules")
    if not isinstance(modules, dict):
        modules = data["modules"] = {}
    for name, fields in (keys or {}).items():
        v = str((fields or {}).get("api_key") or "").strip()
        if not v:
            continue
        slot = modules.get(name)
        if not isinstance(slot, dict):
            slot = {}
        slot["api_key"] = v
        modules[name] = slot
    return data


def _bbot_secrets_write_atomic(path: Path, data: dict) -> None:
    """Atomically write the secrets file owner-only, mirroring bbot's own
    writer: mkstemp in the same directory, fchmod 0600 (or keep an existing
    owner-only mode such as 0400), then os.replace (needs only directory
    write permission, so a 0400-hardened file can still be swapped)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    mode = 0o600
    try:
        existing = stat.S_IMODE(path.stat().st_mode)
        if not existing & 0o077:
            mode = existing
    except OSError:
        pass
    fd, tmp = tempfile.mkstemp(
        dir=str(path.parent), prefix=".secrets.yml.", suffix=".tmp"
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            yaml.safe_dump(data, f, sort_keys=True)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def sync_bbot_secrets(keys: dict) -> Path:
    """Merge stored bbot keys into bbot's native secrets file.

    keys: {module: {api_key: value}} (keys_for_tool("bbot", ...) shape). A
    missing file or the all-commented template loads as empty; existing
    content is preserved (comments are not -- the first write replaces the
    template with the parsed+redumped mapping). A corrupt file is backed up
    to <path>.corrupt-<ts> and rewritten only when there are keys to add,
    since bbot refuses to read it anyway.
    """
    path = bbot_secrets_path()
    has_key = any(
        str((f or {}).get("api_key") or "").strip() for f in (keys or {}).values()
    )
    if _bbot_secrets_load(path) is None:
        # File exists but is corrupt: bbot refuses to read it anyway.
        # Back it up and start fresh, but only when we have keys to add --
        # never destroy a user's file over an unrelated save.
        if not has_key:
            return path
        try:
            os.replace(
                path, path.with_name(f"secrets.yml.corrupt-{int(time.time())}")
            )
        except Exception:
            pass
    _bbot_secrets_write_atomic(path, _bbot_secrets_data(path, keys))
    return path


def remove_bbot_secrets(names) -> Path | None:
    """Remove `modules.<name>.api_key` entries from the native secrets file.
    Returns the path when the file existed, else None. Never raises: a
    corrupt or unexpected file is left as-is (bbot would reject it anyway).
    Manually-added entries are never touched.
    """
    path = bbot_secrets_path()
    if not path.is_file():
        return None
    data = _bbot_secrets_load(path)
    if data is None:
        return None
    modules = data.get("modules")
    if not isinstance(modules, dict):
        return path
    changed = False
    for name in names:
        name = str(name)
        slot = modules.get(name)
        if isinstance(slot, dict) and "api_key" in slot:
            del slot["api_key"]
            changed = True
            if not slot:
                del modules[name]
    if changed:
        _bbot_secrets_write_atomic(path, data)
    return path


def build_tool_env(spec: ToolSpec, keys: dict) -> tuple:
    """Build extra env vars + temp config files for a tool run.

    keys: {key_name: {field: value}}. Returns (env_overrides, tmp_roots) where
    tmp_roots are paths to delete after the run (files or directories).
    """
    extra_env: dict = {}
    tmp_roots: list = []
    keys = {
        name: {f: v for f, v in (fields or {}).items() if v}
        for name, fields in (keys or {}).items()
    }
    if not keys:
        return extra_env, tmp_roots
    if spec.name == "subfinder":
        base: dict = {}
        user_cfg = Path.home() / ".config" / "subfinder" / "provider-config.yaml"
        if user_cfg.is_file():
            for k, v in _load_yaml_dict(user_cfg).items():
                if v is None:
                    base[str(k)] = []
                elif isinstance(v, list):
                    base[str(k)] = [str(x) for x in v if x is not None]
                else:
                    base[str(k)] = [str(v)]
        for name in subfinder_provider_names():
            base.setdefault(name, [])
        for name, fields in keys.items():
            vals = [str(v) for v in fields.values()]
            if vals:
                base[name] = vals
        fd, cfg = tempfile.mkstemp(suffix=".yaml", prefix="subfinder_provider_")
        os.close(fd)
        Path(cfg).write_text(yaml.safe_dump(base, sort_keys=True), encoding="utf-8")
        os.chmod(cfg, 0o600)
        extra_env["SUBFINDER_PROVIDER_CONFIG"] = cfg
        tmp_roots.append(Path(cfg))
    elif spec.name == "theharvester":
        template: dict = {}
        for p in _theharvester_template_candidates():
            try:
                if p.is_file():
                    ak = _load_yaml_dict(p).get("apikeys")
                    if isinstance(ak, dict) and ak:
                        template = ak
                        break
            except Exception:
                continue
        merged = {}
        for k, v in template.items():
            merged[str(k)] = dict(v) if isinstance(v, dict) else {}
        for name, fields in keys.items():
            slot = merged.setdefault(str(name), {})
            for f, v in fields.items():
                slot[str(f)] = str(v)
        home = Path(tempfile.mkdtemp(prefix="tharv_home_"))
        cfgdir = home / ".theHarvester"
        cfgdir.mkdir()
        (cfgdir / "api-keys.yaml").write_text(
            yaml.safe_dump({"apikeys": merged}, sort_keys=True), encoding="utf-8"
        )
        os.chmod(cfgdir / "api-keys.yaml", 0o600)
        # Preserve a user's proxy config so isolated HOME doesn't lose it.
        try:
            user_proxies = Path.home() / ".theHarvester" / "proxies.yaml"
            if user_proxies.is_file():
                shutil.copy2(user_proxies, cfgdir / "proxies.yaml")
        except Exception:
            pass
        extra_env["HOME"] = str(home)
        tmp_roots.append(home)
    elif spec.name == "bbot":
        # bbot takes no env-var keys and no top-level `api_keys:`; keys live
        # in each module's config section. Emit a temp preset (the only
        # mechanism that survives OmegaConf in both 2.8+ and 3.x) with the
        # full supported-module template; run_bbot passes it via `-p` AFTER
        # the user preset so stored keys take precedence. Stored keys are
        # also mirrored into bbot's native ~/.config/bbot/secrets.yml (see
        # sync_bbot_secrets) so manual CLI runs pick them up too.
        modules_cfg: dict = {name: {"api_key": ""} for name in BBOT_KEY_MODULES}
        for name, fields in keys.items():
            v = str((fields or {}).get("api_key") or "").strip()
            if v and name in modules_cfg:
                modules_cfg[name] = {"api_key": v}
        home = Path(tempfile.mkdtemp(prefix="bbot_secrets_"))
        cfg = home / "secrets.yaml"
        cfg.write_text(
            yaml.safe_dump(
                {"name": "reconbubble", "config": {"modules": modules_cfg}},
                sort_keys=True,
            ),
            encoding="utf-8",
        )
        os.chmod(cfg, 0o600)
        extra_env["BBOT_KEYS_PRESET"] = str(cfg)
        tmp_roots.append(home)
    return extra_env, tmp_roots


def tool_config_preview(spec: ToolSpec, keys: dict) -> dict:
    """The config file the tool would read at a run, with `keys` applied.

    Uses the exact code path of a real run (build_tool_env), reads back the
    generated file, then cleans up. When no keys are stored, returns the
    default file the tool reads instead. bbot is special-cased: its canonical
    home is the native secrets file, shown with the stored keys merged in
    memory (no temp file).

    Returns {path, content, generated}: `path` is the canonical location the
    tool reads from (a temp file is written there at run time when
    `generated` is true).
    """
    if spec.name == "bbot":
        # The canonical home is bbot's native secrets file, kept in sync with
        # the stored keys on save/import/delete and again at run time.
        default = bbot_secrets_path()
        has_key = any(
            str((f or {}).get("api_key") or "").strip()
            for f in (keys or {}).values()
        )
        if has_key:
            return {
                "path": str(default),
                "content": yaml.safe_dump(
                    _bbot_secrets_data(default, keys), sort_keys=True
                ),
                "generated": True,
            }
        return {
            "path": str(default),
            "content": default.read_text(errors="ignore") if default.is_file() else "",
            "generated": False,
        }
    env, tmp_roots = build_tool_env(spec, keys)
    try:
        if spec.name == "subfinder":
            default = Path.home() / ".config" / "subfinder" / "provider-config.yaml"
            p = Path(env.get("SUBFINDER_PROVIDER_CONFIG") or "")
            if p.is_file():
                return {
                    "path": str(default),
                    "content": p.read_text(errors="ignore"),
                    "generated": True,
                }
            return {
                "path": str(default),
                "content": default.read_text(errors="ignore") if default.is_file() else "",
                "generated": False,
            }
        default = Path.home() / ".theHarvester" / "api-keys.yaml"
        home = tmp_roots[0] if tmp_roots else None
        if home is not None:
            p = home / ".theHarvester" / "api-keys.yaml"
            return {
                "path": str(default),
                "content": p.read_text(errors="ignore"),
                "generated": True,
            }
        for cand in _theharvester_template_candidates():
            if cand.is_file():
                return {
                    "path": str(cand),
                    "content": cand.read_text(errors="ignore"),
                    "generated": False,
                }
        return {"path": str(default), "content": "", "generated": False}
    finally:
        _cleanup_tmp(tmp_roots)


def _kill_process_group(proc: subprocess.Popen) -> None:
    try:
        os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


def run_tool(
    spec: ToolSpec,
    target: str,
    bin_dir: Path | None = None,
    keys: dict | None = None,
    wordlist: str | None = None,
) -> dict:
    """Run a registered tool against a validated target (blocking).

    keys: optional {key_name: {field: value}} API keys, injected via the
    tool's config mechanism (see build_tool_env).
    wordlist: optional wordlist reference (http(s) URL or local path) for
    the {wordlist} argv slot; falls back to spec.wordlist_default.

    Returns {ok, fqdns, raw, raw_error, exit_code, error}.
    """
    target = validate_target(target)
    bin_path = find_tool(spec.name, spec, bin_dir)
    if not bin_path:
        return {"ok": False, "error": f"{spec.label} is not installed"}
    wordlist_value = ""
    if any("{wordlist}" in part for part in spec.argv):
        try:
            wordlist_value = validate_wordlist(wordlist or spec.wordlist_default)
        except ValueError as e:
            return {"ok": False, "error": str(e)}
        if wordlist_value.lower().startswith(("http://", "https://")):
            try:
                wordlist_value = _materialize_wordlist(wordlist_value)
            except ValueError as e:
                return {"ok": False, "error": str(e)}
    argv = [
        part.format(bin=str(bin_path), target=target, wordlist=wordlist_value)
        for part in spec.argv
    ]
    extra_env, tmp_roots = build_tool_env(spec, keys or {})
    env = dict(os.environ)
    env.update(extra_env)
    try:
        try:
            proc = subprocess.Popen(
                argv,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=env,
                start_new_session=True,
            )
        except Exception as e:
            return {"ok": False, "error": f"failed to start {spec.label}: {e}"}
        timed_out = False
        try:
            out, err = proc.communicate(timeout=spec.timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            _kill_process_group(proc)
            try:
                out, err = proc.communicate(timeout=10)
            except Exception:
                out, err = "", ""
        # Extract from the full stream (URL-listing tools like gau can emit
        # far more than RAW_CAP of output); only the stored raw is capped.
        fqdns = extract_fqdns(out or "", target)
        out = (out or "")[:RAW_CAP]
        err = (err or "")[:RAW_CAP]
        if timed_out:
            return {
                "ok": False,
                "error": f"{spec.label} timed out after {spec.timeout}s",
                "fqdns": fqdns,
                "raw": out,
                "raw_error": err,
                "exit_code": None,
            }
        if proc.returncode != 0 and not fqdns:
            return {
                "ok": False,
                "error": f"{spec.label} exited with code {proc.returncode}: "
                         f"{err.strip()[:500] or 'no output'}",
                "fqdns": [],
                "raw": out,
                "raw_error": err,
                "exit_code": proc.returncode,
            }
        return {
            "ok": True,
            "fqdns": fqdns,
            "raw": out,
            "raw_error": err,
            "exit_code": proc.returncode,
            "error": "",
        }
    finally:
        _cleanup_tmp(tmp_roots)


def run_cero(spec: ToolSpec, hosts: list, ports: str, bin_dir: Path | None = None) -> dict:
    """Run cero over a list of hosts (domains/IPs/CIDRs) fed via stdin.

    cero reads hosts from stdin and scrapes SAN domain names from each host's
    TLS certificate on the given ports. Returns the same shape as run_tool.
    """
    hosts = [h for h in (hosts or []) if h]
    if not hosts:
        return {"ok": False, "error": "no hosts to probe"}
    ports = (ports or "").strip() or _CERO_DEFAULT_PORTS
    bin_path = find_tool(spec.name, spec, bin_dir)
    if not bin_path:
        return {"ok": False, "error": f"{spec.label} is not installed"}
    argv = [str(bin_path), "-d", "-c", "1000", "-p", ports]
    stdin_data = "\n".join(hosts) + "\n"
    try:
        try:
            proc = subprocess.Popen(
                argv,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                start_new_session=True,
            )
        except Exception as e:
            return {"ok": False, "error": f"failed to start {spec.label}: {e}"}
        timed_out = False
        try:
            out, err = proc.communicate(input=stdin_data, timeout=spec.timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            _kill_process_group(proc)
            try:
                out, err = proc.communicate(timeout=10)
            except Exception:
                out, err = "", ""
        # Parse the full stream (certs with many SANs can exceed RAW_CAP);
        # only the stored raw is capped.
        full = out or ""
        out = full[:RAW_CAP]
        err = (err or "")[:RAW_CAP]
        # With -d, cero prints one clean domain per line on stdout; parse leniently.
        seen: set = set()
        fqdns: list = []
        for line in full.splitlines():
            for m in FQDN_RE.finditer(line):
                cand = m.group(1).lower().rstrip(".")
                if cand not in seen:
                    seen.add(cand)
                    fqdns.append(cand)
        if timed_out:
            return {
                "ok": False,
                "error": f"{spec.label} timed out after {spec.timeout}s",
                "fqdns": fqdns,
                "raw": out,
                "raw_error": err,
                "exit_code": None,
            }
        if proc.returncode != 0 and not fqdns:
            return {
                "ok": False,
                "error": f"{spec.label} exited with code {proc.returncode}: "
                         f"{err.strip()[:500] or 'no output'}",
                "fqdns": [],
                "raw": out,
                "raw_error": err,
                "exit_code": proc.returncode,
            }
        return {
            "ok": True,
            "fqdns": fqdns,
            "raw": out,
            "raw_error": err,
            "exit_code": proc.returncode,
            "error": "",
        }
    except Exception as e:
        return {
            "ok": False,
            "error": f"{spec.label} failed: {e}",
            "fqdns": [],
            "raw": "",
            "raw_error": "",
            "exit_code": None,
        }


# ---- Prowler (waffl3ss/Prowler) full multi-phase run -----------------------
#
# Prowler runs six phases (DNS/CT discovery, zone transfers, SMTP, browser
# web scan, cloud keywords, document extraction) and writes one file per
# result into its output dir (results.json + per-phase files + documents/).
# We run `prowler full <target> -o <tmpdir>` and let the router store and
# ingest the files afterwards (parsers.ingest_prowler_results). Prowler logs
# to stderr (zerolog), so stderr is the run log.


def run_prowler(
    spec: ToolSpec,
    target: str,
    bin_dir: Path | None = None,
    wordlist: str | None = None,
    no_bruteforce: bool = False,
    skip_phases: tuple = (),
    max_downloads: int = 100,
    max_pages: int = 2,
    delay: float = 10.0,
) -> dict:
    """Run `prowler full <target>` in a temp output dir (blocking).

    Returns the same shape as run_tool plus "out_dir"; fqdns is always
    empty because ingestion is file-based, not stdout-based. The stderr
    stream is kept whole (uncapped) so the caller can log every line.
    """
    target = validate_target(target)
    bin_path = find_tool(spec.name, spec, bin_dir)
    if not bin_path:
        return {
            "ok": False,
            "error": f"{spec.label} is not installed (see install hint)",
            "fqdns": [],
            "out_dir": "",
            "raw": "",
            "raw_error": "",
            "exit_code": None,
        }
    out_dir = Path(tempfile.mkdtemp(prefix="prowler_"))
    argv = [str(bin_path), "full", target, "-o", str(out_dir)]
    wl = (wordlist or "").strip()
    if wl:
        argv += ["-w", wl]
    if no_bruteforce:
        argv += ["--no-bruteforce"]
    for ph in sorted(set(skip_phases or ())):
        try:
            ph_n = int(ph)
        except (TypeError, ValueError):
            continue
        if 2 <= ph_n <= 5:
            argv += [f"--skip-phase{ph_n}"]
    argv += ["--max-downloads", str(int(max_downloads))]
    argv += ["--max-pages", str(int(max_pages))]
    argv += ["--delay", str(int(round(delay)))]
    try:
        try:
            proc = subprocess.Popen(
                argv,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                start_new_session=True,
            )
        except Exception as e:
            return {
                "ok": False,
                "error": f"failed to start {spec.label}: {e}",
                "fqdns": [],
                "out_dir": str(out_dir),
                "raw": "",
                "raw_error": "",
                "exit_code": None,
            }
        timed_out = False
        try:
            out, err = proc.communicate(timeout=spec.timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            _kill_process_group(proc)
            try:
                out, err = proc.communicate(timeout=10)
            except Exception:
                out, err = "", ""
        out = (out or "")[:RAW_CAP]
        err = err or ""
        if timed_out:
            return {
                "ok": False,
                "error": f"{spec.label} timed out after {spec.timeout}s",
                "fqdns": [],
                "out_dir": str(out_dir),
                "raw": out,
                "raw_error": err,
                "exit_code": None,
            }
        if proc.returncode != 0:
            return {
                "ok": False,
                "error": f"{spec.label} exited with code {proc.returncode}: "
                         f"{err.strip()[-500:] or 'no output'}",
                "fqdns": [],
                "out_dir": str(out_dir),
                "raw": out,
                "raw_error": err,
                "exit_code": proc.returncode,
            }
        return {
            "ok": True,
            "fqdns": [],
            "out_dir": str(out_dir),
            "raw": out,
            "raw_error": err,
            "exit_code": proc.returncode,
            "error": "",
        }
    except Exception as e:
        return {
            "ok": False,
            "error": f"{spec.label} failed: {e}",
            "fqdns": [],
            "out_dir": str(out_dir),
            "raw": "",
            "raw_error": "",
            "exit_code": None,
        }


# ---- BBOT (external binary, long multi-module OSINT run) -------------------
#
# BBOT is Black Lantern Security's OSINT scanner. One
# `bbot -t <targets> -o <tmpdir> -om json` process writes NDJSON (one event
# per line) to output.json inside the output dir; the router stores that
# file as an artifact and ingests it via parsers.import_bbot.  Late 2.x
# (2.8+) and 3.x share the CLI; only --no-color is 3.x-only, so the major
# version is probed once to decide whether to pass it (ANSI codes are
# stripped from stored log lines as a fallback).  Screenshots ride inside
# the NDJSON as base64, so storing the NDJSON alone is sufficient.

_BBOT_VERSION_RE = re.compile(r"(\d+)\.(\d+)")
_BBOT_MAX_TARGETS = 20
_BBOT_MAX_TARGET_LEN = 253


def _bbot_major_version(bin_path: Path) -> int:
    """Best-effort major version of a bbot binary; defaults to 3 on failure."""
    try:
        proc = subprocess.run(
            [str(bin_path), "--version"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            timeout=30,
        )
        out = proc.stdout or ""
        for ln in out.splitlines():
            if "bbot" in ln.lower():
                m = _BBOT_VERSION_RE.search(ln)
                if m:
                    return int(m.group(1))
        m = _BBOT_VERSION_RE.search(out)
        if m:
            return int(m.group(1))
    except Exception:
        pass
    return 3


def _find_bbot_ndjson(out_dir: Path):
    """Locate the NDJSON file bbot wrote (output.json by default).

    The json output module writes <home>/output.json where <home> is the
    scan home under the -o dir; check the top level first, then any depth.
    """
    for name in ("output.json", "output.ndjson"):
        p = out_dir / name
        if p.is_file() and p.stat().st_size > 0:
            return p
    for name in ("output.json", "output.ndjson"):
        for p in sorted(out_dir.rglob(name)):
            if p.is_file() and p.stat().st_size > 0:
                return p
    return None


def _bbot_deps_error(out: str, err: str) -> str | None:
    """Detect the "bbot needs sudo to install missing system deps" failure.

    bbot's deps installer re-checks module system deps on every scan; when
    one is missing it asks for a sudo password. ReconBubble spawns with
    stdin=DEVNULL and no TTY, so the getpass fallback hits EOF and bbot dies
    with an unhandled EOFError. Returns a friendly message, or None.
    """
    blob = f"{out}\n{err}".lower()
    if (
        "please enter sudo password" in blob
        or "bbot_sudo_pass" in blob
        or "no tty" in blob
        or ("eoferror" in blob and "getpass" in blob)
    ):
        return (
            "bbot is trying to install missing system dependencies and needs "
            "sudo, which it cannot request from ReconBubble (no interactive "
            "terminal). Run `bbot --install-all-deps` once in a terminal on "
            "the server host, then retry."
        )
    return None


def run_bbot(
    spec: ToolSpec,
    targets: list,
    bin_dir: Path | None = None,
    presets: tuple = (),
    modules: tuple = (),
    keys: dict | None = None,
) -> dict:
    """Run `bbot -t <targets>` in a temp output dir (blocking).

    presets (optional): bbot preset names; each is passed with its own `-p`
    flag, applied in order (later presets override earlier ones).

    keys (optional): {module: {field: value}} from the stored service keys;
    they are written to a temp preset passed via `-p` AFTER any user presets,
    so stored keys take precedence, and mirrored into bbot's native
    ~/.config/bbot/secrets.yml (best effort -- the temp preset always wins
    at run time).

    `--no-deps` is always passed: bbot must never try to install system
    deps mid-scan (with no TTY that prompts for sudo and crashes with an
    unhandled EOFError). Deps are installed once via
    `bbot --install-all-deps` on the server host.

    Returns the same shape as run_prowler plus "targets" (the accepted
    list) and "ndjson" (path of the NDJSON output inside out_dir, or None).
    """
    cleaned = []
    for t in targets or ():
        t = str(t).strip().lower()
        if t and t not in cleaned:
            cleaned.append(t)
    if not cleaned:
        return {
            "ok": False,
            "error": "no targets provided",
            "targets": [],
            "out_dir": "",
            "ndjson": None,
            "raw": "",
            "raw_error": "",
            "exit_code": None,
        }
    if len(cleaned) > _BBOT_MAX_TARGETS:
        return {
            "ok": False,
            "error": f"too many targets ({len(cleaned)}; max {_BBOT_MAX_TARGETS})",
            "targets": cleaned,
            "out_dir": "",
            "ndjson": None,
            "raw": "",
            "raw_error": "",
            "exit_code": None,
        }
    for t in cleaned:
        if t.startswith("-") or len(t) > _BBOT_MAX_TARGET_LEN:
            return {
                "ok": False,
                "error": f"invalid target: {t[:40]}",
                "targets": cleaned,
                "out_dir": "",
                "ndjson": None,
                "raw": "",
                "raw_error": "",
                "exit_code": None,
            }
    bin_path = find_tool(spec.name, spec, bin_dir)
    if not bin_path:
        return {
            "ok": False,
            "error": f"{spec.label} is not installed (see install hint)",
            "targets": cleaned,
            "out_dir": "",
            "ndjson": None,
            "raw": "",
            "raw_error": "",
            "exit_code": None,
        }
    out_dir = Path(tempfile.mkdtemp(prefix="bbot_"))
    major = _bbot_major_version(bin_path)
    extra_env, tmp_roots = build_tool_env(spec, keys or {})
    keys_preset = extra_env.get("BBOT_KEYS_PRESET") or ""
    if keys_preset:
        # Mirror the stored keys into bbot's native secrets file so manual
        # CLI runs and bbot's own load order see them too. Never fails the
        # run: the temp preset still carries the keys via -p.
        try:
            sync_bbot_secrets(keys or {})
        except Exception:
            pass
    argv = [str(bin_path), "-t", *cleaned, "-o", str(out_dir), "-om", "json", "-y"]
    if major >= 3:
        argv.append("--no-color")
    # Never let bbot install deps mid-scan (see _bbot_deps_error).
    argv.append("--no-deps")
    for p in (str(x).strip() for x in (presets or ()) if str(x).strip()):
        argv += ["-p", p]
    if keys_preset:
        # Stored keys take precedence: later presets override earlier ones.
        argv += ["-p", keys_preset]
    for m in sorted({str(x).strip() for x in (modules or ()) if str(x).strip()}):
        argv += ["-m", m]
    try:
        try:
            proc = subprocess.Popen(
                argv,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                stdin=subprocess.DEVNULL,
                text=True,
                start_new_session=True,
            )
        except Exception as e:
            return {
                "ok": False,
                "error": f"failed to start {spec.label}: {e}",
                "targets": cleaned,
                "out_dir": str(out_dir),
                "ndjson": None,
                "raw": "",
                "raw_error": "",
                "exit_code": None,
            }
        timed_out = False
        try:
            out, err = proc.communicate(timeout=spec.timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            _kill_process_group(proc)
            try:
                out, err = proc.communicate(timeout=10)
            except Exception:
                out, err = "", ""
        out = (out or "")[:RAW_CAP]
        err = err or ""
        ndjson = _find_bbot_ndjson(out_dir)
        if timed_out:
            return {
                "ok": False,
                "error": f"{spec.label} timed out after {spec.timeout}s",
                "targets": cleaned,
                "out_dir": str(out_dir),
                "ndjson": str(ndjson) if ndjson else None,
                "raw": out,
                "raw_error": err,
                "exit_code": None,
            }
        if proc.returncode != 0:
            error = _bbot_deps_error(out, err) or (
                f"{spec.label} exited with code {proc.returncode}: "
                f"{err.strip()[-500:] or 'no output'}"
            )
            return {
                "ok": False,
                "error": error,
                "targets": cleaned,
                "out_dir": str(out_dir),
                "ndjson": str(ndjson) if ndjson else None,
                "raw": out,
                "raw_error": err,
                "exit_code": proc.returncode,
            }
        return {
            "ok": True,
            "error": "",
            "targets": cleaned,
            "out_dir": str(out_dir),
            "ndjson": str(ndjson) if ndjson else None,
            "raw": out,
            "raw_error": err,
            "exit_code": proc.returncode,
        }
    except Exception as e:
        return {
            "ok": False,
            "error": f"{spec.label} failed: {e}",
            "targets": cleaned,
            "out_dir": str(out_dir),
            "ndjson": None,
            "raw": "",
            "raw_error": "",
            "exit_code": None,
        }
    finally:
        _cleanup_tmp(tmp_roots)


# ---- TLS certificate harvesting (in-process, no external binary) -----------
#
# For each host:port we open one short-lived TLS connection (optionally via
# the configured SOCKS5 proxy) and decode the presented certificate with
# `cryptography`. Certificates are stored in the tls_certs raw table by the
# router and shown on the TLS Certificates page.


def _is_ip_like(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except Exception:
        return False


def _probe_tls_cert_once(host: str, port: int, timeout: float = 10.0) -> dict:
    """Connect to host:port over TLS and decode the presented certificate.

    Returns a flat record: host, port, ok, subject_cn, subject, issuer,
    serial, sans, not_before, not_after, sha256, error.
    """
    rec = {
        "host": host,
        "port": port,
        "ok": False,
        "subject_cn": "",
        "subject": "",
        "issuer": "",
        "serial": "",
        "sans": "",
        "not_before": "",
        "not_after": "",
        "sha256": "",
        "error": "",
    }
    sock = None
    try:
        try:
            sock = netproxy.socks5_connect(host, port, timeout=timeout)
        except socket.timeout:
            rec["error"] = "timeout"
            return rec
        except OSError:
            rec["error"] = (
                "proxy-error" if netproxy.proxy_settings() else "connect-error"
            )
            return rec
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        server_hostname = None if _is_ip_like(host) else host
        tls = None
        try:
            tls = ctx.wrap_socket(sock, server_hostname=server_hostname)
        except ssl.SSLError as exc:
            reason = (getattr(exc, "reason", "") or "").strip()
            # A bare IP cannot be used as an SNI name; these failures mean
            # the endpoint speaks plaintext (or not TLS at all), not that the
            # certificate is broken.
            if _is_ip_like(host) and reason in (
                "RECORD_LAYER_FAILURE",
                "WRONG_VERSION_NUMBER",
                "UNSUPPORTED_PROTOCOL",
                "UNEXPECTED_EOF_WHILE_READING",
            ):
                rec["error"] = "no-tls"
            else:
                rec["error"] = f"tls-error: {reason or str(exc).strip()}"[:200]
            return rec
        except (OSError, ValueError) as exc:
            rec["error"] = f"tls-error: {str(exc).strip()[:200]}"
            return rec
        try:
            der = tls.getpeercert(binary_form=True) or b""
            if not der:
                rec["error"] = "no-cert"
                return rec
            from cryptography import x509
            from cryptography.hazmat.primitives import hashes

            cert = x509.load_der_x509_certificate(der)
            try:
                san_ext = cert.extensions.get_extension_for_class(
                    x509.SubjectAlternativeName
                ).value
                san_list = san_ext.get_values_for_type(x509.DNSName)
            except Exception:
                san_list = []
            subj_cn = cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
            rec.update(
                ok=True,
                subject_cn=str(subj_cn[0].value) if subj_cn else "",
                subject=cert.subject.rfc4514_string(),
                issuer=cert.issuer.rfc4514_string(),
                serial=str(cert.serial_number),
                sans=", ".join(san_list),
                not_before=cert.not_valid_before_utc.strftime("%Y-%m-%d %H:%M:%S"),
                not_after=cert.not_valid_after_utc.strftime("%Y-%m-%d %H:%M:%S"),
                sha256=cert.fingerprint(hashes.SHA256()).hex(),
            )
        finally:
            if tls is not None:
                try:
                    tls.close()
                except Exception:
                    pass
        return rec
    except Exception as exc:
        rec["error"] = f"tls-error: {str(exc).strip()[:200]}"
        return rec
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass


def run_tls_certs(hosts: list, ports: str) -> dict:
    """Probe every host:port over TLS and decode the presented certificate.

    Runs in-process (no external binary). Returns {"ok", "certs", "raw",
    "raw_error", "exit_code", "error"} where certs is one flat record per
    host:port (see _probe_tls_cert_once).
    """
    hosts = [h for h in (hosts or []) if h]
    if not hosts:
        return {"ok": False, "error": "no hosts to probe", "certs": []}
    port_list: list = []
    for p in (ports or "").split(","):
        p = p.strip()
        if not p:
            continue
        try:
            pn = int(p)
        except ValueError:
            continue
        if 1 <= pn <= 65535 and pn not in port_list:
            port_list.append(pn)
    if not port_list:
        port_list = [443]
    combos = [(h, p) for h in hosts for p in port_list]
    certs: list = []
    hard_errors: list = []
    for host, port in combos:
        rec = _probe_tls_cert_once(host, port)
        certs.append(rec)
        if not rec["ok"] and rec["error"] not in ("no-tls", "timeout"):
            hard_errors.append(f"{host}:{port} {rec['error']}")
    raw_lines = []
    for rec in certs:
        if rec["ok"]:
            raw_lines.append(
                f"{rec['host']}:{rec['port']} CN={rec['subject_cn']} "
                f"issuer={rec['issuer']} serial={rec['serial']} "
                f"valid {rec['not_before']} -> {rec['not_after']} "
                f"sha256={rec['sha256']}"
            )
        else:
            raw_lines.append(f"{rec['host']}:{rec['port']} {rec['error']}")
    ok = any(c["ok"] for c in certs)
    return {
        "ok": ok,
        "certs": certs,
        "raw": "\n".join(raw_lines),
        "raw_error": "\n".join(hard_errors)[:RAW_CAP],
        "exit_code": 0 if ok else 1,
        "error": "" if ok else (
            "no certificates retrieved: " + "; ".join(hard_errors)[:400]
            if hard_errors
            else "no certificates retrieved"
        ),
    }


# ---- VHost brute-force (gobuster vhost against ip:port sockets) -----------
#
# Some services sit on ip:port sockets without public DNS. gobuster's vhost
# mode brute-forces virtual hostnames against a single HTTP(S) endpoint. We
# run one gobuster pass per socket with four layers of filtering:
#   1. baseline: probe the socket with random Host headers and take the
#      dominant (status, size) signature -- the catch-all response;
#   2. gobuster's own baseline comparison (its -q candidates already differ
#      from the IP-hosted response);
#   3. in-process filter: drop candidates whose (status, size) matches our
#      baseline signature (catch-all responses gobuster's baseline missed);
#   4. verification: GET / with Host=candidate vs Host=random; identical
#      status + body SHA-256 means catch-all, drop.
# Result lines are "<fqdn> <ip:port> <status> <size>" (FQDN first) so
# import_subdomains and the discoveries artifact parser accept them.

_VHOST_HTTPS_PORTS = frozenset({443, 8443, 9443, 10443})
_VHOST_PER_SOCKET_TIMEOUT = 240  # seconds; generous for large wordlists
_VHOST_BASELINE_PROBES = 5
_VHOST_PROBE_TIMEOUT = 5.0
_VHOST_PROBE_READ_CAP = 512 * 1024
_VHOST_EXCLUDE_STATUS = "500,502,503,504"
# Verified against gobuster 3.8.2 -q output: "<name> Status: 200 [Size: 242]"
_VHOST_LINE_RE = re.compile(
    r"^(?P<name>\S+)\s+Status:\s+(?P<status>\d{3})\s+\[Size:\s+(?P<size>\d+)\]"
)


def _vhost_empty(error: str = "") -> dict:
    return {
        "ok": False,
        "lines": [],
        "raw": "",
        "raw_error": "",
        "exit_code": None,
        "error": error,
    }


def validate_socket(value: str) -> str:
    """Validate and normalize an 'ip:port' socket (IPv4 or IPv6).

    Accepts '1.2.3.4:8080', '::1:80', or '[::1]:80'. Returns the canonical
    'ip:port' form.
    """
    v = (value or "").strip().lower()
    if not v:
        raise ValueError("socket is required")
    if len(v) > 256:
        raise ValueError("socket too long (max 256 chars)")
    if re.search(r"[\s;&|`$<>()]", v):
        raise ValueError("socket may not contain whitespace or shell metacharacters")
    if v.startswith("["):
        m = re.fullmatch(r"\[([0-9a-f:.]+)\]:(\d{1,5})", v)
        if not m:
            raise ValueError(f"invalid socket (expected [ip]:port): {value!r}")
        ip, port_s = m.group(1), m.group(2)
    else:
        if ":" not in v:
            raise ValueError(f"invalid socket (expected ip:port): {value!r}")
        ip, port_s = v.rsplit(":", 1)
    try:
        ip_obj = ipaddress.ip_address(ip)
    except ValueError:
        raise ValueError(f"invalid IP address in socket: {value!r}")
    try:
        port = int(port_s)
    except ValueError:
        raise ValueError(f"invalid port in socket: {value!r}")
    if not (0 < port < 65536):
        raise ValueError(f"port out of range (1-65535): {value!r}")
    return f"{ip_obj}:{port}"


def _vhost_scheme_for_port(port: int) -> str:
    return "https" if port in _VHOST_HTTPS_PORTS else "http"


def _http_probe(ip: str, port: int, host_header: str, path: str = "/"):
    """One unverified GET with a spoofed Host header. No redirects.

    Mirrors gobuster's -k flag: TLS certificate verification is disabled.
    Returns (status, body_size, body_bytes) or None when the probe fails.
    Bodies longer than _VHOST_PROBE_READ_CAP are truncated (size is the
    number of bytes read, capped at _VHOST_PROBE_READ_CAP + 1).
    """
    conn = None
    try:
        if _vhost_scheme_for_port(port) == "https":
            ctx = ssl._create_unverified_context()
            conn = http.client.HTTPSConnection(
                ip, port, timeout=_VHOST_PROBE_TIMEOUT, context=ctx
            )
        else:
            conn = http.client.HTTPConnection(ip, port, timeout=_VHOST_PROBE_TIMEOUT)
        conn.request(
            "GET",
            path,
            headers={
                "Host": host_header,
                "User-Agent": "Mozilla/5.0 (ReconBubble vhost probe)",
                "Accept": "*/*",
            },
        )
        resp = conn.getresponse()
        body = resp.read(_VHOST_PROBE_READ_CAP + 1)
        return resp.status, len(body), body
    except Exception:
        return None
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def _vhost_baseline(ip: str, port: int):
    """Probe the socket with random Host headers; return the dominant
    (status, size) signature (the catch-all response), or None when no
    probe connected."""
    sigs = []
    for i in range(_VHOST_BASELINE_PROBES):
        r = _http_probe(ip, port, f"probe{i}.reconbubble.invalid")
        if r:
            sigs.append((r[0], r[1]))
    if not sigs:
        return None
    return Counter(sigs).most_common(1)[0][0]


def run_vhost_socket(spec: ToolSpec, sock: str, wordlist_file: str,
                     bin_dir: Path | None = None) -> dict:
    """Brute-force vhost names against a single ip:port socket.

    Returns {ok, lines, raw, raw_error, exit_code, error}; each line in
    `lines` is "<fqdn> <ip:port> <status> <size>" for a verified hit.
    """
    try:
        sock = validate_socket(sock)
    except ValueError as e:
        return _vhost_empty(f"invalid socket: {e}")
    ip, port_s = sock.rsplit(":", 1)
    port = int(port_s)
    bin_path = find_tool("gobuster", spec, bin_dir)
    if not bin_path:
        return _vhost_empty("gobuster is not installed")
    if not Path(wordlist_file).is_file():
        return _vhost_empty(f"wordlist file not found: {wordlist_file}")

    base_sig = _vhost_baseline(ip, port)
    if base_sig is None:
        return _vhost_empty(
            f"socket {sock} did not answer any HTTP probe "
            f"({_VHOST_BASELINE_PROBES} random-Host attempts, "
            f"{_VHOST_PROBE_TIMEOUT:.0f}s timeout)"
        )

    url_host = f"[{ip}]" if ":" in ip else ip
    url = f"{_vhost_scheme_for_port(port)}://{url_host}:{port}"
    argv = [
        str(bin_path), "vhost",
        "-u", url,
        "-w", str(wordlist_file),
        "-t", "50",
        "--timeout", "5s",
        "--exclude-status", _VHOST_EXCLUDE_STATUS,
        "-q", "--ne", "--np", "-k",
    ]
    try:
        try:
            proc = subprocess.Popen(
                argv,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                start_new_session=True,
            )
        except Exception as e:
            return _vhost_empty(f"failed to start gobuster: {e}")
        timed_out = False
        try:
            out, err = proc.communicate(timeout=_VHOST_PER_SOCKET_TIMEOUT)
        except subprocess.TimeoutExpired:
            timed_out = True
            _kill_process_group(proc)
            try:
                out, err = proc.communicate(timeout=10)
            except Exception:
                out, err = "", ""
        out = out or ""
        err = (err or "")[:RAW_CAP]

        # Parse candidates from the -q stream; fall back to a bare first
        # token when a line does not match the verified format.
        cands: list = []
        seen: set = set()
        for line in out.splitlines():
            line = line.strip()
            if not line:
                continue
            m = _VHOST_LINE_RE.match(line)
            if m:
                name = m.group("name").lower().rstrip(".")
                status, size = int(m.group("status")), int(m.group("size"))
            else:
                tok = line.split()[0].lower().rstrip(".")
                if not FQDN_RE.fullmatch(tok):
                    continue
                name, status, size = tok, None, None
            if name in seen:
                continue
            seen.add(name)
            cands.append([name, status, size])

        # Drop candidates whose (status, size) matches the baseline
        # signature: catch-all responses gobuster's baseline missed.
        survivors = [
            c for c in cands
            if c[1] is None or (c[1], c[2]) != base_sig
        ]

        # Verification pass: candidate vs random Host must differ in
        # status or body hash, otherwise it is a catch-all.
        lines: list = []
        for name, _status, _size in survivors:
            cand = _http_probe(ip, port, name)
            if cand is None:
                continue  # no longer answering
            c_status, c_size, c_body = cand
            rnd = _http_probe(
                ip, port, f"rand{random.randint(0, 2**31 - 1)}.reconbubble.invalid"
            )
            if rnd is not None:
                r_status, _r_size, r_body = rnd
                if (
                    c_status == r_status
                    and hashlib.sha256(c_body).hexdigest()
                    == hashlib.sha256(r_body).hexdigest()
                ):
                    continue  # identical to the catch-all response
            elif (c_status, c_size) == base_sig:
                continue  # random probe failed; matches baseline signature
            lines.append(f"{name} {sock} {c_status} {c_size}")

        if timed_out:
            err_msg = (
                f"gobuster vhost timed out after {_VHOST_PER_SOCKET_TIMEOUT}s "
                f"(kept {len(lines)} verified hits)"
            )
        elif proc.returncode != 0 and not cands:
            err_msg = (
                f"gobuster exited with code {proc.returncode}: "
                f"{err.strip()[:300] or 'no output'}"
            )
        else:
            err_msg = ""
        return {
            "ok": not err_msg,
            "lines": lines,
            "raw": out[:RAW_CAP],
            "raw_error": err,
            "exit_code": None if timed_out else proc.returncode,
            "error": err_msg,
        }
    except Exception as e:
        return _vhost_empty(f"gobuster vhost failed: {e}")


# ---- Reverse DNS (dnsx -ptr over selected IPs) ------------------------------
#
# The old subenum workflow ran, per in-scope IP, `dnsx -ptr` against a set of
# public resolvers and imported whatever FQDNs came back. We replicate that
# with a single dnsx call: all IPs go in via stdin, all resolvers via -r, and
# the -resp output lines ("<ip> [PTR] [fqdn]", ANSI-coloured) are parsed into
# "<fqdn> <ip>" artifact lines (FQDN first, for import_subdomains).

REVDNS_RESOLVERS = (
    "1.1.1.1", "1.0.0.1",            # Cloudflare
    "8.8.8.8", "8.8.4.4",            # Google
    "9.9.9.9",                       # Quad9
    "149.112.112.112",               # OpenDNS (Cisco)
    "208.67.222.222", "208.67.220.220",  # OpenDNS (Cisco)
    "94.140.14.14", "94.140.15.15",   # AdGuard
    "8.26.56.26",                    # Hetzner
)
REVDNS_MAX_IPS = 100

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
_PTR_LINE_RE = re.compile(r"^(?P<ip>\S+)\s+\[PTR\]\s+\[(?P<fqdn>[^\]]+)\]")


def validate_ip(value: str) -> str:
    """Validate a single IP literal (IPv4 or IPv6) and return its canonical form.

    Domains, CIDR ranges, and anything containing whitespace or shell
    metacharacters are rejected.
    """
    v = (value or "").strip()
    if not v:
        raise ValueError("IP is required")
    if len(v) > 64:
        raise ValueError("IP too long (max 64 chars)")
    if re.search(r"[\s;&|`$<>()]", v):
        raise ValueError("IP may not contain whitespace or shell metacharacters")
    try:
        return str(ipaddress.ip_address(v))
    except ValueError:
        raise ValueError(
            "invalid IP address (expected an IPv4/IPv6 literal, not a domain "
            f"or CIDR): {value!r}"
        )


def validate_resolvers(value: str) -> str:
    """Validate a comma-separated resolver list and return its canonical form.

    Blank input means "use the built-in resolver set" (REVDNS_RESOLVERS).
    """
    v = (value or "").strip()
    if not v:
        return ",".join(REVDNS_RESOLVERS)
    if len(v) > 512:
        raise ValueError("resolver list too long (max 512 chars)")
    out: list = []
    seen: set = set()
    for tok in v.split(","):
        ip = validate_ip(tok)
        if ip not in seen:
            seen.add(ip)
            out.append(ip)
    if not out:
        raise ValueError("resolver list is empty")
    return ",".join(out)


def _revdns_empty(error: str = "") -> dict:
    return {
        "ok": False,
        "lines": [],
        "raw": "",
        "raw_error": "",
        "exit_code": None,
        "error": error,
    }


def run_rev_dns(spec: ToolSpec, ips: list, resolvers: str, bin_dir: Path | None = None) -> dict:
    """Run dnsx -ptr over a list of IPs fed via stdin.

    All IPs are queried in one process against the given resolver list. Result
    lines are "<fqdn> <ip>" (FQDN first, for import_subdomains); IPs without a
    PTR record produce no line. Returns the same shape as run_vhost_socket
    ({ok, lines, raw, raw_error, exit_code, error}).
    """
    ips = [i for i in (ips or []) if i]
    if not ips:
        return _revdns_empty("no IPs to query")
    resolvers = (resolvers or "").strip() or ",".join(REVDNS_RESOLVERS)
    bin_path = find_tool(spec.name, spec, bin_dir)
    if not bin_path:
        return _revdns_empty(f"{spec.label} is not installed")
    argv = [str(bin_path), "-ptr", "-resp", "-silent", "-r", resolvers]
    stdin_data = "\n".join(ips) + "\n"
    try:
        try:
            proc = subprocess.Popen(
                argv,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                start_new_session=True,
            )
        except Exception as e:
            return _revdns_empty(f"failed to start {spec.label}: {e}")
        timed_out = False
        try:
            out, err = proc.communicate(input=stdin_data, timeout=spec.timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            _kill_process_group(proc)
            try:
                out, err = proc.communicate(timeout=10)
            except Exception:
                out, err = "", ""
        err = (err or "")[:RAW_CAP]
        # dnsx -resp prints "<ip> [PTR] [fqdn]" wrapped in ANSI colour codes.
        clean = _ANSI_RE.sub("", out or "")
        lines: list = []
        seen: set = set()
        for line in clean.splitlines():
            m = _PTR_LINE_RE.match(line.strip())
            if not m:
                continue
            name = m.group("fqdn").strip().lower().rstrip(".")
            if not FQDN_RE.fullmatch(name):
                continue
            entry = f"{name} {m.group('ip')}"
            if entry in seen:
                continue
            seen.add(entry)
            lines.append(entry)
        if timed_out:
            return {
                "ok": False,
                "lines": lines,
                "raw": clean[:RAW_CAP],
                "raw_error": err,
                "exit_code": None,
                "error": (
                    f"{spec.label} timed out after {spec.timeout}s "
                    f"(kept {len(lines)} hits)"
                ),
            }
        if proc.returncode != 0 and not lines:
            return {
                "ok": False,
                "lines": [],
                "raw": clean[:RAW_CAP],
                "raw_error": err,
                "exit_code": proc.returncode,
                "error": (
                    f"{spec.label} exited with code {proc.returncode}: "
                    f"{err.strip()[:500] or 'no output'}"
                ),
            }
        return {
            "ok": True,
            "lines": lines,
            "raw": clean[:RAW_CAP],
            "raw_error": err,
            "exit_code": proc.returncode,
            "error": "",
        }
    except Exception as e:
        return _revdns_empty(f"{spec.label} failed: {e}")


# ---- Built-in (no external binary) tools -----------------------------------
#
# Some "tools" are implemented in-process rather than as user-installed
# binaries. They still return the same {ok, fqdns, raw, raw_error, exit_code,
# error} shape so the job runner, artifact storage, and Discovery Log treat
# them exactly like binary tools.

_WEB_SOURCE_TIMEOUT = 30  # seconds, per source
_WEB_SOURCE_READ_CAP = 2_000_000  # bytes read per source body


def run_web_sources(target: str) -> dict:
    """Built-in passive lookup of crt.sh, crt.name, and urlscan.io.

    Each source is fetched separately and its body passed through extract_fqdns
    (which pulls any FQDN equal-to/under the target out of JSON or HTML alike),
    so one source failing or returning a large body does not truncate or hide
    the others.
    """
    target = validate_target(target)
    sources = {
        "crt.name": f"https://crt.name/v1/search?apex={target}",
        "urlscan.io": (
            f"https://urlscan.io/api/v1/search/?q=domain:{target}&size=10000"
        ),
        "crt.sh": f"https://crt.sh/?q=%25.{target}",
    }
    raw_parts: list = []
    err_parts: list = []
    all_found: list = []
    any_success = False
    for name, url in sources.items():
        try:
            if netproxy.proxy_settings():
                text = netproxy.https_get(
                    url,
                    timeout=_WEB_SOURCE_TIMEOUT,
                    headers={"User-Agent": "Mozilla/5.0 (ReconBubble)"},
                    max_bytes=_WEB_SOURCE_READ_CAP,
                )
            else:
                req = urllib.request.Request(
                    url, headers={"User-Agent": "Mozilla/5.0 (ReconBubble)"}
                )
                with urllib.request.urlopen(
                    req, timeout=_WEB_SOURCE_TIMEOUT
                ) as resp:
                    text = resp.read(_WEB_SOURCE_READ_CAP).decode("utf-8", "ignore")
            found = extract_fqdns(text, target)
            all_found.extend(found)
            any_success = True
            listing = "".join(f"  {f}\n" for f in found) if found else "  (none)\n"
            raw_parts.append(
                f"== {name} == {len(found)} extracted\n{listing}{text[:RAW_CAP]}"
            )
        except Exception as e:
            err_parts.append(f"{name}: {str(e).strip()[:300]}")
    seen: set = set()
    fqdns = [f for f in all_found if not (f in seen or seen.add(f))]
    if fqdns:
        return {
            "ok": True,
            "fqdns": fqdns,
            "raw": "\n\n".join(raw_parts),
            "raw_error": "\n".join(err_parts),
            "exit_code": 0,
            "error": "; ".join(err_parts)[:500] if err_parts else "",
        }
    if any_success:
        # Sources responded but found nothing: a valid empty result, not an error.
        return {
            "ok": True,
            "fqdns": [],
            "raw": "\n\n".join(raw_parts),
            "raw_error": "\n".join(err_parts),
            "exit_code": 0,
            "error": "",
        }
    return {
        "ok": False,
        "fqdns": [],
        "raw": "",
        "raw_error": "\n".join(err_parts),
        "exit_code": None,
        "error": "all web sources failed: " + "; ".join(err_parts)[:400],
    }


def run_builtin(spec: ToolSpec, target: str) -> dict:
    """Dispatch a builtin tool. Returns the same shape as run_tool."""
    if spec.name == "web_sources":
        return run_web_sources(target)
    raise ValueError(f"unknown builtin tool: {spec.name}")

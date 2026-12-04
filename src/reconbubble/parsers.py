from __future__ import annotations
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed
import re, json, mimetypes, subprocess, socket, ipaddress, base64, uuid
from datetime import datetime
from xml.etree import ElementTree as ET
from sqlalchemy.orm import Session
from sqlalchemy import select, text as sql_text
from urllib.parse import urlparse
from .models import (
    Artifact,
    Host,
    Service,
    ServiceEvidence,
    Subdomain,
    Email,
    Document,
    ValidUser,
    Credential,
    SocialMedia,
    WebUrl,
    NameItem,
    DocExtractedName,
    DocExtractedSoftware,
    SmbShare,
    Note,
    CloudItem,
    ServiceFinding,
    WebScreenshot,
    WebParameter,
    RawDnsRecord,
    CodeRepository,
    Technology,
    IPRange,
)
from .nse import upsert_script_result
from .workspace import sha256_file


def resolve_ips(fqdn: str, timeout: float = 5.0) -> list[str]:
    fqdn = fqdn.strip().rstrip(".")
    out = set()
    try:
        for fam in (socket.AF_INET, socket.AF_INET6):
            try:
                # NB: getaddrinfo() takes no timeout argument; a hung lookup
                # blocks this worker only (concurrency is bounded by the pool).
                infos = socket.getaddrinfo(
                    fqdn, None, family=fam, type=socket.SOCK_STREAM,
                )
            except Exception:
                continue
            for info in infos:
                ip = info[4][0]
                if ip:
                    out.add(ip)
    except Exception:
        pass
    return sorted(out)


def resolve_ips_concurrent(
    fqdns: list[str], max_workers: int = 16, timeout: float = 5.0
) -> dict[str, list[str]]:
    """Resolve IPs for multiple FQDNs concurrently.

    Returns dict mapping fqdn -> list of resolved IPs.
    Failed resolutions map to an empty list.
    """
    unique = list({f.strip().rstrip(".") for f in fqdns if f.strip()})
    results: dict[str, list[str]] = {}
    if not unique:
        return results

    def _resolve(fqdn: str) -> tuple[str, list[str]]:
        try:
            ips = resolve_ips(fqdn, timeout=timeout)
            return (fqdn, ips)
        except Exception:
            return (fqdn, [])

    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = {pool.submit(_resolve, fqdn): fqdn for fqdn in unique}
        for fut in as_completed(futures):
            fqdn, ips = fut.result()
            results[fqdn] = ips
    return results


def link_host_domain(session: Session, host_id: int, fqdn: str, commit: bool = True) -> None:
    fqdn = hostname_as_domain(fqdn)
    if not fqdn:
        return
    sub = session.scalar(select(Subdomain).where(Subdomain.fqdn == fqdn))
    if not sub:
        sub = Subdomain(fqdn=fqdn, root_domain=root_domain_guess(fqdn))
        session.add(sub)
        session.flush()
        session.refresh(sub)
    session.execute(
        sql_text(
            "INSERT OR IGNORE INTO host_subdomains(host_id, subdomain_id, created_at) "
            "VALUES (:hid, :sid, :ts)"
        ),
        {"hid": host_id, "sid": sub.id, "ts": datetime.utcnow().isoformat()},
    )
    if commit:
        session.commit()
    else:
        session.flush()


DOMAIN_RE = re.compile(
    r"(?i)^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+\.?$"
)


def root_domain_guess(fqdn: str) -> str:
    parts = fqdn.strip(".").split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else fqdn.strip(".")


def hostname_as_domain(value: str) -> str:
    v = (value or "").strip().lower().rstrip(".")
    if not v or "." not in v:
        return ""
    try:
        ipaddress.ip_address(v)
        return ""
    except ValueError:
        pass
    if v.endswith(".arpa"):
        return ""
    if not DOMAIN_RE.match(v):
        return ""
    return v


def _like_escape(value: str) -> str:
    """Escape LIKE wildcards (\\, %, _) for literal user-input searches."""
    return (value or "").replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def split_domain_user(value: str) -> tuple[str, str]:
    """Split a credential username into (domain, username).

    Backslash always splits (Windows `domain\\user` form). Slash only splits
    when the left side looks like a dotted domain, so values such as
    `NinjaRMM/AgentKey` are preserved as a single literal username.
    """
    v = (value or "").strip()
    if "\\" in v:
        domain, user = v.rsplit("\\", 1)
        return domain.strip(), user.strip()
    if "/" in v:
        left, user = v.rsplit("/", 1)
        if DOMAIN_RE.match(left.strip()):
            return left.strip(), user.strip()
    return "", v


def upsert_artifact(session: Session, type_: str, stored_path: Path) -> Artifact:
    h = sha256_file(stored_path)
    art = Artifact(
        type=type_, filename=stored_path.name, stored_path=str(stored_path), sha256=h
    )
    session.add(art)
    session.commit()
    session.refresh(art)
    return art


def upsert_host(
    session: Session, ip: str, hostname: str = "", os_guess: str = ""
) -> Host:
    """Create host if needed; otherwise merge fields. Host uniqueness is by IP."""
    ip = (ip or "").strip()
    hostname = (hostname or "").strip()
    os_guess = (os_guess or "").strip()
    if not ip:
        raise ValueError("ip is required")
    db_host = session.scalar(select(Host).where(Host.ip == ip))
    if not db_host:
        db_host = Host(ip=ip, hostname=hostname, os_guess=os_guess)
        session.add(db_host)
        session.flush()
        hn_domain = hostname_as_domain(hostname)
        if hn_domain:
            link_host_domain(session, db_host.id, hn_domain, commit=False)
        session.commit()
        session.refresh(db_host)
        return db_host

    # Merge only if we have new info
    if hostname and not db_host.hostname:
        db_host.hostname = hostname
    if os_guess and not db_host.os_guess:
        db_host.os_guess = os_guess
    hn_domain = hostname_as_domain(db_host.hostname or hostname)
    if hn_domain:
        link_host_domain(session, db_host.id, hn_domain, commit=False)
    session.commit()
    return db_host


def import_subdomains(session: Session, artifact: Artifact, path: Path) -> int:
    count = 0
    new_subs: list[str] = []
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        s = s.split()[0].strip().rstrip(".")
        if not DOMAIN_RE.match(s):
            continue
        if session.scalar(select(Subdomain).where(Subdomain.fqdn == s)):
            continue
        sub_obj = Subdomain(fqdn=s, root_domain=root_domain_guess(s))
        session.add(sub_obj)
        new_subs.append(s)
        count += 1
        session.commit()
        session.refresh(sub_obj)

    # Concurrent DNS resolution for all new subdomains
    if new_subs:
        ip_map = resolve_ips_concurrent(new_subs)
        for fqdn, ips in ip_map.items():
            for ip in ips:
                try:
                    h = upsert_host(session, ip, "", "")
                    link_host_domain(session, h.id, fqdn)
                except Exception:
                    continue
    session.commit()
    return count


def import_emails(session: Session, artifact: Artifact, path: Path) -> int:
    count = 0
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        s = s.split()[0].strip().strip(",;")
        if "@" not in s:
            continue
        local, dom = s.split("@", 1)
        dom = dom.strip().lower().strip(".")
        s = f"{local}@{dom}"
        if session.scalar(select(Email).where(Email.email == s)):
            continue
        session.add(Email(email=s, domain=dom))
        count += 1
    session.commit()
    return count


def import_names(session: Session, artifact: Artifact, path: Path) -> int:
    count = 0
    seen = set()
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        parts = s.split()
        if len(parts) < 2:
            continue
        if len(parts) == 2:
            first_name, middle_name, last_name = parts[0], "", parts[1]
        elif len(parts) == 3:
            first_name, middle_name, last_name = parts
        else:
            first_name = parts[0]
            middle_name = " ".join(parts[1:-1])
            last_name = parts[-1]
        first_name = first_name.strip().title()
        middle_name = middle_name.strip().title() if middle_name else ""
        last_name = last_name.strip().title()
        key = (first_name.lower(), middle_name.lower(), last_name.lower())
        if key in seen:
            continue
        existing = session.scalar(
            select(NameItem).where(
                NameItem.first_name.ilike(_like_escape(first_name), escape="\\"),
                NameItem.middle_name.ilike(_like_escape(middle_name) if middle_name else "%", escape="\\"),
                NameItem.last_name.ilike(_like_escape(last_name), escape="\\"),
            )
        )
        if existing:
            continue
        seen.add(key)
        session.add(NameItem(first_name=first_name, middle_name=middle_name, last_name=last_name))
        count += 1
    session.commit()
    return count


DOC_NAME_FIELDS = {
    "author",
    "creator",
    "lastmodifiedby",
    "lastsaveby",
    "manager",
    "owner",
    "editor",
    "preparer",
    "contributor",
    "artist",
    "photographer",
    "publisher",
    "documentauthor",
    "lastprintdate",
    "dc_creator",
    "xmp_creator",
    "exif_artist",
    "iptc_byline",
    "iptc_byline_title",
    "xmp_creator",
    "pdf_author",
    "doc_author",
}


def _looks_like_name(value: str) -> bool:
    v = (value or "").strip()
    if not v or len(v) < 3:
        return False
    if "@" in v:
        return False
    parts = v.split()
    if len(parts) < 2:
        return False
    for p in parts:
        if len(p) < 2:
            return False
    lower = v.lower()
    not_name = {
        "unknown", "anonymous", "none", "system", "administrator",
        "root", "user", "temp", "default", "microsoft", "company",
        "organization", "untitled", "document", "word document",
    }
    if lower in not_name:
        return False
    return True


def _meta_get(meta: dict, field: str) -> str | None:
    """Case-insensitive lookup in metadata dict."""
    fl = field.lower()
    for k, v in meta.items():
        if k.lower() == fl:
            return v if isinstance(v, str) else str(v)
    return None


DOC_SOFTWARE_FIELDS = {
    "producer",
    "creator_tool",
    "application",
    "software",
    "program",
    "generator",
    "xmp_tool",
    "pdfa_part",
    "appversion",
    "exif_software",
    "iptc_software",
    "xmp_software",
    "source",
    "engineer",
    "createdby",
}


def extract_doc_software(session: Session, meta_fields: set[str] | None = None) -> int:
    if meta_fields is None:
        meta_fields = DOC_SOFTWARE_FIELDS
    target_fields = meta_fields & DOC_SOFTWARE_FIELDS
    if not target_fields:
        return 0
    documents = session.execute(select(Document)).scalars().all()
    count = 0
    seen = set()
    for doc in documents:
        meta = {}
        if doc.meta_json:
            try:
                meta = json.loads(doc.meta_json)
            except Exception:
                pass
        if not meta:
            continue
        source = doc.title or ""
        for field in target_fields:
            val = _meta_get(meta, field)
            if not val:
                continue
            val = val.strip()
            if len(val) < 2 or len(val) > 200:
                continue
            norm = val.strip()
            key = (norm.lower(), field.lower(), doc.id)
            if key in seen:
                continue
            existing = session.scalar(
                select(DocExtractedSoftware).where(
                    DocExtractedSoftware.software == norm,
                    DocExtractedSoftware.meta_field == field,
                    DocExtractedSoftware.document_id == doc.id,
                )
            )
            if existing:
                continue
            seen.add(key)
            session.add(DocExtractedSoftware(
                software=norm,
                meta_field=field,
                document_id=doc.id,
                source_file=source,
            ))
            count += 1
    session.commit()
    return count


def extract_doc_names(session: Session, meta_fields: set[str] | None = None) -> int:
    if meta_fields is None:
        meta_fields = DOC_NAME_FIELDS
    target_fields = meta_fields & DOC_NAME_FIELDS
    if not target_fields:
        return 0
    documents = session.execute(select(Document)).scalars().all()
    count = 0
    seen = set()
    name_seen = set()
    for doc in documents:
        meta = {}
        if doc.meta_json:
            try:
                meta = json.loads(doc.meta_json)
            except Exception:
                pass
        if not meta:
            continue
        source = doc.title or ""
        for field in target_fields:
            val = _meta_get(meta, field)
            if not val or not _looks_like_name(val):
                continue
            norm = val.strip().title()
            key = (norm.lower(), field.lower(), doc.id)
            if key in seen:
                continue
            existing = session.scalar(
                select(DocExtractedName).where(
                    DocExtractedName.name == norm,
                    DocExtractedName.meta_field == field,
                    DocExtractedName.document_id == doc.id,
                )
            )
            if existing:
                continue
            seen.add(key)
            session.add(DocExtractedName(
                name=norm,
                meta_field=field,
                document_id=doc.id,
                source_file=source,
            ))
            count += 1
            parts = norm.split()
            if len(parts) == 2:
                first_name, middle_name, last_name = parts[0], "", parts[1]
            elif len(parts) == 3:
                first_name, middle_name, last_name = parts
            elif len(parts) > 3:
                first_name = parts[0]
                middle_name = " ".join(parts[1:-1])
                last_name = parts[-1]
            else:
                continue
            name_key = (first_name.lower(), middle_name.lower(), last_name.lower())
            if name_key in name_seen:
                continue
            existing_name = session.scalar(
                select(NameItem).where(
                    NameItem.first_name.ilike(_like_escape(first_name), escape="\\"),
                    NameItem.middle_name.ilike(_like_escape(middle_name) if middle_name else "%", escape="\\"),
                    NameItem.last_name.ilike(_like_escape(last_name), escape="\\"),
                )
            )
            if not existing_name:
                name_seen.add(name_key)
                session.add(NameItem(first_name=first_name, middle_name=middle_name, last_name=last_name))
    session.commit()
    return count


def _salvage_truncated_nmap_root(path: Path):
    """Recover complete <host> blocks from a truncated nmap XML (interrupted scan).

    Returns the root Element if the file is a truncated nmap XML with at least one
    complete host, else None. A truncated file is one cut off before its closing
    </nmaprun> tag (nmap was interrupted mid-write).
    """
    try:
        data = path.read_bytes().decode("utf-8", "replace")
    except OSError:
        return None
    if "</nmaprun>" in data:
        return None  # not a truncation; malformed for another reason
    i = data.rfind("</host>")
    if i == -1:
        return None  # no complete host blocks to recover
    fixed = data[: i + len("</host>")] + "\n</nmaprun>\n"
    try:
        return ET.fromstring(fixed)
    except ET.ParseError:
        return None


def import_nmap_xml(session: Session, artifact: Artifact, path: Path) -> dict:
    note = None
    try:
        root = ET.parse(path).getroot()
    except ET.ParseError as e:
        root = _salvage_truncated_nmap_root(path)
        if root is None:
            raise ValueError(
                "Invalid Nmap XML - not well-formed and no complete hosts could be recovered. "
                "The scan may have failed or been interrupted, or the wrong file was selected. "
                "Re-run nmap with -oX scan.xml (or -oA name) and upload the .xml "
                "(it must start with <nmaprun>)."
            ) from e
        note = (
            f"Recovered {len(root.findall('host'))} hosts from a truncated nmap XML "
            "(scan interrupted); the original file was incomplete."
        )
    if root.tag != "nmaprun":
        raise ValueError(
            f"Not a Nmap XML file - root element is <{root.tag}>, expected <nmaprun>. "
            "Upload the file nmap wrote with -oX."
        )
    total_hosts = len(root.findall("host"))
    host_count = service_count = evidence_count = nse_count = 0
    batch = 50
    processed = 0
    for host in root.findall("host"):
        addr = host.find("address")
        if addr is None:
            continue
        ip = addr.get("addr", "")
        if not ip:
            continue
        raw_hostnames = []
        for hn in host.findall("hostnames/hostname"):
            hn_name = (hn.get("name") or "").strip()
            if hn_name:
                raw_hostnames.append(hn_name)
        hostname = raw_hostnames[0] if raw_hostnames else ""
        valid_hostnames = []
        for hn_name in raw_hostnames:
            hn_domain = hostname_as_domain(hn_name)
            if hn_domain and hn_domain not in valid_hostnames:
                valid_hostnames.append(hn_domain)
        os_guess = ""
        osmatch = host.find("os/osmatch")
        if osmatch is not None:
            os_guess = osmatch.get("name", "") or ""

        db_host = session.scalar(select(Host).where(Host.ip == ip))
        if not db_host:
            db_host = Host(ip=ip, hostname=hostname, os_guess=os_guess)
            session.add(db_host)
            session.flush()
            host_count += 1
        else:
            if hostname and not db_host.hostname:
                db_host.hostname = hostname
            if os_guess and not db_host.os_guess:
                db_host.os_guess = os_guess

        # Link host to valid FQDN hostnames, creating subdomains when needed
        for hn_domain in valid_hostnames:
            try:
                link_host_domain(session, db_host.id, hn_domain, commit=False)
            except Exception as e:
                print(f"[Nmap] Error linking host {ip} to subdomains: {e}")

        for p in host.findall("ports/port"):
            proto = p.get("protocol", "tcp")
            portid = int(p.get("portid", "0") or 0)
            st = p.find("state")
            state_s = st.get("state", "unknown") if st is not None else "unknown"
            svc = p.find("service")
            service_name = svc.get("name", "") if svc is not None else ""
            product = svc.get("product", "") if svc is not None else ""
            version = svc.get("version", "") if svc is not None else ""
            extrainfo = svc.get("extrainfo", "") if svc is not None else ""

            db_svc = session.scalar(
                select(Service).where(
                    Service.host_id == db_host.id,
                    Service.port == portid,
                    Service.proto == proto,
                )
            )
            if not db_svc:
                db_svc = Service(
                    host_id=db_host.id,
                    port=portid,
                    proto=proto,
                    state=state_s,
                    service_name=service_name,
                    product=product,
                    version=version,
                    extra_info=extrainfo,
                )
                session.add(db_svc)
                session.flush()
                service_count += 1
            else:
                db_svc.state = state_s or db_svc.state
                if service_name and not db_svc.service_name:
                    db_svc.service_name = service_name
                if product and not db_svc.product:
                    db_svc.product = product
                if version and not db_svc.version:
                    db_svc.version = version
                if extrainfo and not db_svc.extra_info:
                    db_svc.extra_info = extrainfo

            outputs = []
            for script in p.findall("script"):
                sid = script.get("id", "")
                out = script.get("output", "") or ""
                if sid or out:
                    outputs.append(f"[{sid}] {out}".strip())
                nse_count += upsert_script_result(
                    session, db_host.id, db_svc.id, artifact.id, script
                )

            header = f"{db_host.ip} {portid}/{proto} {state_s} {service_name} {product} {version} {extrainfo}".strip()
            raw = header + ("\n" + "\n".join(outputs) if outputs else "")
            if raw.strip():
                session.add(
                    ServiceEvidence(
                        service_id=db_svc.id, artifact_id=artifact.id, raw_output=raw
                    )
                )
                evidence_count += 1

        # Host-level <hostscript> results attach to the host with
        # service_id NULL.
        for hscript in host.findall("hostscript"):
            for script in hscript.findall("script"):
                nse_count += upsert_script_result(
                    session, db_host.id, None, artifact.id, script
                )

        processed += 1
        if processed % batch == 0:
            session.commit()
    session.commit()
    result = {
        "hosts_added": host_count,
        "services_added": service_count,
        "evidence_added": evidence_count,
        "total_hosts": total_hosts,
        "nse_results": nse_count,
    }
    if note:
        result["notice"] = note
    return result


def import_document(session: Session, artifact: Artifact, path: Path) -> int:
    sha = sha256_file(path)
    mime, _ = mimetypes.guess_type(path.name)
    mime = mime or "application/octet-stream"
    size = path.stat().st_size
    title = path.stem

    def _is_generic_doc_title(v: str) -> bool:
        t = (v or "").strip().lower()
        if not t:
            return True
        generic = {
            "word document",
            "document",
            "microsoft word document",
            "untitled",
        }
        return t in generic

    # Start with exiftool metadata (safe)
    try:
        meta = exiftool_json(path) or {}
    except Exception as e:
        meta = {"exiftool_error": str(e)}

    try:
        if path.suffix.lower() == ".pdf":
            from PyPDF2 import PdfReader

            r = PdfReader(str(path))
            info = r.metadata
            if info:
                meta.update(
                    {k.strip("/"): str(v) for k, v in info.items() if v is not None}
                )
                if meta.get("Title"):
                    title = meta["Title"]

        elif path.suffix.lower() == ".docx":
            import docx

            d = docx.Document(str(path))
            cp = d.core_properties
            meta.update(
                {
                    "author": cp.author or "",
                    "created": cp.created.isoformat() if cp.created else "",
                    "modified": cp.modified.isoformat() if cp.modified else "",
                    "title": cp.title or "",
                }
            )
            if cp.title and not _is_generic_doc_title(cp.title):
                title = cp.title

    except Exception as e:
        meta["metadata_error"] = str(e)

    # Create the Document row so we can store both meta_json + exif_json
    doc = Document(
        artifact_id=artifact.id,
        title=title[:255],
        mime=mime[:128],
        size_bytes=size,
        sha256=sha,
        meta_json=json.dumps(meta, ensure_ascii=False),
        exif_json=json.dumps(
            meta, ensure_ascii=False
        ),  # full exiftool+enriched metadata
    )

    session.add(doc)
    session.commit()
    return 1


def exiftool_json(path: Path, timeout: int = 10) -> dict:
    """
    Run exiftool and return parsed JSON metadata.
    Returns {} if exiftool isn't installed or errors.
    """
    try:
        proc = subprocess.run(
            ["exiftool", "-j", "-n", str(path)],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError:
        # exiftool not installed
        return {}
    except subprocess.TimeoutExpired:
        return {"_error": "exiftool timeout"}

    if proc.returncode != 0:
        return {"_error": proc.stderr.strip() or "exiftool failed"}

    try:
        data = json.loads(proc.stdout)
        # exiftool returns a list of dicts
        return data[0] if isinstance(data, list) and data else {}
    except Exception:
        return {"_error": "failed to parse exiftool output"}


def import_ad_users(session: Session, artifact: Artifact, path: Path) -> int:
    count = 0
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        s = s.split()[0].strip()
        if not s:
            continue
        domain, username = split_domain_user(s)
        existing = session.scalar(select(NameItem).where(NameItem.ad_username == username))
        if existing:
            if domain and not existing.domain:
                existing.domain = domain
            continue
        session.add(NameItem(first_name="", middle_name="", last_name="", ad_username=username, domain=domain))
        count += 1
    session.commit()
    return count


def import_names_emails(session: Session, artifact: Artifact, path: Path) -> int:
    count = 0
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        s = s.split()[0].strip()
        if not s or "@" not in s:
            continue
        existing = session.scalar(select(NameItem).where(NameItem.email == s))
        if existing:
            continue
        session.add(NameItem(first_name="", middle_name="", last_name="", email=s))
        count += 1
    session.commit()
    return count


def import_creds_to_names(session: Session, artifact: Artifact, path: Path) -> dict:
    """Parse username:password lines into NameItem records with conflict detection.

    Formats: username:password, domain\\username:password, domain/username:password
    Returns dict with added, updated, skipped, conflicts, unmatched.
    """
    added = 0
    updated = 0
    skipped = 0
    unmatched: list[str] = []
    conflicts: list[dict] = []

    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if ":" not in s:
            unmatched.append(s)
            continue

        raw_user, pass_ = s.rsplit(":", 1)
        raw_user = raw_user.strip()
        pass_ = pass_.strip()
        if not raw_user:
            unmatched.append(s)
            continue

        domain, username = split_domain_user(raw_user)

        if not username:
            unmatched.append(s)
            continue

        if domain:
            domain_match = session.scalar(
                select(NameItem).where(
                    NameItem.ad_username.ilike(_like_escape(username), escape="\\"),
                    NameItem.domain.ilike(_like_escape(domain), escape="\\"),
                )
            )
            if domain_match:
                if not domain_match.password:
                    domain_match.password = pass_
                    updated += 1
                else:
                    conflicts.append({
                        "line": s,
                        "username": username,
                        "domain": domain,
                        "password": pass_,
                        "existing": [
                            {"id": domain_match.id, "ad_username": domain_match.ad_username, "domain": domain_match.domain or ""}
                        ],
                    })
            else:
                session.add(NameItem(
                    first_name="",
                    middle_name="",
                    last_name="",
                    ad_username=username,
                    domain=domain,
                    password=pass_,
                ))
                added += 1
        else:
            matched = session.scalars(
                select(NameItem).where(NameItem.ad_username.ilike(_like_escape(username), escape="\\"))
            ).all()

            if len(matched) == 1:
                if not matched[0].password:
                    matched[0].password = pass_
                    updated += 1
                else:
                    conflicts.append({
                        "line": s,
                        "username": username,
                        "domain": domain,
                        "password": pass_,
                        "existing": [
                            {"id": m.id, "ad_username": m.ad_username, "domain": m.domain or ""}
                            for m in matched
                        ],
                    })
            elif matched:
                conflicts.append({
                    "line": s,
                    "username": username,
                    "domain": domain,
                    "password": pass_,
                    "existing": [
                        {"id": m.id, "ad_username": m.ad_username, "domain": m.domain or ""}
                        for m in matched
                    ],
                })
            else:
                session.add(NameItem(
                    first_name="",
                    middle_name="",
                    last_name="",
                    ad_username=username,
                    domain=domain,
                    password=pass_,
                ))
                added += 1

    session.commit()
    return {
        "added": added,
        "updated": updated,
        "skipped": skipped,
        "unmatched": unmatched,
        "conflicts": conflicts,
    }


def import_web_urls(session: Session, artifact: Artifact, path: Path) -> int:
    count = 0
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        url = line.strip()
        if not url or url.startswith("#"):
            continue
        url = url.split()[0].strip().rstrip("/")
        if not url:
            continue
        try:
            existing = session.scalar(select(WebUrl).where(WebUrl.url == url))
            if existing:
                continue
        except Exception:
            pass
        domain = ""
        try:
            from urllib.parse import urlparse

            parsed = urlparse(url)
            domain = parsed.netloc.lower()
        except Exception:
            pass
        try:
            session.add(WebUrl(url=url, domain=domain))
            session.flush()
            count += 1
        except Exception as e:
            print(f"[URLs] Error adding {url}: {e}")
            session.rollback()
            continue
    session.commit()
    return count


def import_prowl_phase1(session: Session, artifact: Artifact, path: Path) -> int:
    import json
    from sqlalchemy import text

    count = 0
    try:
        content = path.read_text(encoding="utf-8", errors="ignore")
        data = json.loads(content)
    except json.JSONDecodeError as e:
        raise ValueError(f"Invalid JSON format in Prowler file: {e}")
    except Exception as e:
        raise ValueError(f"Error reading Prowler file: {e}")

    if not isinstance(data, dict):
        raise ValueError("Prowler JSON must be a dictionary with 'domains' key")

    domains_data = data.get("domains", {})
    if not domains_data:
        raise ValueError("No 'domains' found in Prowler JSON file")

    total = len(domains_data)
    print(f"[Prowler] Importing {total} domains...")

    # Phase 1: Collect FQDNs and build subdomain records (no DNS yet)
    fqdn_order: list[tuple[str, dict, Subdomain]] = []
    fqdns_to_resolve: list[str] = []
    try:
        for i, (fqdn, info) in enumerate(domains_data.items()):
            if i > 0 and i % 50 == 0:
                print(f"[Prowler] Processed {i}/{total}...")

            fqdn = fqdn.lower().strip().rstrip(".")
            if not fqdn:
                continue

            # Extract root domain
            parts = fqdn.split(".")
            root_domain = ".".join(parts[-2:]) if len(parts) > 1 else fqdn

            # Get Prowler info - deduplicate IPs
            prowl_ips_raw = info.get("ips", [])
            prowl_ips_list = (
                list(set([ip for ip in prowl_ips_raw if ip])) if prowl_ips_raw else []
            )
            prowl_ips = ",".join(prowl_ips_list)
            prowl_registrar = info.get("registrar", "")
            prowl_netblocks_raw = info.get("netblocks", [])
            prowl_netblocks_list = (
                list(set([nb for nb in prowl_netblocks_raw if nb]))
                if prowl_netblocks_raw
                else []
            )
            prowl_netblocks = ",".join(prowl_netblocks_list)

            # Check if subdomain exists
            sub = session.scalar(select(Subdomain).where(Subdomain.fqdn == fqdn))
            if sub:
                sub.prowl_ips = prowl_ips
                sub.prowl_registrar = prowl_registrar
                sub.prowl_netblocks = prowl_netblocks
            else:
                sub = Subdomain(
                    fqdn=fqdn,
                    root_domain=root_domain,
                    prowl_ips=prowl_ips,
                    prowl_registrar=prowl_registrar,
                    prowl_netblocks=prowl_netblocks,
                )
                session.add(sub)
                session.flush()
            count += 1
            fqdn_order.append((fqdn, info, sub))
            fqdns_to_resolve.append(fqdn)

        session.commit()

        # Phase 2: Concurrent DNS resolution for all FQDNs
        if fqdns_to_resolve:
            print(f"[Prowler] Resolving IPs for {len(fqdns_to_resolve)} FQDNs...")
            ip_map = resolve_ips_concurrent(fqdns_to_resolve)
            print(f"[Prowler] DNS resolution complete.")
        else:
            ip_map = {}

        # Phase 3: Link hosts using resolved + Prowler IPs
        for fqdn, info, sub in fqdn_order:
            all_ips = set(info.get("ips", []))
            resolved = ip_map.get(fqdn, [])
            all_ips.update(ip for ip in resolved if ip)

            for ip in all_ips:
                try:
                    host = session.scalar(select(Host).where(Host.ip == ip))
                    if not host:
                        host = Host(ip=ip)
                        session.add(host)
                        session.flush()

                    exists = session.execute(
                        sql_text(
                            "SELECT 1 FROM host_subdomains WHERE host_id = :hid AND subdomain_id = :sid"
                        ),
                        {"hid": host.id, "sid": sub.id},
                    ).fetchone()
                    if not exists:
                        session.execute(
                            sql_text(
                                "INSERT INTO host_subdomains (host_id, subdomain_id) VALUES (:hid, :sid)"
                            ),
                            {"hid": host.id, "sid": sub.id},
                        )
                except Exception as e:
                    print(f"[Prowler] Error linking host {ip}: {e}")
                    continue

        session.commit()
        print(f"[Prowler] Import complete: {count} domains processed")
        return count
    except Exception as e:
        session.rollback()
        raise ValueError(f"Prowler import failed: {e}")


def import_zone_transfers(session: Session, artifact: Artifact, path: Path) -> int:
    import json
    from sqlalchemy import text

    count = 0
    try:
        content = path.read_text(encoding="utf-8", errors="ignore")
        data = json.loads(content)
    except json.JSONDecodeError as e:
        raise ValueError(f"Invalid JSON format in zone transfer file: {e}")
    except Exception as e:
        raise ValueError(f"Error reading zone transfer file: {e}")

    if not isinstance(data, dict):
        raise ValueError("Zone transfer JSON must be a dictionary with 'results' key")

    results = data.get("results", [])
    if not results:
        raise ValueError("No 'results' found in zone transfer JSON file")

    print(f"[Zone Transfer] Importing {len(results)} domain results...")

    for item in results:
        domain = item.get("domain", "")
        if not domain:
            continue

        nameservers = item.get("nameservers", {})
        for ns, status in nameservers.items():
            # Check if already exists
            existing = session.execute(
                text(
                    "SELECT id FROM dns_zone_transfers WHERE domain = :d AND nameserver = :ns"
                ),
                {"d": domain, "ns": ns},
            ).fetchone()

            if not existing:
                from datetime import datetime

                session.execute(
                    text(
                        "INSERT INTO dns_zone_transfers (domain, nameserver, status, created_at) VALUES (:d, :ns, :st, :ts)"
                    ),
                    {"d": domain, "ns": ns, "st": status, "ts": datetime.utcnow()},
                )
                count += 1

    session.commit()
    print(f"[Zone Transfer] Import complete: {count} records")
    return count


def import_smtp(session: Session, artifact: Artifact, path: Path) -> int:
    import json
    from sqlalchemy import text
    from datetime import datetime

    count = 0
    try:
        content = path.read_text(encoding="utf-8", errors="ignore")
        data = json.loads(content)
    except json.JSONDecodeError as e:
        raise ValueError(f"Invalid JSON format in SMTP file: {e}")
    except Exception as e:
        raise ValueError(f"Error reading SMTP file: {e}")

    if not isinstance(data, dict):
        raise ValueError("SMTP JSON must be a dictionary with 'results' key")

    results = data.get("results", [])
    if not results:
        raise ValueError("No 'results' found in SMTP JSON file")

    print(f"[SMTP] Importing {len(results)} SMTP scan results...")

    for item in results:
        mx_host = item.get("mx_host", "")
        if not mx_host:
            continue

        vrfy = item.get("vrfy", "")
        expn = item.get("expn", "")
        rcpt = item.get("rcpt", "")

        # Check if already exists
        existing = session.execute(
            text("SELECT id FROM smtp_scans WHERE mx_host = :mx"), {"mx": mx_host}
        ).fetchone()

        if not existing:
            session.execute(
                text(
                    "INSERT INTO smtp_scans (mx_host, vrfy, expn, rcpt, created_at) VALUES (:mx, :vrfy, :expn, :rcpt, :ts)"
                ),
                {
                    "mx": mx_host,
                    "vrfy": vrfy,
                    "expn": expn,
                    "rcpt": rcpt,
                    "ts": datetime.utcnow(),
                },
            )
            count += 1

    session.commit()
    print(f"[SMTP] Import complete: {count} records")
    return count


_SOCIAL_HOSTS = {
    "twitter.com": "twitter",
    "x.com": "twitter",
    "instagram.com": "instagram",
    "facebook.com": "facebook",
    "linkedin.com": "linkedin",
    "github.com": "github",
    "gitlab.com": "gitlab",
    "youtube.com": "youtube",
    "tiktok.com": "tiktok",
    "t.me": "telegram",
}

_REPO_HOSTS = {
    "github.com": "github",
    "gitlab.com": "gitlab",
    "bitbucket.org": "bitbucket",
}


def import_bbot(session: Session, artifact: Artifact, path: Path) -> dict:
    """Import BBOT NDJSON output (output.json) into all mapped categories.

    One upload populates subdomains, hosts, services, URLs, emails, users
    (NameItem), social, cloud items/buckets, findings, notes, technologies,
    web parameters, raw DNS records, repositories, IP ranges and
    screenshots.  Events whose host cannot be resolved inline are queued and
    batch-resolved with concurrent DNS after the first pass.
    """
    content = path.read_text(encoding="utf-8", errors="ignore")
    lines = content.splitlines()

    counts = {
        "subdomains": 0,
        "hosts": 0,
        "services": 0,
        "urls": 0,
        "emails": 0,
        "users": 0,
        "social": 0,
        "cloud_items": 0,
        "buckets": 0,
        "findings": 0,
        "notes": 0,
        "technologies": 0,
        "web_parameters": 0,
        "dns_records": 0,
        "repositories": 0,
        "ip_ranges": 0,
        "screenshots": 0,
    }
    conflicts: list[str] = []
    pending: list[dict] = []
    source_name = artifact.filename

    def _conflict(msg: str) -> None:
        if len(conflicts) < 20:
            conflicts.append(msg)

    def _is_ip(value: str) -> bool:
        try:
            ipaddress.ip_address((value or "").strip())
            return True
        except ValueError:
            return False

    def _to_int(value) -> int:
        try:
            return int(value)
        except (TypeError, ValueError):
            return 0

    def _norm_severity(value) -> str:
        v = str(value or "").strip().lower()
        return v if v in ("critical", "high", "medium", "low", "info") else "info"

    def _event_ip(data: dict) -> str:
        """First resolvable IP for the event (resolved_hosts, else host)."""
        for ip in data.get("resolved_hosts") or []:
            ip = (ip or "").strip()
            if _is_ip(ip):
                return ip
        host = (data.get("host") or "").strip().lower().rstrip(".")
        return host if _is_ip(host) else ""

    def _sub_upsert(fqdn: str) -> Subdomain:
        sub = session.scalar(select(Subdomain).where(Subdomain.fqdn == fqdn))
        if not sub:
            sub = Subdomain(fqdn=fqdn, root_domain=root_domain_guess(fqdn))
            session.add(sub)
            session.flush()
            counts["subdomains"] += 1
        return sub

    def _host_upsert(ip: str, hostname: str = "") -> Host:
        h = session.scalar(select(Host).where(Host.ip == ip))
        if not h:
            h = Host(ip=ip, hostname=hostname)
            session.add(h)
            session.flush()
            counts["hosts"] += 1
        elif hostname and not h.hostname and hostname != ip:
            h.hostname = hostname
        return h

    def _link_host(h: Host, fqdn: str) -> None:
        domain = hostname_as_domain(fqdn)
        if domain:
            link_host_domain(session, h.id, domain, commit=False)

    def _svc_upsert(h: Host, port: int, proto: str, meta: dict) -> Service:
        svc = session.scalar(
            select(Service).where(
                Service.host_id == h.id,
                Service.port == port,
                Service.proto == proto,
            )
        )
        if not svc:
            svc = Service(
                host_id=h.id,
                port=port,
                proto=proto,
                state="open",
                service_name=str(meta.get("svc_name") or "")[:64],
                product=str(meta.get("product") or "")[:255],
                version=str(meta.get("version") or "")[:255],
            )
            session.add(svc)
            session.flush()
            counts["services"] += 1
        else:
            if not svc.service_name and meta.get("svc_name"):
                svc.service_name = str(meta["svc_name"])[:64]
            if not svc.product and meta.get("product"):
                svc.product = str(meta["product"])[:255]
            if not svc.version and meta.get("version"):
                svc.version = str(meta["version"])[:255]
        return svc

    def _find_service(ip: str, port: int):
        h = session.scalar(select(Host).where(Host.ip == ip))
        if not h or not port:
            return None
        for proto in ("tcp", "udp"):
            svc = session.scalar(
                select(Service).where(
                    Service.host_id == h.id,
                    Service.port == port,
                    Service.proto == proto,
                )
            )
            if svc:
                return svc
        return None

    def _add_evidence(svc: Service, module: str, scope_desc: str) -> None:
        session.add(
            ServiceEvidence(
                service_id=svc.id,
                artifact_id=artifact.id,
                raw_output=f"[bbot:{module}] Scope: {scope_desc}".strip(),
            )
        )
        session.flush()

    def _note(
        body: str,
        severity: str,
        tags: str,
        host: str = "",
        count_key: str = "notes",
    ) -> None:
        note = Note(
            object_type="host",
            object_id=0,
            severity=severity,
            tags=tags[:255],
            body=body,
        )
        domain = hostname_as_domain(host)
        if domain:
            sub = session.scalar(select(Subdomain).where(Subdomain.fqdn == domain))
            if sub:
                note.object_type = "subdomain"
                note.object_id = sub.id
        if session.scalar(
            select(Note.id).where(
                Note.object_type == note.object_type,
                Note.object_id == note.object_id,
                Note.tags == note.tags,
                Note.body == note.body,
            ).limit(1)
        ):
            return
        session.add(note)
        session.flush()
        counts[count_key] += 1

    def _cloud_upsert(
        provider: str,
        name: str,
        tenant_id: str = "",
        app_id: str = "",
        primary_domain: str = "",
        counter: str = "cloud_items",
        data_json: str = "",
        dedupe: str = "name",
    ) -> None:
        provider = (provider or "other").strip().lower() or "other"
        if dedupe == "azure" and tenant_id:
            existing = session.scalar(
                select(CloudItem).where(
                    CloudItem.provider == provider,
                    CloudItem.tenant_id == tenant_id,
                )
            )
        elif dedupe == "app" and app_id:
            existing = session.scalar(
                select(CloudItem).where(
                    CloudItem.provider == provider,
                    CloudItem.app_id == app_id,
                )
            )
        else:
            existing = session.scalar(
                select(CloudItem).where(
                    CloudItem.provider == provider,
                    CloudItem.name == name,
                )
            )
        if existing:
            return
        session.add(
            CloudItem(
                provider=provider,
                name=name[:255],
                tenant_id=tenant_id[:128],
                app_id=app_id[:128],
                primary_domain=primary_domain[:255],
                source_file=source_name,
                data_json=data_json,
            )
        )
        session.flush()
        counts[counter] += 1

    def _detect_cloud(dj: dict | None, tags: list, host: str, ds: str):
        """Detect a cloud account/identity in a FINDING payload.

        Returns (provider, name, tenant_id, app_id, dedupe) or None.
        """
        if dj:
            if dj.get("azure_tenant_id") or dj.get("tenant_id"):
                tid = str(dj.get("azure_tenant_id") or dj.get("tenant_id"))
                return (
                    "azure",
                    str(dj.get("tenant_name") or tid)[:128],
                    tid,
                    "",
                    "azure",
                )
            if dj.get("aws_access_key_id") or dj.get("access_key_id"):
                ident = str(dj.get("account_id") or dj.get("access_key_id"))
                return ("aws", ident[:128], "", ident, "app")
            if dj.get("gcp_project_id") or dj.get("project_id"):
                ident = str(dj.get("project_id") or dj.get("gcp_project_id"))
                return ("gcp", ident[:128], "", ident, "app")
            if dj.get("azure_app_id") or dj.get("application_id"):
                ident = str(dj.get("azure_app_id") or dj.get("application_id"))
                return (
                    "azure",
                    str(dj.get("app_name") or ident)[:128],
                    "",
                    ident,
                    "app",
                )
        tag_str = ",".join(t for t in tags if isinstance(t, str)).lower()
        for prov, keys in (
            ("azure", ("azure", "microsoft")),
            ("aws", ("aws", "amazon")),
            ("gcp", ("gcp", "google")),
            ("other", ("cloud",)),
        ):
            if any(k in tag_str for k in keys):
                ident = (
                    host
                    or (dj.get("url") if dj else "")
                    or str((dj or {}).get("description") or "")[:100]
                    or ds[:100]
                )
                if not ident:
                    return None
                return (prov, str(ident)[:128], "", "", "name")
        return None


    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                ev = json.loads(line)
            except (ValueError, TypeError):
                continue
            if not isinstance(ev, dict):
                continue
            ev_type = str(ev.get("type") or "").upper()
            host = str(ev.get("host") or "").strip().lower().rstrip(".")
            netloc = str(ev.get("netloc") or "").lower()
            top_port = ev.get("port")
            if not isinstance(top_port, int):
                try:
                    top_port = int(top_port) if top_port is not None else None
                except (TypeError, ValueError):
                    top_port = None
            module = str(ev.get("module") or "")
            scope_desc = str(ev.get("scope_description") or "")
            tags = ev.get("tags") or []
            if not isinstance(tags, list):
                tags = [tags]
            dj = ev.get("data_json")
            if not isinstance(dj, dict):
                dj = None
            ds = str(ev.get("data") or "")
            if dj is None and ds.startswith("{"):
                try:
                    maybe = json.loads(ds)
                    if isinstance(maybe, dict):
                        dj = maybe
                except (ValueError, TypeError):
                    pass

            if ev_type == "DNS_NAME":
                fqdn = (str(dj.get("name") or "") if dj else ds) or netloc or host
                if not fqdn or "." not in fqdn:
                    continue
                fqdn = fqdn.lower().rstrip(".")
                _sub_upsert(fqdn)
                resolved = ev.get("resolved_hosts") or []
                resolved_ips: list[str] = []
                if isinstance(resolved, list):
                    for ip in resolved:
                        ip = str(ip or "").strip()
                        if _is_ip(ip):
                            resolved_ips.append(ip)
                            _link_host(_host_upsert(ip), fqdn)
                children = ev.get("dns_children") or {}
                if isinstance(children, dict):
                    for rtype, vals in children.items():
                        rtype = str(rtype or "").upper()
                        if not rtype or rtype in ("A", "AAAA"):
                            continue
                        if isinstance(vals, str):
                            vals = [vals]
                        if not isinstance(vals, list):
                            continue
                        for v in vals:
                            v = str(v or "")
                            if not v:
                                continue
                            exists = session.scalar(
                                select(RawDnsRecord).where(
                                    RawDnsRecord.fqdn == fqdn,
                                    RawDnsRecord.record_type == rtype,
                                    RawDnsRecord.record_data == v,
                                )
                            )
                            if exists is None:
                                session.add(
                                    RawDnsRecord(
                                        fqdn=fqdn,
                                        record_type=rtype,
                                        record_data=v,
                                        source=source_name,
                                    )
                                )
                                counts["dns_records"] += 1
                if not resolved_ips:
                    pending.append(
                        {
                            "fqdn": fqdn,
                            "kind": "dns",
                            "port": None,
                            "proto": None,
                            "module": module,
                            "scope_desc": scope_desc,
                            "meta": {},
                        }
                    )
            elif ev_type in ("DNS_NAME_UNRESOLVED", "DNS_NAME_UNVERIFIED"):
                fqdn = (str(dj.get("name") or "") if dj else ds) or netloc or host
                if not fqdn or "." not in fqdn:
                    continue
                fqdn = fqdn.lower().rstrip(".")
                _sub_upsert(fqdn)
                pending.append(
                    {
                        "fqdn": fqdn,
                        "kind": "dns",
                        "port": None,
                        "proto": None,
                        "module": module,
                        "scope_desc": scope_desc,
                        "meta": {},
                    }
                )
            elif ev_type in ("PROTOCOL", "OPEN_TCP_PORT", "OPEN_UDP_PORT"):
                proto = "udp" if ev_type == "OPEN_UDP_PORT" else "tcp"
                port = top_port
                if port is None and dj is not None:
                    port = dj.get("port")
                if not isinstance(port, int):
                    try:
                        port = int(port)
                    except (TypeError, ValueError):
                        continue
                meta: dict = {}
                if ev_type == "PROTOCOL":
                    t = str((dj or {}).get("transport") or "").lower()
                    if t in ("tcp", "udp"):
                        proto = t
                    if dj is not None:
                        meta["svc_name"] = str(
                            dj.get("protocol_name") or dj.get("service_name") or ""
                        )
                        meta["product"] = str(dj.get("product") or "")
                        meta["version"] = str(dj.get("version") or "")
                ip = _event_ip(ev)
                if not ip and not _is_ip(host):
                    if "." in host:
                        pending.append(
                            {
                                "fqdn": host,
                                "kind": "port",
                                "port": port,
                                "proto": proto,
                                "module": module,
                                "scope_desc": scope_desc,
                                "meta": meta,
                            }
                        )
                    continue
                h = _host_upsert(ip)
                svc = _svc_upsert(h, port, proto, meta)
                _add_evidence(svc, module, scope_desc)
            elif ev_type == "FINDING":
                technique = str((dj or {}).get("technique") or "")
                vuln_class = str((dj or {}).get("vuln_class") or "")
                severity = _norm_severity((dj or {}).get("severity"))
                description = str((dj or {}).get("description") or "").strip()
                confidence = str((dj or {}).get("confidence") or "")
                discovery = str(
                    ev.get("discovery_context") or ev.get("discovery_path") or ""
                )
                title = str(
                    (dj or {}).get("title")
                    or description
                    or technique
                    or "bbot finding"
                )[:255]
                cves: list[str] = []
                for t in tags:
                    m = re.fullmatch(r"CVE-\d{4}-\d+", str(t or ""), flags=re.I)
                    if m:
                        cves.append(m.group(0).upper())
                cve_str = ",".join(sorted(set(cves)))[:255]
                ip = _event_ip(ev)
                svc = _find_service(ip, top_port) if (
                    ip and isinstance(top_port, int)
                ) else None
                if svc is not None:
                    vc = vuln_class.lower()
                    if "vuln" in vc or "cve" in vc:
                        kind = "vulnerability"
                    elif "misconfig" in vc:
                        kind = "misconfiguration"
                    else:
                        kind = "info"
                    detail = description
                    if discovery:
                        detail += f"\nDiscovered via: {discovery}"
                    if confidence:
                        detail += f"\nConfidence: {confidence}"
                    if session.scalar(
                        select(ServiceFinding.id).where(
                            ServiceFinding.service_id == svc.id,
                            ServiceFinding.script_name == (technique or "bbot")[:128],
                            ServiceFinding.title == title,
                        ).limit(1)
                    ):
                        continue
                    session.add(
                        ServiceFinding(
                            service_id=svc.id,
                            script_name=(technique or "bbot")[:128],
                            kind=kind,
                            severity=severity,
                            title=title,
                            detail=detail,
                            cves=cve_str,
                        )
                    )
                    session.flush()
                    counts["findings"] += 1
                else:
                    cloud = _detect_cloud(dj, tags, host, ds)
                    if cloud is not None:
                        prov, cname, tid, aid, dedupe = cloud
                        _cloud_upsert(
                            prov,
                            cname,
                            tid,
                            aid,
                            primary_domain=netloc or host,
                            data_json=json.dumps(dj) if dj else ds,
                            dedupe=dedupe,
                        )
                    body = description
                    if discovery:
                        body += f"\nDiscovered via: {discovery}"
                    if confidence:
                        body += f"\nConfidence: {confidence}"
                    _note(
                        body or "bbot finding",
                        severity,
                        f"bbot,{technique},{vuln_class}".strip(","),
                        host=host or netloc,
                        count_key="findings",
                    )
            elif ev_type in ("PASSWORD", "HASHED_PASSWORD"):
                raw = ds
                if dj is not None:
                    raw = str(dj.get("password") or dj.get("secret") or ds)
                user, sep, secret = raw.rpartition(":")
                user = user.strip()
                secret = secret.strip()
                if not sep or not user or " " in user or not secret:
                    continue
                dom, uname = split_domain_user(user)
                if not uname:
                    continue
                cands = session.scalars(
                    select(NameItem).where(
                        NameItem.ad_username.ilike(
                            _like_escape(uname), escape="\\"
                        )
                    )
                ).all()
                pick = None
                if cands:
                    if dom:
                        dl = dom.lower()
                        pick = next(
                            (c for c in cands if (c.domain or "").lower() == dl),
                            cands[0],
                        )
                    else:
                        pick = cands[0]
                if pick is None:
                    pick = NameItem(
                        first_name="",
                        middle_name="",
                        last_name="",
                        ad_username=uname,
                        domain=dom,
                    )
                    session.add(pick)
                    session.flush()
                    counts["users"] += 1
                if ev_type == "PASSWORD":
                    if pick.password:
                        _conflict(f"password already set for {uname}")
                    else:
                        pick.password = secret[:255]
                else:
                    if pick.ntlm_hash:
                        _conflict(f"ntlm hash already set for {uname}")
                    else:
                        pick.ntlm_hash = secret[:255]
            elif ev_type == "USERNAME":
                uname = str(
                    (dj or {}).get("username")
                    or (dj or {}).get("user")
                    or ds
                ).strip()
                if not uname or " " in uname:
                    continue
                dom, uname = split_domain_user(uname)
                if not uname:
                    continue
                cands = session.scalars(
                    select(NameItem).where(
                        NameItem.ad_username.ilike(
                            _like_escape(uname), escape="\\"
                        )
                    )
                ).all()
                pick = None
                if cands:
                    if dom:
                        dl = dom.lower()
                        pick = next(
                            (c for c in cands if (c.domain or "").lower() == dl),
                            cands[0],
                        )
                    else:
                        pick = cands[0]
                if pick is None:
                    pick = NameItem(
                        first_name="",
                        middle_name="",
                        last_name="",
                        ad_username=uname,
                        domain=dom,
                    )
                    session.add(pick)
                    session.flush()
                    counts["users"] += 1
                elif dom and not pick.domain:
                    pick.domain = dom
                vu = session.scalar(select(ValidUser).where(ValidUser.username == uname))
                if vu is None:
                    session.add(
                        ValidUser(
                            username=uname,
                            source=f"bbot:{module}"[:64],
                        )
                    )
            elif ev_type == "SOCIAL":
                url = str((dj or {}).get("url") or ds).strip()
                if not url:
                    continue
                up = urlparse(url)
                plat = str((dj or {}).get("platform") or "").strip()
                if not plat:
                    plat = _SOCIAL_HOSTS.get(up.netloc.lower(), up.netloc.lower())
                if not plat:
                    continue
                handle = str(
                    (dj or {}).get("handle") or (dj or {}).get("username") or ""
                ).lstrip("@").strip()
                if not handle and up.path:
                    segs = [s for s in up.path.split("/") if s]
                    handle = segs[-1] if segs else ""
                if not handle:
                    continue
                sm = session.scalar(
                    select(SocialMedia).where(
                        SocialMedia.platform == plat,
                        SocialMedia.handle == handle,
                    )
                )
                if sm is None:
                    sm = SocialMedia(
                        platform=plat[:64],
                        handle=handle[:255],
                        url=url[:512],
                        display_name=str((dj or {}).get("display_name") or "")[:255],
                        bio=str((dj or {}).get("bio") or ""),
                        artifact_id=artifact.id,
                    )
                    session.add(sm)
                    session.flush()
                    counts["social"] += 1
                else:
                    if not sm.url:
                        sm.url = url[:512]
                    if not sm.display_name:
                        sm.display_name = str((dj or {}).get("display_name") or "")[:255]
                    if not sm.bio:
                        sm.bio = str((dj or {}).get("bio") or "")
            elif ev_type == "CODE_REPOSITORY":
                url = str((dj or {}).get("url") or ds).strip()
                if not url:
                    continue
                up = urlparse(url)
                plat = _REPO_HOSTS.get(up.netloc.lower(), up.netloc.lower() or "other")
                segs = [s for s in up.path.split("/") if s]
                org = segs[0] if len(segs) > 0 else ""
                repo = segs[1] if len(segs) > 1 else ""
                if not repo:
                    continue
                exists = session.scalar(
                    select(CodeRepository).where(
                        CodeRepository.platform == plat,
                        CodeRepository.org == org,
                        CodeRepository.repo == repo,
                    )
                )
                if exists is None:
                    session.add(
                        CodeRepository(
                            platform=plat[:64],
                            org=org[:255],
                            repo=repo[:255],
                            url=url[:2048],
                            description=str((dj or {}).get("description") or ""),
                        )
                    )
                    session.flush()
                    counts["repositories"] += 1
            elif ev_type == "WEB_PARAMETER":
                pname = str((dj or {}).get("name") or "").strip()
                if not pname:
                    continue
                purl = str((dj or {}).get("url") or (dj or {}).get("path") or ds).strip()
                qs = (dj or {}).get("query_string") or ""
                if not isinstance(qs, str):
                    qs = json.dumps(qs)
                exists = session.scalar(
                    select(WebParameter).where(
                        WebParameter.name == pname,
                        WebParameter.url == purl,
                    )
                )
                if exists is None:
                    session.add(
                        WebParameter(
                            name=pname[:255],
                            url=purl[:2048],
                            query_string=qs,
                            notes=str(ev.get("discovery_context") or ""),
                            source=source_name,
                        )
                    )
                    session.flush()
                    counts["web_parameters"] += 1
            elif ev_type == "HTTP_RESPONSE":
                url = str((dj or {}).get("url") or ds).strip()
                if not url:
                    continue
                up = urlparse(url)
                u = session.scalar(select(WebUrl).where(WebUrl.url == url))
                if u is None:
                    u = WebUrl(
                        url=url[:2048],
                        domain=up.netloc.lower()[:255],
                        title=str((dj or {}).get("title") or "")[:512],
                        status_code=_to_int((dj or {}).get("status_code")),
                    )
                    session.add(u)
                    session.flush()
                    counts["urls"] += 1
                else:
                    if not u.title:
                        u.title = str((dj or {}).get("title") or "")[:512]
                    if not u.status_code:
                        u.status_code = _to_int((dj or {}).get("status_code"))
            elif ev_type in ("URL", "URL_UNVERIFIED"):
                url = ds if dj is None else str(dj.get("url") or ds)
                url = str(url or "").strip()
                if not url:
                    continue
                up = urlparse(url)
                u = session.scalar(select(WebUrl).where(WebUrl.url == url))
                if u is None:
                    u = WebUrl(url=url[:2048], domain=up.netloc.lower()[:255])
                    if ev_type == "URL_UNVERIFIED":
                        u.notes = "unverified"
                    session.add(u)
                    session.flush()
                    counts["urls"] += 1
                elif ev_type == "URL_UNVERIFIED" and not u.notes:
                    u.notes = "unverified"
            elif ev_type == "IP_ADDRESS":
                ip = ds or _event_ip(ev)
                if not _is_ip(ip):
                    continue
                ip = ip.strip()
                h = _host_upsert(ip)
                hm = ev.get("host_metadata") or {}
                if isinstance(hm, dict):
                    rdns = str(hm.get("rdns") or hm.get("hostname") or "").strip()
                    if rdns and not h.hostname and rdns != ip:
                        h.hostname = rdns[:255]
                tgs: list[str] = []
                if dj is not None:
                    cd = dj.get("cloud")
                    if isinstance(cd, dict):
                        tgs.append(str(cd.get("provider") or "cloud"))
                    elif cd:
                        tgs.append(str(cd))
                    asn = dj.get("asn")
                    if isinstance(asn, dict):
                        an = asn.get("asn") or asn.get("number")
                        if an is not None:
                            tgs.append(f"asn{_to_int(an)}")
                    elif isinstance(asn, int):
                        tgs.append(f"asn{asn}")
                    elif isinstance(asn, str) and asn.isdigit():
                        tgs.append(f"asn{asn}")
                    geo = dj.get("geo") or dj.get("geolocation")
                    if isinstance(geo, dict):
                        cc = str(geo.get("country_code") or geo.get("country") or "")
                        if cc:
                            tgs.append(cc[:8])
                if tgs and not h.tag:
                    h.tag = ",".join(dict.fromkeys(tgs))[:64]
            elif ev_type == "IP_RANGE":
                cidr = ds.strip()
                if "/" not in cidr:
                    continue
                exists = session.scalar(
                    select(IPRange).where(IPRange.cidr == cidr)
                )
                if exists is None:
                    session.add(IPRange(cidr=cidr[:64], source=source_name))
                    session.flush()
                    counts["ip_ranges"] += 1
            elif ev_type == "WAF":
                ip = _event_ip(ev) or (ds if _is_ip(ds) else "")
                if ip and _is_ip(ip):
                    h = _host_upsert(ip.strip())
                    h.waf = 1
                    _note(
                        f"WAF detected by {module}",
                        "info",
                        f"bbot,waf,{module}"[:255],
                        host=ip.strip(),
                    )
            elif ev_type == "VIRTUAL_HOST":
                vhost = str((dj or {}).get("name") or (dj or {}).get("host") or ds).strip()
                if not vhost:
                    continue
                fqdn = vhost.lower().rstrip(".")
                if "." in fqdn:
                    _sub_upsert(fqdn)
                _note(
                    f"Virtual host {vhost}",
                    "info",
                    f"bbot,virtual-host,{module}"[:255],
                    host=fqdn,
                )
            elif ev_type == "RAW_DNS_RECORD":
                rtype = str(
                    (dj or {}).get("type")
                    or (dj or {}).get("record_type")
                    or ""
                ).upper()
                rdata = (dj or {}).get("data")
                if rdata is None:
                    rdata = (dj or {}).get("record_data")
                if rdata is None:
                    rdata = ds
                if isinstance(rdata, (list, tuple)):
                    rdata = ",".join(str(x or "") for x in rdata)
                rdata = str(rdata or "").strip()
                if not rtype or not rdata:
                    continue
                fqdn = host or netloc
                if not fqdn:
                    continue
                fqdn = fqdn.lower().rstrip(".")
                exists = session.scalar(
                    select(RawDnsRecord).where(
                        RawDnsRecord.fqdn == fqdn,
                        RawDnsRecord.record_type == rtype,
                        RawDnsRecord.record_data == rdata,
                    )
                )
                if exists is None:
                    session.add(
                        RawDnsRecord(
                            fqdn=fqdn,
                            record_type=rtype[:32],
                            record_data=rdata,
                            source=source_name,
                        )
                    )
                    session.flush()
                    counts["dns_records"] += 1
            elif ev_type == "TECHNOLOGY":
                # bbot 3.x writes the tech name under data_json.technology
                # (top-level `data` is null); older shapes use `name`.
                tname = str(
                    (dj or {}).get("name")
                    or (dj or {}).get("technology")
                    or ds
                ).strip()
                if not tname:
                    continue
                tver = str((dj or {}).get("version") or "")
                ip = _event_ip(ev)
                port = top_port
                svc = _find_service(ip, port) if (ip and isinstance(port, int)) else None
                if svc is not None and not tver:
                    tver = svc.product or ""
                tnetloc = netloc or (
                    host if (host and not _is_ip(host)) else ""
                )
                exists = session.scalar(
                    select(Technology).where(
                        Technology.name == tname,
                        Technology.version == tver,
                        Technology.netloc == tnetloc,
                    )
                )
                if exists is None:
                    session.add(
                        Technology(
                            name=tname[:255],
                            version=tver[:255],
                            netloc=tnetloc[:255],
                            confidence=_to_int((dj or {}).get("confidence")),
                            cpe=str((dj or {}).get("cpe") or "")[:255],
                            source=source_name,
                        )
                    )
                    session.flush()
                    counts["technologies"] += 1
            elif ev_type == "WEBSCREENSHOT":
                b64 = str((dj or {}).get("screenshot") or ds or "")
                if "," in b64 and b64.startswith("data:"):
                    b64 = b64.split(",", 1)[1]
                b64 = b64.strip()
                if not b64:
                    continue
                try:
                    img = base64.b64decode(b64, validate=True)
                except (ValueError, TypeError):
                    continue
                if not img:
                    continue
                up = urlparse(str((dj or {}).get("url") or ""))
                if up.netloc:
                    fqdn = up.netloc.lower().rstrip(".")
                    port = up.port or (
                        top_port if isinstance(top_port, int) else 443
                    )
                    scheme = up.scheme or (
                        "https" if port == 443 else "http"
                    )
                else:
                    fqdn = host or netloc
                    port = top_port if isinstance(top_port, int) else 443
                    scheme = "https" if port == 443 else "http"
                if not fqdn:
                    continue
                existing = session.scalars(
                    select(WebScreenshot).where(
                        WebScreenshot.fqdn == fqdn,
                        WebScreenshot.port == port,
                        WebScreenshot.scheme == scheme,
                        WebScreenshot.capture_mode == "bbot",
                    )
                ).first()
                shot_dir = Path(artifact.stored_path).parent / "screenshots"
                if existing is not None:
                    if existing.screenshot_path and (
                        shot_dir / existing.screenshot_path
                    ).is_file():
                        continue
                shot_dir.mkdir(parents=True, exist_ok=True)
                fname = (
                    f"{fqdn.replace('.', '-')}_{port}_"
                    f"{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}_"
                    f"{uuid.uuid4().hex[:8]}_bbot.png"
                )
                (shot_dir / fname).write_bytes(img)
                session.add(
                    WebScreenshot(
                        fqdn=fqdn[:255],
                        port=port,
                        scheme=scheme[:8],
                        screenshot_path=fname,
                        http_status=_to_int((dj or {}).get("status_code")),
                        http_title=str((dj or {}).get("title") or "")[:512],
                        target_ip=_event_ip(ev),
                        capture_mode="bbot",
                        created_at=datetime.utcnow(),
                    )
                )
                session.flush()
                counts["screenshots"] += 1
            elif ev_type == "EMAIL_ADDRESS":
                addr = ds if dj is None else str(dj.get("email") or ds)
                addr = str(addr or "").strip().lower()
                if "@" not in addr or "." not in addr.split("@")[-1]:
                    continue
                local, _, edom = addr.rpartition("@")
                if not local or not edom:
                    continue
                em = session.scalar(select(Email).where(Email.email == addr))
                if em is None:
                    session.add(Email(email=addr[:320], domain=edom[:255]))
                    session.flush()
                    counts["emails"] += 1
                nm = session.scalar(
                    select(NameItem).where(NameItem.email == addr[:255])
                )
                if nm is None:
                    session.add(
                        NameItem(
                            first_name="",
                            middle_name="",
                            last_name="",
                            email=addr[:255],
                        )
                    )
                    session.flush()
                    counts["users"] += 1
            elif ev_type == "STORAGE_BUCKET":
                prov = str((dj or {}).get("provider") or "other")
                bname = str(
                    (dj or {}).get("bucket_name")
                    or (dj or {}).get("name")
                    or ds
                ).strip()
                if not bname:
                    continue
                _cloud_upsert(
                    prov,
                    bname,
                    counter="buckets",
                    data_json=json.dumps(dj) if dj else ds,
                )
            elif ev_type == "AZURE_TENANT":
                # bbot 3.x writes hyphenated keys: tenant-id / tenant-names.
                a_dj = dj or {}
                tid = str(
                    a_dj.get("tenant_id")
                    or a_dj.get("azure_tenant_id")
                    or a_dj.get("tenant-id")
                    or ""
                )
                if not tid:
                    continue
                tname = a_dj.get("tenant_name") or a_dj.get("tenant-names") or ""
                if isinstance(tname, (list, tuple)):
                    tname = tname[0] if tname else ""
                _cloud_upsert(
                    "azure",
                    str(tname or tid)[:128],
                    tid,
                    dedupe="azure",
                    data_json=json.dumps(dj) if dj else ds,
                )
            elif ev_type == "AWS_ACCOUNT":
                aid = str((dj or {}).get("account_id") or ds or "")
                if not aid:
                    continue
                _cloud_upsert("aws", aid[:128], app_id=aid, dedupe="app")
            elif ev_type == "GCP_PROJECT":
                pid = str((dj or {}).get("project_id") or ds or "")
                if not pid:
                    continue
                _cloud_upsert("gcp", pid[:128], app_id=pid, dedupe="app")

    session.commit()

    if pending:
        seen: dict[str, list[dict]] = {}
        for p in pending:
            seen.setdefault(p["fqdn"], []).append(p)
        resolved = resolve_ips_concurrent(list(seen.keys()))
        for fqdn, entries in seen.items():
            ips = resolved.get(fqdn) or []
            for ip in ips:
                if not _is_ip(ip):
                    continue
                h = _host_upsert(ip)
                _link_host(h, fqdn)
                for p in entries:
                    if p.get("kind") == "port" and p.get("port"):
                        meta = p.get("meta") or {}
                        svc = _svc_upsert(
                            h,
                            int(p["port"]),
                            p.get("proto") or "tcp",
                            meta,
                        )
                        _add_evidence(svc, p.get("module") or "", p.get("scope_desc") or "")
    session.commit()

    result = dict(counts)
    if conflicts:
        result["conflicts"] = conflicts
    return result


def import_bbot_cloud(session: Session, artifact: Artifact, path: Path) -> dict:
    """BBOT cloud upload: handled by the same NDJSON pipeline as import_bbot."""
    return import_bbot(session, artifact, path)


_KERBEROAST_RE = re.compile(r"^\$krb5tgs\$(\d+)\$[*]?([^$]+)\$([^$]+)")
_NTLMV1_RE = re.compile(r"^([^:]+)::([^:]+):([^:]+):([^:]+):([^:]+)$")
_NTLMV2_RE = re.compile(r"^([^:]+)::([^:]*):(.+)$")
_DCC2_RE = re.compile(r"^\$DCC2\$(\d+)#([^#]+)#(.+)$")
_KRB5ASREP_RE = re.compile(r"^\$krb5asrep\$(\d+)\$(.+)$")
_NTLM_RE = re.compile(r"^(?:([^\\]+)\\)?([^:]+):([0-9a-fA-F]{32})$")


def _split_krb5asrep_principal(remainder: str) -> tuple[str, str] | None:
    """Split the principal out of an AS-REP hash body.

    Returns (user, domain) or None when the principal is unrecognized.
    Accepted variants:
      user@domain:hash    (UPN, hashcat default)
      domain\\user:hash   (ASREPRoast SAM form)
      user$domain$hash    (sanitized form where separators were replaced with $)
    """
    m = re.match(r"^([^@]+)@([^:]+):", remainder)
    if m:
        return m.group(1).strip(), m.group(2).strip()
    m = re.match(r"^([^\\$]+)\\([^:]+):", remainder)
    if m:
        return m.group(2).strip(), m.group(1).strip()
    m = re.match(r"^([^$]+)\$([^$]+)\$(.+)$", remainder)
    if m:
        user, domain = m.group(1).strip(), m.group(2).strip()
        # A dotted FQDN in the first part means the parts came out domain-first.
        if "." in user and "." not in domain:
            user, domain = domain, user
        return user, domain
    return None


def import_mixed_hashes(session: Session, artifact: Artifact, path: Path) -> dict:
    """Try all hash parsers on each line. Returns {total, added, skipped, unmatched}."""
    counts = {
        "kerberoast": 0,
        "ntlm": 0,
        "ntlmv1": 0,
        "ntlmv2": 0,
        "dcc2": 0,
        "krb5asrep": 0,
        "skipped": 0,
    }
    unmatched: list[str] = []
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue

        matched = False

        # Try Kerberoast
        m_krb = _KERBEROAST_RE.match(s)
        if m_krb:
            matched = True
            hash_type = m_krb.group(1)
            raw_user = m_krb.group(2).lstrip("*").strip()
            if "\\" in raw_user:
                raw_user = raw_user.split("\\")[-1]
            realm_domain = m_krb.group(3).strip()
            if raw_user:
                user_item = session.scalar(
                    select(NameItem).where(NameItem.ad_username.ilike(_like_escape(raw_user), escape="\\"))
                )
                if not user_item:
                    email_match = session.scalar(
                        select(NameItem).where(
                            NameItem.email != "",
                            NameItem.email.ilike(f"{_like_escape(raw_user)}@%", escape="\\"),
                        )
                    )
                    if email_match:
                        if not email_match.ad_username or not email_match.ad_username.strip():
                            email_match.ad_username = raw_user
                        if not email_match.domain or not email_match.domain.strip():
                            email_match.domain = realm_domain
                        user_item = email_match
                if not user_item:
                    user_item = NameItem(first_name="", middle_name="", last_name="", ad_username=raw_user, domain=realm_domain)
                    session.add(user_item)
                    session.flush()
                existing = user_item.kerberos_tgs or ""
                if f"$krb5tgs${hash_type}$" not in existing:
                    user_item.kerberos_tgs = existing.rstrip("\n") + "\n" + s if existing else s
                    counts["kerberoast"] += 1
                else:
                    counts["skipped"] += 1

        # Try KRB5 AS-REP
        if not matched:
            m_asrep = _KRB5ASREP_RE.match(s)
            asrep_principal = _split_krb5asrep_principal(m_asrep.group(2)) if m_asrep else None
            if asrep_principal:
                matched = True
                raw_user, domain = asrep_principal
                if raw_user:
                    user_item = session.scalar(
                        select(NameItem).where(NameItem.ad_username.ilike(_like_escape(raw_user), escape="\\"))
                    )
                    if not user_item:
                        email_match = session.scalar(
                            select(NameItem).where(
                                NameItem.email != "",
                                NameItem.email.ilike(f"{_like_escape(raw_user)}@%", escape="\\"),
                            )
                        )
                        if email_match:
                            if not email_match.ad_username or not email_match.ad_username.strip():
                                email_match.ad_username = raw_user
                            if not email_match.domain or not email_match.domain.strip():
                                email_match.domain = domain
                            user_item = email_match
                    if not user_item:
                        user_item = NameItem(first_name="", middle_name="", last_name="", ad_username=raw_user, domain=domain)
                        session.add(user_item)
                        session.flush()
                    existing = user_item.kerberos_asrep or ""
                    if s not in existing:
                        user_item.kerberos_asrep = existing.rstrip("\n") + "\n" + s if existing else s
                        counts["krb5asrep"] += 1
                    else:
                        counts["skipped"] += 1

        # Try NTLMv1: last group is short (session key, typically 16-32 hex chars)
        if not matched:
            m_ntlmv1 = _NTLMV1_RE.match(s)
            if m_ntlmv1 and len(s.split(":")[-1]) < 50:
                matched = True
                raw_user = m_ntlmv1.group(1).strip()
                domain = m_ntlmv1.group(2).strip()
                if raw_user:
                    user_item = session.scalar(
                        select(NameItem).where(NameItem.ad_username.ilike(_like_escape(raw_user), escape="\\"))
                    )
                    if not user_item:
                        email_match = session.scalar(
                            select(NameItem).where(
                                NameItem.email != "",
                                NameItem.email.ilike(f"{_like_escape(raw_user)}@%", escape="\\"),
                            )
                        )
                        if email_match:
                            if not email_match.ad_username or not email_match.ad_username.strip():
                                email_match.ad_username = raw_user
                            if not email_match.domain or not email_match.domain.strip():
                                email_match.domain = domain
                            user_item = email_match
                    if not user_item:
                        user_item = NameItem(first_name="", middle_name="", last_name="", ad_username=raw_user, domain=domain)
                        session.add(user_item)
                        session.flush()
                    existing = user_item.ntlm_v1 or ""
                    if s not in existing:
                        user_item.ntlm_v1 = existing.rstrip("\n") + "\n" + s if existing else s
                        counts["ntlmv1"] += 1
                    else:
                        counts["skipped"] += 1

        # Try NTLMv2
        if not matched:
            m_ntlm = _NTLMV2_RE.match(s)
            if m_ntlm:
                parts = s.split(":")
                if len(parts) >= 5 and len(s) > 100:
                    matched = True
                    raw_user = m_ntlm.group(1).strip()
                    domain = m_ntlm.group(2).strip()
                    if raw_user:
                        user_item = session.scalar(
                            select(NameItem).where(NameItem.ad_username.ilike(_like_escape(raw_user), escape="\\"))
                        )
                        if not user_item:
                            email_match = session.scalar(
                                select(NameItem).where(
                                    NameItem.email != "",
                                    NameItem.email.ilike(f"{_like_escape(raw_user)}@%", escape="\\"),
                                )
                            )
                            if email_match:
                                if not email_match.ad_username or not email_match.ad_username.strip():
                                    email_match.ad_username = raw_user
                                if not email_match.domain or not email_match.domain.strip():
                                    email_match.domain = domain
                                user_item = email_match
                        if not user_item:
                            user_item = NameItem(first_name="", middle_name="", last_name="", ad_username=raw_user, domain=domain)
                            session.add(user_item)
                            session.flush()
                        existing = user_item.ntlm_v2 or ""
                        if s not in existing:
                            user_item.ntlm_v2 = existing.rstrip("\n") + "\n" + s if existing else s
                            counts["ntlmv2"] += 1
                        else:
                            counts["skipped"] += 1

        # Try DCC2
        if not matched:
            m_dcc2 = _DCC2_RE.match(s)
            if m_dcc2:
                matched = True
                raw_user = m_dcc2.group(2).strip()
                if raw_user:
                    user_item = session.scalar(
                        select(NameItem).where(NameItem.ad_username.ilike(_like_escape(raw_user), escape="\\"))
                    )
                    if not user_item:
                        email_match = session.scalar(
                            select(NameItem).where(
                                NameItem.email != "",
                                NameItem.email.ilike(f"{_like_escape(raw_user)}@%", escape="\\"),
                            )
                        )
                        if email_match:
                            if not email_match.ad_username or not email_match.ad_username.strip():
                                email_match.ad_username = raw_user
                            if not email_match.domain or not email_match.domain.strip():
                                email_match.domain = email_match.email.split("@", 1)[1] if "@" in email_match.email else ""
                            user_item = email_match
                    if not user_item:
                        user_item = NameItem(first_name="", middle_name="", last_name="", ad_username=raw_user)
                        session.add(user_item)
                        session.flush()
                    existing = user_item.dcc2 or ""
                    if s not in existing:
                        user_item.dcc2 = existing.rstrip("\n") + "\n" + s if existing else s
                        counts["dcc2"] += 1
                    else:
                        counts["skipped"] += 1

        # Try plain NTLM hash: username:32hex or domain\username:32hex
        if not matched:
            m_ntlm = _NTLM_RE.match(s)
            if m_ntlm:
                matched = True
                domain = m_ntlm.group(1).strip() if m_ntlm.group(1) else ""
                raw_user = m_ntlm.group(2).strip()
                if raw_user:
                    user_item = session.scalar(
                        select(NameItem).where(NameItem.ad_username.ilike(_like_escape(raw_user), escape="\\"))
                    )
                    if not user_item:
                        email_match = session.scalar(
                            select(NameItem).where(
                                NameItem.email != "",
                                NameItem.email.ilike(f"{_like_escape(raw_user)}@%", escape="\\"),
                            )
                        )
                        if email_match:
                            if not email_match.ad_username or not email_match.ad_username.strip():
                                email_match.ad_username = raw_user
                            if not email_match.domain or not email_match.domain.strip():
                                email_match.domain = domain
                            user_item = email_match
                    if not user_item:
                        user_item = NameItem(first_name="", middle_name="", last_name="", ad_username=raw_user, domain=domain)
                        session.add(user_item)
                        session.flush()
                    ntlm_hash_value = m_ntlm.group(3)
                    existing = user_item.ntlm_hash or ""
                    if ntlm_hash_value not in existing:
                        user_item.ntlm_hash = existing.rstrip("\n") + "\n" + ntlm_hash_value if existing else ntlm_hash_value
                        counts["ntlm"] += 1
                    else:
                        counts["skipped"] += 1

        if not matched:
            unmatched.append(s)

    session.commit()
    return {
        "counts": counts,
        "unmatched": unmatched,
        "total": sum(counts.values()) - counts["skipped"] + counts["skipped"],
    }


_SMBMAP_HOST_RE = re.compile(
    r"\[\+\]\s*IP:\s*([\w.\-]+)(?::(\d+))?\s+Name:\s*([^\t]+?)\s+Status:\s*(\S.*)$"
)


def import_smbmap(session: Session, artifact: Artifact, path: Path, user_id: int | None = None) -> dict:
    """Parse SMB share uploads.

    Supports smbmap's real console output — a ``[+] IP: <ip>[:<port>]``
    host header followed by tab-separated ``<disk>  <permissions>
    <comment>`` rows — plus the legacy one-line-per-share ``host:IP,
    share:NAME, privs:PERMS`` shorthand.  Banner, spinner and progress
    lines are ignored (smbmap writes its spinner with ``\\r``, so one
    console line holds many frames).
    """
    added = 0
    skipped = 0
    unmatched: list[str] = []
    hosts: set[str] = set()

    def _upsert(host_ip: str, share_name: str, access: str, notes: str) -> None:
        nonlocal added, skipped
        existing = session.scalar(
            select(SmbShare).where(
                SmbShare.host == host_ip,
                SmbShare.share == share_name,
                SmbShare.user_id == user_id,
            )
        )
        if existing:
            skipped += 1
            return
        session.add(
            SmbShare(
                host=host_ip,
                share=share_name,
                access=access,
                notes=notes,
                source_file=artifact.filename,
                user_id=user_id,
            )
        )
        added += 1

    text = path.read_text(encoding="utf-8", errors="ignore").replace("\r", "\n")
    in_block = False
    block_host = ""
    block_notes = ""
    for line in text.splitlines():
        host_match = _SMBMAP_HOST_RE.search(line)
        if host_match:
            in_block = True
            block_host = host_match.group(1)
            hosts.add(block_host)
            block_notes = host_match.group(3)
            if host_match.group(2) and host_match.group(2) != "445":
                block_notes = f"{block_notes} (port {host_match.group(2)})"
            continue
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        legacy_host = re.search(r"host:[\s]*([\w.\-]+)", s)
        legacy_share = re.search(r"share:[\s]*(.+?)(?:\s*,|$)", s)
        legacy_privs = re.search(r"privs:[\s]*(\w+)", s)
        if legacy_host and legacy_share and legacy_privs:
            hosts.add(legacy_host.group(1).strip())
            _upsert(
                legacy_host.group(1).strip(),
                legacy_share.group(1).strip().rstrip(","),
                legacy_privs.group(1).strip().upper(),
                "",
            )
            continue
        if not in_block:
            continue  # banner / errors / spinners before the first host block
        if re.match(r"\[[^\]\s]{1,2}\]", s):
            continue  # progress or error tag ([*], [-], [!], spinner frames)
        fields = line.split("\t")
        if fields and not fields[0].strip():
            fields = fields[1:]
        if len(fields) < 2:
            unmatched.append(s)
            continue
        name = fields[0].strip()
        if name == "Disk" and fields[1].strip().lower() == "permissions":
            continue  # column header
        if name.startswith("---"):
            continue  # separator row
        access = fields[1].strip()
        if not name or not access:
            unmatched.append(s)
            continue
        _upsert(block_host, name, access, block_notes)
    session.commit()
    return {
        "added": added,
        "skipped": skipped,
        "unmatched": unmatched,
        "details": {"hosts": len(hosts), "shares": added + skipped},
    }


# ---------------------------------------------------------------------------
# Prowler (waffl3ss/Prowler) — result file ingestion
# ---------------------------------------------------------------------------

# Prowler's individual result files (internal/output/writer.go) and how
# each is handled on ingest: (artifact kind, importer name or None for
# artifact-only storage). results.json itself is stored under the
# "prowl_results" kind by the caller.
PROWLER_RESULT_FILES: dict[str, tuple[str, str | None]] = {
    "phase1_domains.json": ("prowl_phase1", "import_prowl_phase1"),
    "phase2_zone_transfers.json": ("prowl_zone_transfers", "import_zone_transfers"),
    "phase3_smtp.json": ("prowl_smtp", "import_smtp"),
    "phase4_urls.txt": ("prowl_web_urls", "import_web_urls"),
    "phase4_webapps.json": ("prowl_webapps", None),
    "phase4_webapps.csv": ("prowl_webapps", None),
    "phase5_cloud_keywords.txt": ("prowl_cloud", None),
    "extracted_usernames.txt": ("prowl_usernames", "import_usernames"),
    "extracted_software.txt": ("prowl_software", None),
    "metadata_full.json": ("prowl_metadata", None),
    "metadata_summary.csv": ("prowl_metadata", None),
}


def import_usernames(session: Session, artifact: Artifact, path: Path) -> int:
    """Import Prowler's extracted usernames into NameItem.

    Mirrors import_names for 2+ token lines (first [middle] last); a
    single-token username is stored as a surname only (first/middle empty).
    """
    count = 0
    seen = set()
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        s = s.split()[0].strip()
        if not s:
            continue
        parts = s.split()
        if len(parts) == 1:
            first_name, middle_name, last_name = "", "", parts[0]
        elif len(parts) == 2:
            first_name, middle_name, last_name = parts[0], "", parts[1]
        elif len(parts) == 3:
            first_name, middle_name, last_name = parts
        else:
            first_name = parts[0]
            middle_name = " ".join(parts[1:-1])
            last_name = parts[-1]
        first_name = first_name.strip().title()
        middle_name = middle_name.strip().title() if middle_name else ""
        last_name = last_name.strip().title()
        key = (first_name.lower(), middle_name.lower(), last_name.lower())
        if key in seen:
            continue
        existing = session.scalar(
            select(NameItem).where(
                NameItem.first_name.ilike(
                    _like_escape(first_name) if first_name else "%", escape="\\"
                ),
                NameItem.middle_name.ilike(
                    _like_escape(middle_name) if middle_name else "%", escape="\\"
                ),
                NameItem.last_name.ilike(_like_escape(last_name), escape="\\"),
            )
        )
        if existing:
            continue
        seen.add(key)
        session.add(
            NameItem(first_name=first_name, middle_name=middle_name, last_name=last_name)
        )
        count += 1
    session.commit()
    return count


def _prowler_first_meta(meta: dict, *keys: str) -> str:
    """First non-empty value among keys (mirrors writer.go's getFirst)."""
    for k in keys:
        v = meta.get(k)
        if v:
            return str(v)
    return ""


def extract_prowler_result_files(results_path: Path, dest_dir: Path) -> dict[str, Path]:
    """Rebuild Prowler's per-phase result files from a unified results.json.

    Prowler writes results.json as the serialized models.FullResults while
    the per-phase files are written separately into the output directory.
    When only results.json is available (e.g. a manual upload), this
    rebuilds the equivalent files under dest_dir so the standard importers
    can consume them. Only phases with data are rebuilt.

    Returns {filename: path} for each file created.
    """
    import csv as csv_mod

    results_path = Path(results_path)
    dest_dir = Path(dest_dir)
    dest_dir.mkdir(parents=True, exist_ok=True)
    try:
        data = json.loads(results_path.read_text(encoding="utf-8", errors="ignore"))
    except json.JSONDecodeError as e:
        raise ValueError(f"Invalid JSON in Prowler results file: {e}")
    if not isinstance(data, dict):
        raise ValueError("Prowler results.json must be a JSON object")

    recon = data.get("recon") if isinstance(data.get("recon"), dict) else {}
    scan = data.get("scan") if isinstance(data.get("scan"), dict) else {}
    out: dict[str, Path] = {}

    def _phase(key: str) -> dict:
        # FullResults (successful `full` run) wraps phases under "recon"/"scan";
        # the recon/scan runners also write results.json flat (ReconResults /
        # ScanResults), so check both layouts.
        for src in (recon, scan, data):
            v = src.get(key)
            if isinstance(v, dict):
                return v
        return {}

    def _write_json(fname: str, obj) -> None:
        p = dest_dir / fname
        p.write_text(json.dumps(obj, indent=2), encoding="utf-8")
        out[fname] = p

    def _write_lines(fname: str, lines: list[str]) -> None:
        p = dest_dir / fname
        p.write_text("\n".join(lines) + "\n", encoding="utf-8")
        out[fname] = p

    def _write_csv(fname: str, header: list[str], rows: list[list]) -> None:
        p = dest_dir / fname
        with p.open("w", newline="", encoding="utf-8") as f:
            w = csv_mod.writer(f)
            w.writerow(header)
            w.writerows(rows)
        out[fname] = p

    p1 = _phase("phase1")
    if p1.get("domains"):
        _write_json("phase1_domains.json", p1)

    p2 = _phase("phase2")
    if p2.get("results"):
        _write_json("phase2_zone_transfers.json", p2)

    p3 = _phase("phase3")
    if p3.get("results"):
        _write_json("phase3_smtp.json", p3)

    p4 = _phase("phase4")
    if isinstance(p4, dict):
        apps = [a for a in p4.get("apps") or [] if isinstance(a, dict) and a.get("url")]
        if apps:
            _write_lines("phase4_urls.txt", [a["url"] for a in apps])
            _write_json("phase4_webapps.json", p4)
            _write_csv(
                "phase4_webapps.csv",
                ["URL", "Status", "Title", "Technology", "Server", "X-Powered-By", "Auth Required"],
                [
                    [
                        a.get("url", ""),
                        a.get("status_code", ""),
                        a.get("title", ""),
                        a.get("technology", ""),
                        a.get("server", ""),
                        a.get("x_powered_by", ""),
                        a.get("requires_auth", ""),
                    ]
                    for a in apps
                ],
            )

    p5 = _phase("phase5")
    if p5.get("keywords"):
        _write_lines("phase5_cloud_keywords.txt", [str(k) for k in p5["keywords"]])

    p6 = _phase("phase6")
    if p6:
        _write_json("metadata_full.json", p6)
        docs = [d for d in p6.get("metadata") or [] if isinstance(d, dict)]
        if docs:
            _write_csv(
                "metadata_summary.csv",
                ["Source URL", "File Type", "MD5 Hash", "Author", "Software", "Created", "Modified", "Title"],
                [
                    [
                        d.get("source_url", ""),
                        d.get("file_type", ""),
                        d.get("file_hash", ""),
                        _prowler_first_meta(d.get("metadata") or {}, "Author", "LastModifiedBy"),
                        _prowler_first_meta(d.get("metadata") or {}, "Software", "Producer", "CreatorTool", "Application"),
                        _prowler_first_meta(d.get("metadata") or {}, "CreateDate", "Created"),
                        _prowler_first_meta(d.get("metadata") or {}, "ModifyDate", "Modified"),
                        _prowler_first_meta(d.get("metadata") or {}, "Title"),
                    ]
                    for d in docs
                ],
            )
        usernames = [u for u in p6.get("unique_usernames") or [] if u]
        if usernames:
            _write_lines("extracted_usernames.txt", [str(u) for u in usernames])
        software = [s for s in p6.get("unique_software") or [] if s]
        if software:
            _write_lines("extracted_software.txt", [str(s) for s in software])

    return out


def ingest_prowler_results(
    session: Session,
    artifact: Artifact,
    stored_files: dict[str, Path],
    documents: dict[str, Path] | None = None,
) -> dict:
    """Ingest Prowler's per-phase result files (plus optional documents).

    ``artifact`` is the primary results.json artifact (kind
    "prowl_results"), kept for provenance. Each ``stored_files`` entry maps
    a known Prowler result filename to its stored path; the file is
    registered as an artifact and, when an importer exists for it, fed
    through that importer. ``documents`` maps a document filename to its
    stored path; each is imported via import_document and the global
    name/software doc extraction is re-run afterwards.
    """
    importers = {
        "import_prowl_phase1": import_prowl_phase1,
        "import_zone_transfers": import_zone_transfers,
        "import_smtp": import_smtp,
        "import_web_urls": import_web_urls,
        "import_usernames": import_usernames,
    }
    added = 0
    skipped = 0
    unmatched: list[str] = []
    details: dict[str, str] = {}

    for fname, path in stored_files.items():
        spec = PROWLER_RESULT_FILES.get(fname)
        if spec is None:
            unmatched.append(fname)
            continue
        kind, importer_name = spec
        path = Path(path)
        art = upsert_artifact(session, kind, path)
        if importer_name is None:
            skipped += 1
            details[fname] = "stored as artifact only"
            continue
        try:
            n = importers[importer_name](session, art, path)
        except ValueError as e:
            details[fname] = f"import skipped: {e}"
            skipped += 1
            continue
        except Exception as e:
            session.rollback()
            details[fname] = f"import failed: {e}"
            continue
        added += n
        details[fname] = f"imported {n} via {importer_name}"

    doc_count = 0
    for fname, path in (documents or {}).items():
        path = Path(path)
        try:
            art = upsert_artifact(session, "doc", path)
            n = import_document(session, art, path)
            added += n
            doc_count += 1
            details[f"documents/{fname}"] = f"document imported ({n} records)"
        except Exception as e:
            session.rollback()
            details[f"documents/{fname}"] = f"document import failed: {e}"
    if doc_count:
        extract_doc_names(session)
        extract_doc_software(session)

    return {
        "added": added,
        "skipped": skipped,
        "unmatched": unmatched,
        "details": details,
    }


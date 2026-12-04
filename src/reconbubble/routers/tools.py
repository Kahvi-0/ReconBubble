from __future__ import annotations
from pathlib import Path
import asyncio, json, ipaddress, os, re, shlex, shutil, socket, ssl, sys, tempfile, uuid
import html as html_lib
from urllib.parse import quote_plus, parse_qsl, urlencode, urlsplit
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed

from fastapi import APIRouter, Request, UploadFile, File, Form, Query, Response
from fastapi.responses import HTMLResponse, RedirectResponse, JSONResponse, FileResponse

from sqlalchemy import select, func, text, or_
from sqlalchemy.orm import Session

from .. import netproxy
from .. import nsecatalog
from ..nse import SEVERITY_RANK
from ..models import (
    Host,
    Service,
    Subdomain,
    Email,
    Artifact,
    ServiceEvidence,
    Document,
    Note,
    GlobalNote,
    ScopeItem,
    ScopeExclusion,
    CloudItem,
    ValidUser,
    Credential,
    NameItem,
    SocialMedia,
    WebUrl,
    DomainInfo,
    PasswordSprayService,
    PasswordSprayAttempt,
    ProfilingRow,
    RegistrarInfo,
    AppSettings,
    UploadLog,
    SmbShare,
    TimelineDay,
    TimelineEntry,
    WebScreenshot,
    WebProtocolProbe,
    ServiceApiKey,
    NseResult,
    ServiceFinding,
)
from ..parsers import (
    upsert_artifact,
    import_nmap_xml,
    import_subdomains,
    import_emails,
    import_document,
    extract_doc_names,
    extract_doc_software,
    upsert_host,
    import_ad_users,
    import_names_emails,
    import_creds_to_names,
    import_web_urls,
    import_names,
    import_prowl_phase1,
    import_zone_transfers,
    import_smtp,
    PROWLER_RESULT_FILES,
    extract_prowler_result_files,
    ingest_prowler_results,
    import_bbot,
    import_bbot_cloud,
    import_mixed_hashes,
    import_smbmap,
    resolve_ips_concurrent,
    DOMAIN_RE,
    hostname_as_domain,
    link_host_domain as parser_link_host_domain,
)
from ..tools import (
    build_tools,
    find_tool,
    run_tool,
    run_cero,
    run_prowler,
    run_bbot,
    run_tls_certs,
    run_vhost_socket,
    run_builtin,
    _CERO_DEFAULT_PORTS,
    _ANSI_RE,
    keys_for_tool,
    parse_tool_config,
    service_key_registry,
    tool_config_preview,
    tool_version,
    validate_target,
    validate_wordlist,
    validate_socket,
    validate_ip,
    validate_resolvers,
    run_rev_dns,
    REVDNS_RESOLVERS,
    REVDNS_MAX_IPS,
    _materialize_wordlist,
)

from ..helpers import (
    _WEB_PORTS, _VHOST_SOCKET_PORTS, _WEB_SERVICE_NAME_RE,
    _WEB_PRODUCT_RE, _HTTP_STATUS_RE, _HTTP_HTML_RE,
    _HTTP_CONTENT_TYPE_RE, _HTTP_HEADER_RE, _hostname_as_domain,
    _web_url_host_from_domain, _like_escape, _web_url_host_from_url,
    _smb_user_label, load_scope_exclusions, scope_sets,
    ip_in_scope, domain_in_scope, host_in_scope,
    email_in_scope, list_host_domains, list_all_host_domains,
    _split_lines, list_subdomain_ips, list_all_subdomain_ips,
    list_subdomain_hosts, list_hosts_by_ip, get_open_web_ports_by_ip,
    link_host_domain,
)
from ..state import AppState

# VHost run limits: cap sockets per run and process them in small parallel
# batches (asyncio.Semaphore) so large selections finish in reasonable time.
_VHOST_MAX_SOCKETS = 100
_VHOST_CONCURRENCY = 4

# Count keys returned by parsers.import_bbot (one per event category).
# import_bbot returns no "added" key; callers sum these for the total.
_BBOT_COUNT_KEYS = (
    "subdomains",
    "hosts",
    "services",
    "urls",
    "emails",
    "users",
    "social",
    "cloud_items",
    "buckets",
    "findings",
    "notes",
    "technologies",
    "web_parameters",
    "dns_records",
    "repositories",
    "ip_ranges",
    "screenshots",
)


def build(st: AppState, app) -> APIRouter:
    router = APIRouter()

    # ---- External recon tools (subfinder, theHarvester) ----
    def _tool_queue_position(job_id: str) -> int:
        # Position in line, counting the currently-running job as position 1.
        ahead = 0
        for jid in app.state.tool_queue_ids:
            if jid == job_id:
                return ahead + 1 + (1 if app.state.active_tool_job_id else 0)
            ahead += 1
        return 0

    def _tool_queued_count() -> int:
        return len(app.state.tool_queue_ids)

    def _tool_public_job(job: dict) -> dict:
        return {
            "id": job["id"],
            "tool": job["tool"],
            "target": job["target"],
            "status": job["status"],
            "current_label": job.get("current_label", ""),
            "keys_applied": job.get("keys_applied", []),
            "found": job.get("found", 0),
            "added": job.get("added", 0),
            "skipped": job.get("skipped", 0),
            "artifact_id": job.get("artifact_id"),
            "error": job.get("error", ""),
            "queue_position": _tool_queue_position(job["id"]),
            "queued_count": _tool_queued_count(),
        }

    def _prune_tool_jobs() -> None:
        now = datetime.utcnow()
        for job_id in list(app.state.tool_jobs):
            job = app.state.tool_jobs.get(job_id)
            if not job or job["status"] in ("pending", "running"):
                continue
            finished_at = job.get("finished_at")
            if not finished_at:
                continue
            if (now - finished_at).total_seconds() > 3600:
                app.state.tool_jobs.pop(job_id, None)
                if job_id in app.state.tool_queue_ids:
                    app.state.tool_queue_ids.remove(job_id)

    async def _run_tool_job(job_id: str) -> None:
        job = app.state.tool_jobs.get(job_id)
        if not job:
            return
        try:
            job["status"] = "running"
            job["updated_at"] = datetime.utcnow().isoformat()
            spec = app.state.tools_registry[job["tool"]]
            targets = job.get("targets") or [job["target"]]
            keys = st._tool_keys_for(job["tool"])
            total_found = 0
            total_added = 0
            last_artifact_id = None
            target_errors = []
            current_target = job.get("target") or ""

            def _log_lines(result: dict) -> list:
                lines = []
                for stream in (result.get("raw_error") or "", result.get("raw") or ""):
                    for ln in stream.splitlines():
                        ln = _ANSI_RE.sub("", ln)
                        if ln.strip():
                            lines.append(f"# log|{ln}")
                return lines

            if spec.name == "cero":
                # Cero is a batch tool: one run over the whole host list (stdin),
                # not a per-target argv loop.
                ports = job.get("ports") or _CERO_DEFAULT_PORTS
                host_list = [h for h in targets if h]
                job["current_label"] = (
                    f"Probing {len(host_list)} host(s) with {spec.label} (ports {ports})..."
                )
                job["updated_at"] = datetime.utcnow().isoformat()
                result = await asyncio.to_thread(run_cero, spec, host_list, ports, st.ws.bin_dir)
                header = (
                    f"# tool=cero hosts={len(host_list)} ports={ports} job={job_id} "
                    f"ts={datetime.utcnow().isoformat()}"
                )
                if result.get("fqdns"):
                    body = "\n".join([header, *result["fqdns"]]) + "\n"
                    stored = st.ws.store_text(
                        body, f"cero_batch_{job_id[:8]}.txt", prefix="tool_run"
                    )
                    with st.SessionLocal() as s:
                        art = upsert_artifact(s, "subdomains_tool", stored)
                        added = import_subdomains(s, art, stored)
                        last_artifact_id = art.id
                    tail = f"# done found={len(result['fqdns'])} added={added}\n"
                    if not result.get("ok"):
                        target_error = result.get("error") or "tool error"
                        target_errors.append(f"cero: {target_error[:300]}")
                        tail += (
                            f"# error=cero: {target_error.replace(chr(10), ' | ')[:500]}\n"
                        )
                    logs = _log_lines(result)
                    if logs:
                        tail += "\n".join(logs) + "\n"
                    with stored.open("a", encoding="utf-8") as fh:
                        fh.write(tail)
                    total_found = len(result["fqdns"])
                    total_added = added
                elif not result.get("ok"):
                    err_text = (
                        (result.get("error") or "cero produced no subdomains")
                        .replace("\n", " | ")[:500]
                    )
                    target_errors.append(err_text)
                    body = (
                        f"{header}\n"
                        f"# error={err_text}\n"
                        f"# done found=0 added=0\n"
                    )
                    logs = _log_lines(result)
                    if logs:
                        body += "\n".join(logs) + "\n"
                    stored = st.ws.store_text(
                        body, f"cero_batch_{job_id[:8]}_failed.txt", prefix="tool_run"
                    )
                    with st.SessionLocal() as s:
                        upsert_artifact(s, "subdomains_tool", stored)
                job["found"] = total_found
                job["added"] = total_added
                job["skipped"] = max(0, total_found - total_added)
                job["artifact_id"] = last_artifact_id
                if target_errors and total_found == 0:
                    job["status"] = "failed"
                    job["error"] = target_errors[0][:500]
                    job["current_label"] = "Failed"
                else:
                    job["status"] = "completed"
                    job["error"] = ""
                    if total_found:
                        job["current_label"] = (
                            f"Done: {total_added} new, {total_found - total_added} already known"
                        )
                    else:
                        job["current_label"] = "Done: no subdomains found"
                    if target_errors:
                        job["current_label"] += " · error (see log)"
                return

            if spec.name == "prowler":
                # Prowler is a long multi-phase run: one `prowler full` process
                # writes result files (results.json, per-phase files,
                # documents/) into a temp output dir. Store each file as an
                # artifact, ingest via parsers.ingest_prowler_results, and keep
                # the stderr (zerolog) stream as the run log.
                target = (job.get("target") or "").strip()
                options = job.get("options") or {}
                job["current_label"] = f"Running {spec.label} full scan against {target}..."
                job["updated_at"] = datetime.utcnow().isoformat()
                result = await asyncio.to_thread(
                    run_prowler,
                    spec,
                    target,
                    st.ws.bin_dir,
                    job.get("wordlist") or "",
                    bool(options.get("no_bruteforce")),
                    tuple(options.get("skip_phases") or ()),
                    int(options.get("max_downloads") or 100),
                    int(options.get("max_pages") or 2),
                    float(options.get("delay") or 10),
                )
                out_dir = Path(result["out_dir"]) if result.get("out_dir") else None
                stored_files: dict = {}
                documents: dict = {}
                results_stored = None
                ingest: dict | None = None
                last_artifact_id = None
                if out_dir and out_dir.is_dir():
                    if (out_dir / "results.json").is_file():
                        results_stored = st.ws.store_upload(out_dir / "results.json", prefix="tool_run")
                        # Defensively rebuild any per-phase file missing from
                        # the output dir out of results.json (Prowler only
                        # writes files for non-empty phases).
                        try:
                            rebuilt = extract_prowler_result_files(
                                out_dir / "results.json", out_dir / "rebuilt"
                            )
                            for fname, p in rebuilt.items():
                                if fname not in stored_files:
                                    stored_files[fname] = st.ws.store_upload(p, prefix="tool_run")
                        except Exception:
                            pass
                    for fname in PROWLER_RESULT_FILES:
                        p = out_dir / fname
                        if p.is_file() and fname not in stored_files:
                            stored_files[fname] = st.ws.store_upload(p, prefix="tool_run")
                    docs_dir = out_dir / "documents"
                    if docs_dir.is_dir():
                        for p in sorted(docs_dir.iterdir()):
                            if p.is_file():
                                documents[p.name] = st.ws.store_upload(p, prefix="tool_run")
                if stored_files or documents or results_stored is not None:
                    if results_stored is None:
                        results_stored = st.ws.store_text(
                            (
                                f"# tool=prowler target={target} job={job_id} "
                                f"ts={datetime.utcnow().isoformat()}\n"
                                "# results.json not found; per-phase files ingested directly\n"
                            ),
                            f"prowler_results_{job_id[:8]}.txt",
                            prefix="tool_run",
                        )
                    with st.SessionLocal() as s:
                        art = upsert_artifact(s, "prowl_results", results_stored)
                        last_artifact_id = art.id
                        ingest = ingest_prowler_results(s, art, stored_files, documents)
                logs = _log_lines(result)
                done_added = ingest["added"] if ingest else 0
                done_skipped = ingest["skipped"] if ingest else 0
                header = (
                    f"# tool=prowler target={target} job={job_id} "
                    f"ts={datetime.utcnow().isoformat()}"
                )
                body = header + "\n"
                if ingest is not None:
                    for fname, note in (ingest.get("details") or {}).items():
                        body += f"# ingest|{fname}: {note}\n"
                if not result.get("ok"):
                    err_text = (result.get("error") or "prowler error").replace("\n", " | ")
                    target_errors.append(err_text)
                    body += f"# error=prowler: {err_text[:500]}\n"
                body += f"# done found={done_added} skipped={done_skipped}\n"
                if logs:
                    body += "\n".join(logs) + "\n"
                log_stored = st.ws.store_text(
                    body, f"prowler_run_{job_id[:8]}.log", prefix="tool_run"
                )
                with st.SessionLocal() as s:
                    upsert_artifact(s, "prowl_run_log", log_stored)
                total_found = done_added
                total_added = total_found
                if out_dir:
                    shutil.rmtree(out_dir, ignore_errors=True)
                job["found"] = total_found
                job["added"] = total_added
                job["skipped"] = done_skipped
                job["artifact_id"] = last_artifact_id
                if target_errors and total_found == 0:
                    job["status"] = "failed"
                    job["error"] = target_errors[0][:500]
                    job["current_label"] = "Failed"
                else:
                    job["status"] = "completed"
                    job["error"] = ""
                    label_bits = []
                    for fname, note in ((ingest or {}).get("details") or {}).items():
                        m = re.match(r"imported (\d+) via \w+", note)
                        if m:
                            short = re.sub(r"\.(json|txt|csv)$", "", fname)
                            label_bits.append(f"{short} {m.group(1)}")
                    if label_bits:
                        job["current_label"] = "Done: " + ", ".join(label_bits)
                    else:
                        job["current_label"] = "Done: no data ingested"
                    if target_errors:
                        job["current_label"] += " · error (see log)"
                return

            if spec.name == "bbot":
                # BBOT is one long multi-module run: `bbot -t <targets>
                # -o <tmpdir> -om json` writes NDJSON (output.json) into the
                # temp output dir. Store the NDJSON as an artifact, ingest
                # it via parsers.import_bbot and keep the captured streams
                # (ANSI-stripped) as the run log.
                options = job.get("options") or {}
                # Options may store presets as a list (new) or a string
                # (legacy jobs); normalize to a tuple either way.
                raw_preset = options.get("preset") or ()
                if isinstance(raw_preset, str):
                    raw_preset = raw_preset.split()
                presets = tuple(str(p).strip() for p in raw_preset if str(p).strip())
                job["current_label"] = (
                    f"Running {spec.label} against {len(targets)} target(s)..."
                )
                job["updated_at"] = datetime.utcnow().isoformat()
                result = await asyncio.to_thread(
                    run_bbot,
                    spec,
                    targets,
                    st.ws.bin_dir,
                    presets,
                    tuple(options.get("modules") or ()),
                    keys,
                )
                out_dir = Path(result["out_dir"]) if result.get("out_dir") else None
                ndjson_path = Path(result["ndjson"]) if result.get("ndjson") else None
                ingest: dict | None = None
                if ndjson_path is not None and ndjson_path.is_file():
                    stored = st.ws.store_upload(ndjson_path, prefix="tool_run")
                    with st.SessionLocal() as s:
                        art = upsert_artifact(s, "bbot", stored)
                        last_artifact_id = art.id
                        ingest = import_bbot(s, art, stored)
                logs = _log_lines(result)
                done_added = (
                    sum(int(ingest.get(k) or 0) for k in _BBOT_COUNT_KEYS)
                    if ingest
                    else 0
                )
                conflicts = list((ingest or {}).get("conflicts") or [])
                header = (
                    f"# tool=bbot targets={','.join(targets)} job={job_id} "
                    f"ts={datetime.utcnow().isoformat()}"
                )
                body = header + "\n"
                if ingest is not None:
                    for k in _BBOT_COUNT_KEYS:
                        body += f"# ingest|{k}: {int(ingest.get(k) or 0)}\n"
                    for c in conflicts[:25]:
                        body += f"# conflict|{str(c)[:200]}\n"
                if not result.get("ok"):
                    err_text = (result.get("error") or "bbot error").replace("\n", " | ")
                    target_errors.append(err_text)
                    body += f"# error=bbot: {err_text[:500]}\n"
                elif ndjson_path is None:
                    target_errors.append("bbot produced no NDJSON output")
                    body += "# error=bbot: no NDJSON output produced\n"
                body += f"# done found={done_added} added={done_added}\n"
                if logs:
                    body += "\n".join(logs) + "\n"
                log_stored = st.ws.store_text(
                    body, f"bbot_run_{job_id[:8]}.log", prefix="tool_run"
                )
                with st.SessionLocal() as s:
                    upsert_artifact(s, "bbot_run_log", log_stored)
                total_found = done_added
                total_added = total_found
                if out_dir and out_dir.is_dir():
                    shutil.rmtree(out_dir, ignore_errors=True)
                job["found"] = total_found
                job["added"] = total_added
                job["skipped"] = len(conflicts)
                job["artifact_id"] = last_artifact_id
                if target_errors and total_found == 0:
                    job["status"] = "failed"
                    job["error"] = target_errors[0][:500]
                    job["current_label"] = "Failed"
                else:
                    job["status"] = "completed"
                    job["error"] = ""
                    label_bits = []
                    if ingest:
                        for k in _BBOT_COUNT_KEYS:
                            v = int(ingest.get(k) or 0)
                            if v:
                                label_bits.append(f"{k} {v}")
                    if label_bits:
                        job["current_label"] = "Done: " + ", ".join(label_bits)
                    else:
                        job["current_label"] = "Done: no data ingested"
                    if target_errors:
                        job["current_label"] += " · error (see log)"
                return

            if spec.name == "tls_certs":
                # In-process TLS probe: one certificate record per host:port,
                # upserted into the tls_certs raw table (TLS Certificates page).
                ports = (job.get("ports") or "443").strip()
                host_list = [h for h in targets if h]
                job["current_label"] = (
                    f"Probing {len(host_list)} host(s) for TLS certificates (ports {ports})..."
                )
                job["updated_at"] = datetime.utcnow().isoformat()
                result = await asyncio.to_thread(run_tls_certs, host_list, ports)
                certs = result.get("certs") or []
                ok_certs = [c for c in certs if c.get("ok")]
                header = (
                    f"# tool=tls_certs hosts={len(host_list)} ports={ports} job={job_id} "
                    f"ts={datetime.utcnow().isoformat()}"
                )
                body = header + "\n"
                if not result.get("ok") and result.get("raw_error"):
                    err_text = result["raw_error"].strip()
                    target_errors.append(err_text[:300])
                    body += f"# error=tlscerts: {err_text[:500].replace(chr(10), ' | ')}\n"
                for rec in certs:
                    if rec.get("ok"):
                        body += (
                            f"{rec['host']}:{rec['port']} CN={rec['subject_cn']} "
                            f"issuer={rec['issuer']} serial={rec['serial']} "
                            f"valid {rec['not_before']} -> {rec['not_after']} "
                            f"sha256={rec['sha256']}\n"
                        )
                    else:
                        body += f"{rec['host']}:{rec['port']} {rec.get('error') or 'error'}\n"
                body += f"# done found={len(ok_certs)} added={len(ok_certs)}\n"
                logs = _log_lines(result)
                if logs:
                    body += "\n".join(logs) + "\n"
                stored = st.ws.store_text(
                    body, f"tls_certs_{job_id[:8]}.txt", prefix="tool_run"
                )
                with st.SessionLocal() as s:
                    art = upsert_artifact(s, "tls_run_log", stored)
                    last_artifact_id = art.id
                if ok_certs:
                    now_iso = datetime.utcnow().isoformat()
                    with st.db() as s:
                        for rec in ok_certs:
                            s.execute(
                                text(
                                    "INSERT INTO tls_certs "
                                    "(host, port, subject_cn, subject, issuer, serial, sans, "
                                    " not_before, not_after, sha256, source_job, created_at) "
                                    "VALUES (:host, :port, :subject_cn, :subject, :issuer, :serial, "
                                    " :sans, :not_before, :not_after, :sha256, :source_job, :created_at) "
                                    "ON CONFLICT(host, port) DO UPDATE SET "
                                    "subject_cn=excluded.subject_cn, subject=excluded.subject, "
                                    "issuer=excluded.issuer, serial=excluded.serial, sans=excluded.sans, "
                                    "not_before=excluded.not_before, not_after=excluded.not_after, "
                                    "sha256=excluded.sha256, source_job=excluded.source_job, "
                                    "created_at=excluded.created_at"
                                ),
                                {
                                    "host": rec["host"],
                                    "port": rec["port"],
                                    "subject_cn": rec["subject_cn"],
                                    "subject": rec["subject"],
                                    "issuer": rec["issuer"],
                                    "serial": rec["serial"],
                                    "sans": rec["sans"],
                                    "not_before": rec["not_before"],
                                    "not_after": rec["not_after"],
                                    "sha256": rec["sha256"],
                                    "source_job": job_id,
                                    "created_at": now_iso,
                                },
                            )
                        s.commit()
                total_found = len(ok_certs)
                total_added = len(ok_certs)
                job["found"] = total_found
                job["added"] = total_added
                job["skipped"] = max(0, len(certs) - len(ok_certs))
                job["artifact_id"] = last_artifact_id
                if target_errors and total_found == 0:
                    job["status"] = "failed"
                    job["error"] = target_errors[0][:500]
                    job["current_label"] = "Failed"
                else:
                    job["status"] = "completed"
                    job["error"] = ""
                    job["current_label"] = (
                        f"Done: {total_added} certificate(s) stored"
                        if total_added
                        else "Done: no certificates retrieved"
                    )
                    if target_errors:
                        job["current_label"] += " · error (see log)"
                return

            if spec.name == "gobuster_vhost":
                # VHost brute-force: one gobuster vhost pass per ip:port socket;
                # catch-all responses are filtered and SHA-256 verified in-process
                # (see run_vhost_socket). One artifact per socket.
                sockets = [x for x in (job.get("sockets") or targets) if x]
                job["current_label"] = f"Brute-forcing vhosts on {len(sockets)} socket(s)..."
                job["updated_at"] = datetime.utcnow().isoformat()
                wl_path = ""
                used_discovered = False
                try:
                    wl = (job.get("wordlist") or "").strip()
                    used_discovered = job.get("wordlist_source") == "discovered"
                    if not used_discovered and not wl:
                        # Default: brute-force the subdomains already discovered
                        # in the database; fall back to the tool's generic
                        # wordlist only when nothing has been discovered yet.
                        with st.SessionLocal() as s:
                            used_discovered = (
                                s.scalar(select(func.count()).select_from(Subdomain)) > 0
                            )
                    if used_discovered:
                        with st.SessionLocal() as s:
                            fqdns = [
                                f for f in s.execute(
                                    select(Subdomain.fqdn).order_by(Subdomain.fqdn)
                                ).scalars().all() if f
                            ]
                        fd, wl_path = tempfile.mkstemp(prefix="vhost_discovered_", suffix=".txt")
                        try:
                            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                                fh.write("\n".join(fqdns) + ("\n" if fqdns else ""))
                        except Exception:
                            os.close(fd)
                            raise
                        wl_desc = f"discovered({len(fqdns)})"
                    else:
                        wl = wl or spec.wordlist_default or ""
                        if wl.lower().startswith(("http://", "https://")):
                            wl_path = await asyncio.to_thread(_materialize_wordlist, wl)
                        else:
                            wl_path = wl
                        wl_desc = wl
                    # Run sockets in small parallel batches: all coroutines are
                    # started, but the semaphore caps concurrent gobuster runs.
                    vhost_sem = asyncio.Semaphore(_VHOST_CONCURRENCY)

                    async def _run_vhost_socket_task(i: int, sock: str) -> None:
                        nonlocal total_found, total_added, last_artifact_id
                        async with vhost_sem:
                            n = len(sockets)
                            job["current_label"] = (
                                f"VHost {sock} ({i}/{n})..." if n > 1 else f"VHost {sock}..."
                            )
                            job["updated_at"] = datetime.utcnow().isoformat()
                            result = await asyncio.to_thread(
                                run_vhost_socket, spec, sock, wl_path, st.ws.bin_dir
                            )
                            lines = result.get("lines") or []
                            header = (
                                f"# tool=vhost target={sock} wordlist={wl_desc} job={job_id} "
                                f"ts={datetime.utcnow().isoformat()}"
                            )
                            fname = f"vhost_{sock.replace(':', '_')}_{job_id[:8]}.txt"
                            tail = ""
                            if lines:
                                total_found += len(lines)
                                stored = st.ws.store_text(
                                    header + "\n" + "\n".join(lines) + "\n",
                                    fname, prefix="tool_run",
                                )
                                with st.SessionLocal() as s:
                                    art = upsert_artifact(s, "subdomains_tool", stored)
                                    added = import_subdomains(s, art, stored)
                                    last_artifact_id = art.id
                                total_added += added
                                tail = f"# done found={len(lines)} added={added}\n"
                                if not result.get("ok"):
                                    err_text = result.get("error") or "vhost error"
                                    target_errors.append(f"{sock}: {err_text[:300]}")
                                    tail += (
                                        f"# error={sock}: {err_text.replace(chr(10), ' | ')[:500]}\n"
                                    )
                            else:
                                if not result.get("ok"):
                                    err_text = (result.get("error") or "no vhost hits")
                                    target_errors.append(f"{sock}: {err_text[:300]}")
                                    tail = (
                                        f"# error={sock}: {err_text.replace(chr(10), ' | ')[:500]}\n"
                                    )
                                tail += "# done found=0 added=0\n"
                                stored = st.ws.store_text(header + "\n", fname, prefix="tool_run")
                                with st.SessionLocal() as s:
                                    upsert_artifact(s, "subdomains_tool", stored)
                            logs = _log_lines(result)
                            if tail or logs:
                                with stored.open("a", encoding="utf-8") as fh:
                                    fh.write(tail)
                                    if logs:
                                        fh.write("\n".join(logs) + "\n")

                    await asyncio.gather(
                        *(_run_vhost_socket_task(i, sock) for i, sock in enumerate(sockets, 1))
                    )
                finally:
                    # Only unlink the discovered-subdomain temp list; wordlists
                    # materialized from URLs are cached and reused by other jobs.
                    if used_discovered and wl_path:
                        try:
                            os.unlink(wl_path)
                        except OSError:
                            pass
                job["found"] = total_found
                job["added"] = total_added
                job["skipped"] = max(0, total_found - total_added)
                job["artifact_id"] = last_artifact_id
                if target_errors and total_found == 0:
                    job["status"] = "failed"
                    job["error"] = target_errors[0][:500]
                    job["current_label"] = "Failed"
                else:
                    job["status"] = "completed"
                    job["error"] = ""
                    if total_found:
                        job["current_label"] = (
                            f"Done: {total_added} new, {total_found - total_added} already known"
                        )
                    else:
                        job["current_label"] = "Done: no vhosts found"
                    if target_errors:
                        job["current_label"] += f" · {len(target_errors)} socket(s) failed (see log)"
                return

            if spec.name == "dnsx_reverse":
                # Reverse DNS: one dnsx -ptr pass over all selected IPs
                # (stdin), single run against the resolver set. Found FQDNs
                # are imported directly; a zero-hit run is a legitimate
                # "no PTR records" completion, not a failure.
                ips = [x for x in (job.get("ips") or targets) if x]
                resolvers = (job.get("resolvers") or ",".join(REVDNS_RESOLVERS)).strip()
                job["current_label"] = f"Resolving PTR records for {len(ips)} IP(s)..."
                job["updated_at"] = datetime.utcnow().isoformat()
                result = await asyncio.to_thread(run_rev_dns, spec, ips, resolvers, st.ws.bin_dir)
                lines = result.get("lines") or []
                header = (
                    f"# tool=revdns target={len(ips)} "
                    f"resolvers={len(resolvers.split(','))} "
                    f"job={job_id} ts={datetime.utcnow().isoformat()}"
                )
                fname = f"revdns_{job_id[:8]}.txt"
                if lines:
                    total_found += len(lines)
                    stored = st.ws.store_text(header + "\n" + "\n".join(lines) + "\n", fname, prefix="tool_run")
                    with st.SessionLocal() as s:
                        art = upsert_artifact(s, "subdomains_tool", stored)
                        added = import_subdomains(s, art, stored)
                        last_artifact_id = art.id
                    total_added += added
                    tail = f"# done found={len(lines)} added={added}\n"
                    if not result.get("ok"):
                        err_text = result.get("error") or "revdns error"
                        target_errors.append(f"revdns: {err_text[:300]}")
                        tail += f"# error=revdns: {err_text.replace(chr(10), ' | ')[:500]}\n"
                else:
                    if not result.get("ok"):
                        err_text = result.get("error") or "no PTR records found"
                        target_errors.append(f"revdns: {err_text[:300]}")
                        tail = f"# error=revdns: {err_text.replace(chr(10), ' | ')[:500]}\n"
                    else:
                        tail = ""
                    tail += "# done found=0 added=0\n"
                    stored = st.ws.store_text(header + "\n", fname, prefix="tool_run")
                    with st.SessionLocal() as s:
                        upsert_artifact(s, "subdomains_tool", stored)
                logs = _log_lines(result)
                if tail or logs:
                    with stored.open("a", encoding="utf-8") as fh:
                        fh.write(tail)
                        if logs:
                            fh.write("\n".join(logs) + "\n")
                job["found"] = total_found
                job["added"] = total_added
                job["skipped"] = max(0, total_found - total_added)
                job["artifact_id"] = last_artifact_id
                if target_errors and total_found == 0:
                    job["status"] = "failed"
                    job["error"] = target_errors[0][:500]
                    job["current_label"] = "Failed"
                else:
                    job["status"] = "completed"
                    job["error"] = ""
                    if total_found:
                        job["current_label"] = (
                            f"Done: {total_added} new, {total_found - total_added} already known"
                        )
                    else:
                        job["current_label"] = "Done: no PTR records found"
                return

            wordlist_note = f" wordlist={job['wordlist']}" if job.get("wordlist") else ""
            for i, tgt in enumerate(targets, 1):
                n = len(targets)
                current_target = tgt
                job["current_label"] = (
                    f"Running {job['tool']} against {tgt} ({i}/{n})..."
                    if n > 1
                    else f"Running {job['tool']} against {tgt}..."
                )
                job["updated_at"] = datetime.utcnow().isoformat()
                if spec.builtin:
                    result = await asyncio.to_thread(run_builtin, spec, tgt)
                else:
                    result = await asyncio.to_thread(
                        run_tool, spec, tgt, st.ws.bin_dir, keys, job.get("wordlist")
                    )
                if not result.get("fqdns"):
                    if result.get("ok"):
                        # Tool ran fine but found nothing: a valid result, not an error.
                        continue
                    # Hard failure for this target: log it and keep running the rest.
                    target_error = result.get("error") or "tool produced no subdomains"
                    target_errors.append(f"{tgt}: {target_error[:300]}")
                    err_text = target_error.replace("\n", " | ")[:500]
                    header = (
                        f"# tool={job['tool']} target={tgt}{wordlist_note} job={job_id} "
                        f"ts={datetime.utcnow().isoformat()}"
                    )
                    body = (
                        f"{header}\n"
                        f"# error={tgt}: {err_text}\n"
                        f"# done found=0 added=0\n"
                    )
                    logs = _log_lines(result)
                    if logs:
                        body += "\n".join(logs) + "\n"
                    fname = f"{job['tool']}_{tgt.replace(' ', '_')}_failed.txt"
                    stored = st.ws.store_text(body, fname, prefix="tool_run")
                    with st.SessionLocal() as s:
                        upsert_artifact(s, "subdomains_tool", stored)
                    continue
                header = (
                    f"# tool={job['tool']} target={tgt}{wordlist_note} job={job_id} "
                    f"ts={datetime.utcnow().isoformat()}"
                )
                body = "\n".join([header, *result["fqdns"]]) + "\n"
                stored = st.ws.store_text(body, f"{job['tool']}_{tgt}.txt", prefix="tool_run")
                with st.SessionLocal() as s:
                    art = upsert_artifact(s, "subdomains_tool", stored)
                    added = import_subdomains(s, art, stored)
                    last_artifact_id = art.id
                tail = f"# done found={len(result['fqdns'])} added={added}\n"
                if not result.get("ok"):
                    # e.g. timeout that still produced output: keep the result, log the error.
                    target_error = result.get("error") or "tool error"
                    target_errors.append(f"{tgt}: {target_error[:300]}")
                    tail += (
                        f"# error={tgt}: {target_error.replace(chr(10), ' | ')[:500]}\n"
                    )
                logs = _log_lines(result)
                if logs:
                    tail += "\n".join(logs) + "\n"
                with stored.open("a", encoding="utf-8") as fh:
                    fh.write(tail)
                total_found += len(result["fqdns"])
                total_added += added
            job["found"] = total_found
            job["added"] = total_added
            job["skipped"] = max(0, total_found - total_added)
            job["artifact_id"] = last_artifact_id
            if target_errors and total_found == 0:
                job["status"] = "failed"
                job["error"] = (
                    f"{len(target_errors)} of {len(targets)} targets failed; {target_errors[0]}"
                )[:500]
                job["current_label"] = "Failed"
            else:
                job["status"] = "completed"
                job["error"] = ""
                if total_found:
                    job["current_label"] = (
                        f"Done: {total_added} new, {total_found - total_added} already known"
                    )
                else:
                    job["current_label"] = "Done: no subdomains found"
                if target_errors:
                    job["current_label"] += f" · {len(target_errors)} target(s) failed (see log)"
        except Exception as e:
            job["status"] = "failed"
            job["error"] = str(e)[:500]
            job["current_label"] = "Failed"
            try:
                err_text = str(e).replace("\n", " | ")[:500]
                header = (
                    f"# tool={job['tool']} target={current_target} job={job_id} "
                    f"ts={datetime.utcnow().isoformat()}"
                )
                body = (
                    f"{header}\n"
                    f"# error={err_text}\n"
                    f"# done found=0 added=0\n"
                )
                fname = f"{job['tool']}_{(current_target or 'run').replace(' ', '_')}_failed.txt"
                stored = st.ws.store_text(body, fname, prefix="tool_run")
                with st.SessionLocal() as s:
                    upsert_artifact(s, "subdomains_tool", stored)
            except Exception:
                pass
        finally:
            job["finished_at"] = datetime.utcnow()
            job["updated_at"] = datetime.utcnow().isoformat()
            if app.state.active_tool_job_id == job_id:
                app.state.active_tool_job_id = None
            app.state.tool_active_task = None

    async def _tool_worker() -> None:
        while True:
            job_id = await app.state.tool_queue.get()
            try:
                if job_id in app.state.tool_queue_ids:
                    app.state.tool_queue_ids.remove(job_id)
                job = app.state.tool_jobs.get(job_id)
                if not job or job["status"] != "pending":
                    continue
                app.state.active_tool_job_id = job_id
                app.state.tool_active_task = asyncio.current_task()
                await _run_tool_job(job_id)
            except Exception:
                job = app.state.tool_jobs.get(job_id)
                if job:
                    job["status"] = "failed"
                    job["error"] = "tool worker crashed"
                    job["finished_at"] = datetime.utcnow()
                    job["updated_at"] = datetime.utcnow().isoformat()
            finally:
                if app.state.active_tool_job_id == job_id:
                    app.state.active_tool_job_id = None
                app.state.tool_queue.task_done()

    def _ensure_tool_worker() -> None:
        task = app.state.tool_worker_task
        if task is not None and not task.done():
            return
        app.state.tool_worker_task = asyncio.create_task(_tool_worker())

    @router.get("/api/tools")
    def api_tools():
        out = []
        for spec in app.state.tools_registry.values():
            if spec.builtin:
                out.append(
                    {
                        "name": spec.name,
                        "label": spec.label,
                        "category": spec.category,
                        "available": True,
                        "path": None,
                        "version": "",
                        "builtin": True,
                        "input_mode": spec.input_mode,
                        "network_note": spec.network_note,
                        "install_commands": spec.install_commands,
                        "repo_url": spec.repo_url,
                        "wordlist_default": spec.wordlist_default,
                    }
                )
                continue
            path = find_tool(spec.name, spec, st.ws.bin_dir)
            out.append(
                {
                    "name": spec.name,
                    "label": spec.label,
                    "category": spec.category,
                    "available": path is not None,
                    "path": str(path) if path else None,
                    "version": tool_version(path) if path else "",
                    "builtin": False,
                    "input_mode": spec.input_mode,
                    "network_note": spec.network_note,
                    "install_commands": spec.install_commands,
                    "repo_url": spec.repo_url,
                    "wordlist_default": spec.wordlist_default,
                }
            )
        return {"ok": True, "bin_dir": str(st.ws.bin_dir), "tools": out}

    @router.get("/api/tools/cero/hosts")
    def api_tools_cero_hosts():
        """In-scope hosts (subdomains + IPs/subnets) selectable as cero targets."""
        with st.db() as s:
            ips, subnets, domains, _, domain_all_subs, domain_subs_if_ip, excluded = scope_sets(s)
            sub_ips = list_all_subdomain_ips(s)
            subs = s.execute(select(Subdomain).order_by(Subdomain.fqdn)).scalars().all()
            sub_hosts = []
            for sub in subs:
                fq = (sub.fqdn or "").strip().lower().rstrip(".")
                if not fq:
                    continue
                resolved = sub_ips.get(fq, [])
                if domain_in_scope(
                    fq, domains, domain_all_subs, domain_subs_if_ip,
                    resolved, ips, subnets, excluded,
                ):
                    sub_hosts.append({"label": fq, "type": "subdomain", "value": fq})
            ip_items = s.execute(
                select(ScopeItem)
                .where(ScopeItem.in_scope == 1, ScopeItem.kind.in_(["ip", "subnet"]))
                .order_by(ScopeItem.value)
            ).scalars().all()
            ip_hosts = []
            seen = set()
            for it in ip_items:
                v = (it.value or "").strip().lower().strip(".")
                if not v or v in seen:
                    continue
                seen.add(v)
                ip_hosts.append({
                    "label": v,
                    "type": "subnet" if it.kind == "subnet" else "ip",
                    "value": v,
                })
        return {
            "ok": True,
            "hosts": sub_hosts + ip_hosts,
            "default_ports": _CERO_DEFAULT_PORTS,
        }

    @router.get("/api/tools/vhost/sockets")
    def api_tools_vhost_sockets():
        """Open TCP ip:port sockets on web-ish ports, selectable as vhost targets."""
        with st.db() as s:
            rows = s.execute(
                select(Host.ip, Service.port, Service.service_name)
                .join(Service, Service.host_id == Host.id)
                .where(Service.proto == "tcp", Service.state == "open")
                .order_by(Host.ip, Service.port)
            ).all()
            items = []
            seen = set()
            for ip, port, svc in rows:
                ip = (ip or "").strip()
                if not ip or port is None:
                    continue
                if port not in _VHOST_SOCKET_PORTS:
                    continue
                key = f"{ip}:{port}"
                if key in seen:
                    continue
                seen.add(key)
                items.append({
                    "label": key + (f" ({svc})" if svc else ""),
                    "value": key,
                    "port": int(port),
                })
            discovered = s.scalar(select(func.count()).select_from(Subdomain))
        return {"ok": True, "sockets": items, "discovered_count": int(discovered or 0)}

    @router.get("/api/tools/revdns/ips")
    def api_tools_revdns_ips():
        """IPs from the hosts table, selectable as reverse-DNS targets."""
        with st.db() as s:
            rows = s.execute(
                select(Host.ip, Host.hostname, Host.tag).order_by(Host.ip)
            ).all()
            items = []
            seen = set()
            for ip, hostname, tag in rows:
                ip = (ip or "").strip()
                if not ip or ip in seen:
                    continue
                try:
                    canon = validate_ip(ip)
                except ValueError:
                    continue  # skip non-literal entries (defensive)
                if canon in seen:
                    continue
                seen.add(canon)
                label = canon
                if hostname:
                    label = f"{canon} ({hostname})"
                elif tag:
                    label = f"{canon} ({tag})"
                items.append({"label": label, "value": canon})
        return {
            "ok": True,
            "ips": items,
            "default_resolvers": ",".join(REVDNS_RESOLVERS),
        }

    @router.post("/api/tools/run")
    async def api_tools_run(request: Request):
        try:
            body = await request.json()
        except Exception:
            return JSONResponse({"ok": False, "error": "Invalid JSON"}, status_code=400)
        tool = str(body.get("tool") or "").strip()
        target_raw = str(body.get("target") or "").strip()
        spec = app.state.tools_registry.get(tool)
        if not spec:
            return JSONResponse({"ok": False, "error": "Unknown tool"}, status_code=400)
        if spec.category not in ("subdomain", "osint"):
            return JSONResponse(
                {"ok": False, "error": f"{spec.label} is not a runnable recon tool"},
                status_code=400,
            )
        if spec.name == "cero":
            raw_hosts = body.get("hosts")
            if not isinstance(raw_hosts, list):
                return JSONResponse({"ok": False, "error": "hosts must be a list"}, status_code=400)
            hosts: list = []
            for h in raw_hosts:
                h = str(h or "").strip()
                if not h:
                    continue
                if h.startswith("-"):
                    return JSONResponse({"ok": False, "error": "invalid host"}, status_code=400)
                if h in hosts:
                    continue
                hosts.append(h)
            if not hosts:
                return JSONResponse({"ok": False, "error": "select at least one host"}, status_code=400)
            if len(hosts) > 500:
                return JSONResponse(
                    {"ok": False, "error": "too many hosts (max 500 per run)"}, status_code=400
                )
            ports = re.sub(r"[^0-9,]", "", str(body.get("ports") or ""))
            if not ports.strip(","):
                return JSONResponse({"ok": False, "error": "ports are required"}, status_code=400)
            if not find_tool(spec.name, spec, st.ws.bin_dir):
                return JSONResponse(
                    {
                        "ok": False,
                        "error": f"{spec.label} is not installed — see the Tools page for install commands.",
                    },
                    status_code=400,
                )
            _prune_tool_jobs()
            if len(app.state.tool_queue_ids) >= 5:
                return JSONResponse(
                    {"ok": False, "error": "Tool run queue is full (max 5 waiting)"},
                    status_code=409,
                )
            job_id = uuid.uuid4().hex
            now = datetime.utcnow()
            job = {
                "id": job_id,
                "tool": spec.name,
                "target": f"{len(hosts)} host(s)",
                "targets": hosts,
                "ports": ports,
                "status": "pending",
                "current_label": "Queued...",
                "keys_applied": sorted(st._tool_keys_for(spec.name).keys()),
                "found": 0,
                "added": 0,
                "skipped": 0,
                "artifact_id": None,
                "error": "",
                "created_at": now,
                "updated_at": now,
                "finished_at": None,
            }
            app.state.tool_jobs[job_id] = job
            app.state.tool_queue_ids.append(job_id)
            app.state.tool_queue.put_nowait(job_id)
            _ensure_tool_worker()
            return {"ok": True, "job": _tool_public_job(job), "queue_position": _tool_queue_position(job_id)}
        if spec.name == "tls_certs":
            raw_hosts = body.get("hosts")
            if not isinstance(raw_hosts, list):
                return JSONResponse({"ok": False, "error": "hosts must be a list"}, status_code=400)
            hosts: list = []
            for h in raw_hosts:
                h = str(h or "").strip()
                if not h:
                    continue
                if h.startswith("-"):
                    return JSONResponse({"ok": False, "error": "invalid host"}, status_code=400)
                if h in hosts:
                    continue
                hosts.append(h)
            if not hosts:
                return JSONResponse({"ok": False, "error": "select at least one host"}, status_code=400)
            if len(hosts) > 500:
                return JSONResponse(
                    {"ok": False, "error": "too many hosts (max 500 per run)"}, status_code=400
                )
            ports = re.sub(r"[^0-9,]", "", str(body.get("ports") or "")).strip(",")
            if not ports:
                return JSONResponse({"ok": False, "error": "ports are required"}, status_code=400)
            _prune_tool_jobs()
            if len(app.state.tool_queue_ids) >= 5:
                return JSONResponse(
                    {"ok": False, "error": "Tool run queue is full (max 5 waiting)"},
                    status_code=409,
                )
            job_id = uuid.uuid4().hex
            now = datetime.utcnow()
            job = {
                "id": job_id,
                "tool": spec.name,
                "target": f"{len(hosts)} host(s)",
                "targets": hosts,
                "ports": ports,
                "status": "pending",
                "current_label": "Queued...",
                "keys_applied": sorted(st._tool_keys_for(spec.name).keys()),
                "found": 0,
                "added": 0,
                "skipped": 0,
                "artifact_id": None,
                "error": "",
                "created_at": now,
                "updated_at": now,
                "finished_at": None,
            }
            app.state.tool_jobs[job_id] = job
            app.state.tool_queue_ids.append(job_id)
            app.state.tool_queue.put_nowait(job_id)
            _ensure_tool_worker()
            return {"ok": True, "job": _tool_public_job(job), "queue_position": _tool_queue_position(job_id)}
        if spec.name == "prowler":
            if len(target_raw.split()) > 1:
                return JSONResponse(
                    {"ok": False, "error": "Prowler takes a single target domain"},
                    status_code=400,
                )
            try:
                target = validate_target(target_raw)
            except ValueError as e:
                return JSONResponse({"ok": False, "error": str(e)}, status_code=400)
            wordlist = str(body.get("wordlist") or "").strip()
            if wordlist:
                try:
                    wordlist = validate_wordlist(wordlist)
                except ValueError as e:
                    return JSONResponse({"ok": False, "error": str(e)}, status_code=400)
            options_raw = body.get("options") or {}
            if not isinstance(options_raw, dict):
                return JSONResponse({"ok": False, "error": "options must be an object"}, status_code=400)
            try:
                options = {
                    "no_bruteforce": bool(options_raw.get("no_bruteforce")),
                    "skip_phases": [
                        str(p).strip()
                        for p in (options_raw.get("skip_phases") or [])
                        if str(p).strip()
                    ],
                    "max_downloads": int(options_raw.get("max_downloads") or 100),
                    "max_pages": int(options_raw.get("max_pages") or 2),
                    "delay": float(options_raw.get("delay") or 10),
                }
            except (TypeError, ValueError):
                return JSONResponse({"ok": False, "error": "invalid option value"}, status_code=400)
            if not (0 <= options["delay"] <= 3600):
                return JSONResponse({"ok": False, "error": "delay must be 0-3600 seconds"}, status_code=400)
            if not (1 <= options["max_downloads"] <= 500):
                return JSONResponse({"ok": False, "error": "max_downloads must be 1-500"}, status_code=400)
            if not (1 <= options["max_pages"] <= 50):
                return JSONResponse({"ok": False, "error": "max_pages must be 1-50"}, status_code=400)
            if not find_tool(spec.name, spec, st.ws.bin_dir):
                return JSONResponse(
                    {
                        "ok": False,
                        "error": f"{spec.label} is not installed — see the Tools page for install commands.",
                    },
                    status_code=400,
                )
            _prune_tool_jobs()
            if len(app.state.tool_queue_ids) >= 5:
                return JSONResponse(
                    {"ok": False, "error": "Tool run queue is full (max 5 waiting)"},
                    status_code=409,
                )
            job_id = uuid.uuid4().hex
            now = datetime.utcnow()
            job = {
                "id": job_id,
                "tool": spec.name,
                "target": target,
                "targets": [target],
                "wordlist": wordlist,
                "options": options,
                "status": "pending",
                "current_label": "Queued...",
                "keys_applied": sorted(st._tool_keys_for(spec.name).keys()),
                "found": 0,
                "added": 0,
                "skipped": 0,
                "artifact_id": None,
                "error": "",
                "created_at": now,
                "updated_at": now,
                "finished_at": None,
            }
            app.state.tool_jobs[job_id] = job
            app.state.tool_queue_ids.append(job_id)
            app.state.tool_queue.put_nowait(job_id)
            _ensure_tool_worker()
            return {"ok": True, "job": _tool_public_job(job), "queue_position": _tool_queue_position(job_id)}
        if spec.name == "bbot":
            # Multi-target: space/comma separated, 1..20 targets (bbot also
            # accepts IPs and CIDRs, so no strict FQDN validation).
            parts = [p for p in target_raw.replace(",", " ").split() if p.strip()]
            targets: list = []
            for p in parts:
                t = p.strip().lower()
                if t.startswith("-"):
                    return JSONResponse(
                        {"ok": False, "error": "invalid target"}, status_code=400
                    )
                if len(t) > 253:
                    return JSONResponse(
                        {"ok": False, "error": f"target too long: {t[:40]}"},
                        status_code=400,
                    )
                if t not in targets:
                    targets.append(t)
            if not targets:
                return JSONResponse(
                    {"ok": False, "error": "at least one target is required"},
                    status_code=400,
                )
            if len(targets) > 20:
                return JSONResponse(
                    {"ok": False, "error": "too many targets (max 20 per run)"},
                    status_code=400,
                )
            options_raw = body.get("options") or {}
            if not isinstance(options_raw, dict):
                return JSONResponse(
                    {"ok": False, "error": "options must be an object"},
                    status_code=400,
                )
            # Presets: named bbot profiles as a space-separated string or a
            # list; each becomes its own `-p` flag at run time.
            raw_presets = options_raw.get("preset") or []
            if isinstance(raw_presets, str):
                raw_presets = raw_presets.split()
            if not isinstance(raw_presets, list):
                return JSONResponse(
                    {"ok": False, "error": "preset must be a string or list"},
                    status_code=400,
                )
            presets: list = []
            for p in raw_presets:
                p = str(p).strip()
                if not p:
                    continue
                if not re.fullmatch(r"[A-Za-z0-9_-]+", p):
                    return JSONResponse(
                        {"ok": False, "error": f"invalid preset name: {p[:40]}"},
                        status_code=400,
                    )
                if p not in presets:
                    presets.append(p)
            if len(presets) > 10:
                return JSONResponse(
                    {"ok": False, "error": "too many presets (max 10)"},
                    status_code=400,
                )
            raw_modules = options_raw.get("modules") or []
            if isinstance(raw_modules, str):
                raw_modules = raw_modules.split()
            if not isinstance(raw_modules, list):
                return JSONResponse(
                    {"ok": False, "error": "modules must be a list"}, status_code=400
                )
            modules: list = []
            for m in raw_modules:
                m = str(m).strip()
                if not m:
                    continue
                if not re.fullmatch(r"[A-Za-z0-9_-]+", m):
                    return JSONResponse(
                        {"ok": False, "error": f"invalid module name: {m[:40]}"},
                        status_code=400,
                    )
                if m not in modules:
                    modules.append(m)
            if len(modules) > 30:
                return JSONResponse(
                    {"ok": False, "error": "too many modules (max 30)"},
                    status_code=400,
                )
            if not find_tool(spec.name, spec, st.ws.bin_dir):
                return JSONResponse(
                    {
                        "ok": False,
                        "error": f"{spec.label} is not installed — see the Tools page for install commands.",
                    },
                    status_code=400,
                )
            _prune_tool_jobs()
            if len(app.state.tool_queue_ids) >= 5:
                return JSONResponse(
                    {"ok": False, "error": "Tool run queue is full (max 5 waiting)"},
                    status_code=409,
                )
            job_id = uuid.uuid4().hex
            now = datetime.utcnow()
            job = {
                "id": job_id,
                "tool": spec.name,
                "target": targets[0] if len(targets) == 1 else f"{len(targets)} targets",
                "targets": targets,
                "options": {"preset": presets, "modules": modules},
                "status": "pending",
                "current_label": "Queued...",
                "keys_applied": sorted(st._tool_keys_for(spec.name).keys()),
                "found": 0,
                "added": 0,
                "skipped": 0,
                "artifact_id": None,
                "error": "",
                "created_at": now,
                "updated_at": now,
                "finished_at": None,
            }
            app.state.tool_jobs[job_id] = job
            app.state.tool_queue_ids.append(job_id)
            app.state.tool_queue.put_nowait(job_id)
            _ensure_tool_worker()
            return {"ok": True, "job": _tool_public_job(job), "queue_position": _tool_queue_position(job_id)}
        if spec.name == "gobuster_vhost":
            raw_sockets = body.get("sockets")
            if not isinstance(raw_sockets, list):
                return JSONResponse({"ok": False, "error": "sockets must be a list"}, status_code=400)
            sockets: list = []
            for v in raw_sockets:
                try:
                    sock = validate_socket(str(v or ""))
                except ValueError:
                    return JSONResponse({"ok": False, "error": "invalid socket in list"}, status_code=400)
                if sock not in sockets:
                    sockets.append(sock)
            if not sockets:
                return JSONResponse({"ok": False, "error": "select at least one socket"}, status_code=400)
            if len(sockets) > _VHOST_MAX_SOCKETS:
                return JSONResponse(
                    {"ok": False, "error": f"too many sockets (max {_VHOST_MAX_SOCKETS} per run)"},
                    status_code=400,
                )
            wordlist = str(body.get("wordlist") or "").strip()
            wordlist_source = str(body.get("wordlist_source") or "").strip()
            if wordlist_source not in ("", "discovered"):
                return JSONResponse({"ok": False, "error": "invalid wordlist_source"}, status_code=400)
            if wordlist_source == "discovered":
                with st.db() as s:
                    fq_count = s.scalar(select(func.count()).select_from(Subdomain))
                if not fq_count:
                    return JSONResponse(
                        {"ok": False, "error": "no discovered subdomains to use as a wordlist"},
                        status_code=400,
                    )
                wordlist = ""  # discovered source overrides any pasted wordlist
            elif wordlist:
                try:
                    wordlist = validate_wordlist(wordlist)
                except ValueError as e:
                    return JSONResponse({"ok": False, "error": str(e)}, status_code=400)
            if not find_tool(spec.name, spec, st.ws.bin_dir):
                return JSONResponse(
                    {
                        "ok": False,
                        "error": f"{spec.label} is not installed — see the Tools page for install commands.",
                    },
                    status_code=400,
                )
            _prune_tool_jobs()
            if len(app.state.tool_queue_ids) >= 5:
                return JSONResponse(
                    {"ok": False, "error": "Tool run queue is full (max 5 waiting)"},
                    status_code=409,
                )
            job_id = uuid.uuid4().hex
            now = datetime.utcnow()
            job = {
                "id": job_id,
                "tool": spec.name,
                "target": f"{len(sockets)} socket(s)",
                "targets": sockets,
                "sockets": sockets,
                "wordlist": wordlist,
                "wordlist_source": wordlist_source,
                "status": "pending",
                "current_label": "Queued...",
                "keys_applied": sorted(st._tool_keys_for(spec.name).keys()),
                "found": 0,
                "added": 0,
                "skipped": 0,
                "artifact_id": None,
                "error": "",
                "created_at": now,
                "updated_at": now,
                "finished_at": None,
            }
            app.state.tool_jobs[job_id] = job
            app.state.tool_queue_ids.append(job_id)
            app.state.tool_queue.put_nowait(job_id)
            _ensure_tool_worker()
            return {"ok": True, "job": _tool_public_job(job), "queue_position": _tool_queue_position(job_id)}
        if spec.name == "dnsx_reverse":
            raw_ips = body.get("ips")
            if not isinstance(raw_ips, list):
                return JSONResponse({"ok": False, "error": "ips must be a list"}, status_code=400)
            ips: list = []
            for v in raw_ips:
                try:
                    ip = validate_ip(str(v or ""))
                except ValueError:
                    return JSONResponse(
                        {"ok": False, "error": "invalid IP in list (IPv4/IPv6 literals only)"},
                        status_code=400,
                    )
                if ip not in ips:
                    ips.append(ip)
            if not ips:
                return JSONResponse({"ok": False, "error": "select at least one IP"}, status_code=400)
            if len(ips) > REVDNS_MAX_IPS:
                return JSONResponse(
                    {"ok": False, "error": f"too many IPs (max {REVDNS_MAX_IPS} per run)"},
                    status_code=400,
                )
            try:
                resolvers = validate_resolvers(str(body.get("resolvers") or ""))
            except ValueError as e:
                return JSONResponse({"ok": False, "error": str(e)}, status_code=400)
            if not find_tool(spec.name, spec, st.ws.bin_dir):
                return JSONResponse(
                    {
                        "ok": False,
                        "error": f"{spec.label} is not installed — see the Tools page for install commands.",
                    },
                    status_code=400,
                )
            _prune_tool_jobs()
            if len(app.state.tool_queue_ids) >= 5:
                return JSONResponse(
                    {"ok": False, "error": "Tool run queue is full (max 5 waiting)"},
                    status_code=409,
                )
            job_id = uuid.uuid4().hex
            now = datetime.utcnow()
            job = {
                "id": job_id,
                "tool": spec.name,
                "target": f"{len(ips)} IP(s)",
                "targets": ips,
                "ips": ips,
                "resolvers": resolvers,
                "status": "pending",
                "current_label": "Queued...",
                "keys_applied": sorted(st._tool_keys_for(spec.name).keys()),
                "found": 0,
                "added": 0,
                "skipped": 0,
                "artifact_id": None,
                "error": "",
                "created_at": now,
                "updated_at": now,
                "finished_at": None,
            }
            app.state.tool_jobs[job_id] = job
            app.state.tool_queue_ids.append(job_id)
            app.state.tool_queue.put_nowait(job_id)
            _ensure_tool_worker()
            return {"ok": True, "job": _tool_public_job(job), "queue_position": _tool_queue_position(job_id)}
        tokens = [t for t in re.split(r"[,\s]+", target_raw) if t]
        if not tokens:
            return JSONResponse({"ok": False, "error": "target is required"}, status_code=400)
        if len(tokens) > 20:
            return JSONResponse(
                {"ok": False, "error": "too many targets (max 20 per run)"}, status_code=400
            )
        targets = []
        try:
            for tok in tokens:
                t = validate_target(tok)
                if t not in targets:
                    targets.append(t)
        except ValueError as e:
            return JSONResponse({"ok": False, "error": str(e)}, status_code=400)
        target = " ".join(targets)
        wordlist = str(body.get("wordlist") or "").strip()
        if wordlist:
            try:
                wordlist = validate_wordlist(wordlist)
            except ValueError as e:
                return JSONResponse({"ok": False, "error": str(e)}, status_code=400)
        if not spec.builtin and not find_tool(spec.name, spec, st.ws.bin_dir):
            return JSONResponse(
                {
                    "ok": False,
                    "error": f"{spec.label} is not installed — see the Tools page for install commands.",
                },
                status_code=400,
            )
        _prune_tool_jobs()
        if len(app.state.tool_queue_ids) >= 5:
            return JSONResponse(
                {"ok": False, "error": "Tool run queue is full (max 5 waiting)"},
                status_code=409,
            )
        job_id = uuid.uuid4().hex
        now = datetime.utcnow()
        job = {
            "id": job_id,
            "tool": spec.name,
            "target": target,
            "targets": targets,
            "wordlist": wordlist,
            "status": "pending",
            "current_label": "Queued...",
            "keys_applied": sorted(st._tool_keys_for(spec.name).keys()),
            "found": 0,
            "added": 0,
            "skipped": 0,
            "artifact_id": None,
            "error": "",
            "created_at": now,
            "updated_at": now,
            "finished_at": None,
        }
        app.state.tool_jobs[job_id] = job
        app.state.tool_queue_ids.append(job_id)
        app.state.tool_queue.put_nowait(job_id)
        _ensure_tool_worker()
        return {"ok": True, "job": _tool_public_job(job), "queue_position": _tool_queue_position(job_id)}

    @router.get("/api/tools/jobs/active")
    def api_tools_jobs_active():
        _prune_tool_jobs()
        running = None
        queued_ids = list(app.state.tool_queue_ids)
        last = None
        for job in app.state.tool_jobs.values():
            if job["status"] == "running":
                running = job
                continue
            if job["status"] == "pending":
                continue
            finished_at = job.get("finished_at")
            if not finished_at:
                continue
            if last is None or finished_at > last.get("finished_at"):
                last = job
        active = running
        if active is None and queued_ids:
            active = app.state.tool_jobs.get(queued_ids[0])
        queued = [
            {"tool": app.state.tool_jobs[jid]["tool"], "target": app.state.tool_jobs[jid]["target"]}
            for jid in queued_ids
            if jid in app.state.tool_jobs
        ]
        return {
            "ok": True,
            "active_job": _tool_public_job(active) if active else None,
            "last_job": _tool_public_job(last) if last else None,
            "queued_count": len(queued),
            "queued": queued,
        }

    @router.get("/api/tools/jobs/{job_id}")
    def api_tools_job_status(job_id: str):
        job = app.state.tool_jobs.get(job_id)
        if not job:
            return JSONResponse({"ok": False, "error": "Job not found"}, status_code=404)
        return {"ok": True, "job": _tool_public_job(job)}

    st._prune_tool_jobs = _prune_tool_jobs
    st.api_tools = api_tools
    return router

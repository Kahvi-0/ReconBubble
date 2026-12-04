from __future__ import annotations
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy import String, Integer, Float, DateTime, ForeignKey, Text, UniqueConstraint
from datetime import datetime
from .db import Base


class Artifact(Base):
    __tablename__ = "artifacts"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    type: Mapped[str] = mapped_column(String(32), index=True)
    filename: Mapped[str] = mapped_column(String(260))
    stored_path: Mapped[str] = mapped_column(String(520))
    sha256: Mapped[str] = mapped_column(String(64), index=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=datetime.utcnow, index=True
    )


class ScopeItem(Base):
    __tablename__ = "scope_items"
    __table_args__ = (UniqueConstraint("kind", "value", name="uq_scope_kind_value"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    kind: Mapped[str] = mapped_column(
        String(32), index=True
    )  # ip, subnet, domain, email_domain
    value: Mapped[str] = mapped_column(String(255), index=True)
    in_scope: Mapped[int] = mapped_column(Integer, default=1, index=True)
    note: Mapped[str] = mapped_column(String(255), default="")
    apply_all_subdomains: Mapped[int] = mapped_column(Integer, default=0)
    apply_subdomains_with_in_scope_ip: Mapped[int] = mapped_column(Integer, default=0)
    sensitive: Mapped[int] = mapped_column(Integer, default=0, index=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=datetime.utcnow, index=True
    )


class ScopeExclusion(Base):
    __tablename__ = "scope_exclusions"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    fqdn: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=datetime.utcnow, index=True
    )


class ScopeConflictDecision(Base):
    """User decision for a scope conflict (item both in-scope and excluded).

    Only non-open decisions are stored: status is 'deferred' (investigate
    later) or 'ignored'. A conflict with no row is implicitly 'open'.
    Resolving a conflict (keep in/out of scope) deletes its row.
    """

    __tablename__ = "scope_conflict_decisions"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    value: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    status: Mapped[str] = mapped_column(String(16), default="deferred", index=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=datetime.utcnow, index=True
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, index=True
    )


class Subdomain(Base):
    __tablename__ = "subdomains"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    fqdn: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    root_domain: Mapped[str] = mapped_column(String(255), index=True, default="")
    prowl_ips: Mapped[str] = mapped_column(Text, default="")
    prowl_registrar: Mapped[str] = mapped_column(String(255), default="")
    prowl_netblocks: Mapped[str] = mapped_column(Text, default="")
    complete: Mapped[int] = mapped_column(Integer, default=0)
    inprogress: Mapped[int] = mapped_column(Integer, default=0)
    waf: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=datetime.utcnow, index=True
    )


class Email(Base):
    __tablename__ = "emails"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    email: Mapped[str] = mapped_column(String(320), unique=True, index=True)
    domain: Mapped[str] = mapped_column(String(255), index=True, default="")
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=datetime.utcnow, index=True
    )


class Host(Base):
    __tablename__ = "hosts"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    ip: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    hostname: Mapped[str] = mapped_column(String(255), default="", index=True)
    os_guess: Mapped[str] = mapped_column(String(255), default="")
    done: Mapped[int] = mapped_column(Integer, default=0)
    complete: Mapped[int] = mapped_column(Integer, default=0)
    inprogress: Mapped[int] = mapped_column(Integer, default=0)
    waf: Mapped[int] = mapped_column(Integer, default=0)
    tag: Mapped[str] = mapped_column(String(64), default="", index=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=datetime.utcnow, index=True
    )
    services: Mapped[list["Service"]] = relationship(
        back_populates="host", cascade="all, delete-orphan"
    )


class Service(Base):
    __tablename__ = "services"
    __table_args__ = (
        UniqueConstraint("host_id", "port", "proto", name="uq_service_host_port_proto"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    host_id: Mapped[int] = mapped_column(ForeignKey("hosts.id"), index=True)
    port: Mapped[int] = mapped_column(Integer, index=True)
    proto: Mapped[str] = mapped_column(String(8), default="tcp", index=True)
    state: Mapped[str] = mapped_column(String(16), default="open", index=True)
    service_name: Mapped[str] = mapped_column(String(64), default="", index=True)
    product: Mapped[str] = mapped_column(String(255), default="")
    version: Mapped[str] = mapped_column(String(255), default="")
    extra_info: Mapped[str] = mapped_column(String(255), default="")
    inspected: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=datetime.utcnow, index=True
    )
    host: Mapped["Host"] = relationship(back_populates="services")
    evidence: Mapped[list["ServiceEvidence"]] = relationship(
        back_populates="service", cascade="all, delete-orphan"
    )


class ServiceEvidence(Base):
    __tablename__ = "service_evidence"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    service_id: Mapped[int] = mapped_column(ForeignKey("services.id"), index=True)
    artifact_id: Mapped[int] = mapped_column(ForeignKey("artifacts.id"), index=True)
    raw_output: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=datetime.utcnow, index=True
    )
    service: Mapped["Service"] = relationship(back_populates="evidence")
    artifact: Mapped["Artifact"] = relationship()


class NseResult(Base):
    """Structured result of a single Nmap <script> element.

    service_id is set for port-level <script> results; host_id (with
    service_id NULL) is set for <hostscript> results.
    """

    __tablename__ = "nse_results"
    __table_args__ = (
        UniqueConstraint("service_id", "script_name", name="uq_nse_service_script"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    service_id: Mapped[int | None] = mapped_column(
        ForeignKey("services.id"), nullable=True, index=True
    )
    host_id: Mapped[int | None] = mapped_column(
        ForeignKey("hosts.id"), nullable=True, index=True
    )
    artifact_id: Mapped[int] = mapped_column(ForeignKey("artifacts.id"), index=True)
    script_name: Mapped[str] = mapped_column(String(128), index=True)
    output: Mapped[str] = mapped_column(Text, default="")
    data_json: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=datetime.utcnow, index=True
    )
    service: Mapped["Service | None"] = relationship()
    host: Mapped["Host | None"] = relationship()


class ServiceFinding(Base):
    """A vulnerability or misconfiguration derived from an NSE script result.

    Derived offline from stored scan data (Risk factor, script output); no
    external lookups. service_id NULL + host_id set = host-level finding
    (from <hostscript>).
    """

    __tablename__ = "service_findings"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    service_id: Mapped[int | None] = mapped_column(
        ForeignKey("services.id"), nullable=True, index=True
    )
    host_id: Mapped[int | None] = mapped_column(
        ForeignKey("hosts.id"), nullable=True, index=True
    )
    script_name: Mapped[str] = mapped_column(String(128), index=True)
    kind: Mapped[str] = mapped_column(
        String(16), index=True
    )  # vulnerability | misconfiguration | info
    severity: Mapped[str] = mapped_column(
        String(16), default="info", index=True
    )  # critical | high | medium | low | info
    title: Mapped[str] = mapped_column(String(255), default="")
    detail: Mapped[str] = mapped_column(Text, default="")
    cves: Mapped[str] = mapped_column(String(255), default="")
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=datetime.utcnow, index=True
    )
    service: Mapped["Service | None"] = relationship()
    host: Mapped["Host | None"] = relationship()


class Document(Base):
    __tablename__ = "documents"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    artifact_id: Mapped[int] = mapped_column(ForeignKey("artifacts.id"), index=True)
    title: Mapped[str] = mapped_column(String(255), default="")
    mime: Mapped[str] = mapped_column(String(128), default="")
    size_bytes: Mapped[int] = mapped_column(Integer, default=0)
    sha256: Mapped[str] = mapped_column(String(64), index=True)
    meta_json: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=datetime.utcnow, index=True
    )
    exif_json: Mapped[str] = mapped_column(Text, default="")


class Note(Base):
    __tablename__ = "notes"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    object_type: Mapped[str] = mapped_column(String(32), index=True)
    object_id: Mapped[int] = mapped_column(Integer, index=True, default=0)
    severity: Mapped[str] = mapped_column(String(16), default="info", index=True)
    tags: Mapped[str] = mapped_column(String(255), default="")
    body: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=datetime.utcnow, index=True
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime, default=datetime.utcnow, index=True
    )


class GlobalNote(Base):
    __tablename__ = "global_notes"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    title: Mapped[str] = mapped_column(String(255), default="")
    body: Mapped[str] = mapped_column(Text, default="")
    order_index: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=datetime.utcnow
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime, default=datetime.utcnow
    )


class CloudItem(Base):
    __tablename__ = "cloud_items"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    provider: Mapped[str] = mapped_column(String(64), index=True)
    name: Mapped[str] = mapped_column(String(255), default="", index=True)
    tenant_id: Mapped[str] = mapped_column(String(128), default="", index=True)
    app_id: Mapped[str] = mapped_column(String(128), default="", index=True)
    primary_domain: Mapped[str] = mapped_column(String(255), default="")
    source_file: Mapped[str] = mapped_column(String(255), default="")
    data_json: Mapped[str] = mapped_column(Text, default="")
    notes: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=datetime.utcnow, index=True
    )


class ValidUser(Base):
    __tablename__ = "valid_users"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    username: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    source: Mapped[str] = mapped_column(String(64), default="")
    notes: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=datetime.utcnow, index=True
    )


class Credential(Base):
    __tablename__ = "credentials"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    username: Mapped[str] = mapped_column(String(255), index=True)
    password: Mapped[str] = mapped_column(String(255))
    service: Mapped[str] = mapped_column(String(128), default="", index=True)
    url: Mapped[str] = mapped_column(String(512), default="")
    notes: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=datetime.utcnow, index=True
    )


class NameItem(Base):
    __tablename__ = "name_items"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    first_name: Mapped[str] = mapped_column(String(255), index=True)
    middle_name: Mapped[str] = mapped_column(String(255), default="")
    last_name: Mapped[str] = mapped_column(String(255), index=True)
    email: Mapped[str] = mapped_column(String(255), default="")
    phone: Mapped[str] = mapped_column(String(64), default="")
    ad_username: Mapped[str] = mapped_column(String(255), default="")
    domain: Mapped[str] = mapped_column(String(255), default="")
    application: Mapped[str] = mapped_column(String(255), default="")
    password: Mapped[str] = mapped_column(String(255), default="")
    ntlm_hash: Mapped[str] = mapped_column(String(255), default="")
    ntlm_v1: Mapped[str] = mapped_column(String(255), default="")
    ntlm_v2: Mapped[str] = mapped_column(Text, default="")
    dcc2: Mapped[str] = mapped_column(Text, default="")
    kerberos_asrep: Mapped[str] = mapped_column(Text, default="")
    kerberos_tgs: Mapped[str] = mapped_column(Text, default="")
    kerberos_key_aes128: Mapped[str] = mapped_column(String(255), default="")
    kerberos_key_aes256: Mapped[str] = mapped_column(String(255), default="")
    password_plaintext: Mapped[int] = mapped_column(Integer, default=0)
    ntlm_hash_cracked: Mapped[int] = mapped_column(Integer, default=0)
    ntlm_v1_cracked: Mapped[int] = mapped_column(Integer, default=0)
    ntlm_v2_cracked: Mapped[int] = mapped_column(Integer, default=0)
    dcc2_cracked: Mapped[int] = mapped_column(Integer, default=0)
    kerberos_asrep_cracked: Mapped[int] = mapped_column(Integer, default=0)
    kerberos_tgs_cracked: Mapped[int] = mapped_column(Integer, default=0)
    kerberos_key_aes128_cracked: Mapped[int] = mapped_column(Integer, default=0)
    kerberos_key_aes256_cracked: Mapped[int] = mapped_column(Integer, default=0)
    tags: Mapped[str] = mapped_column(String(512), default="")
    topology_node_id: Mapped[str] = mapped_column(String(255), default="", index=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=datetime.utcnow, index=True
    )


class DocExtractedName(Base):
    __tablename__ = "doc_extracted_names"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(255), index=True)
    meta_field: Mapped[str] = mapped_column(String(128), index=True)
    document_id: Mapped[int] = mapped_column(ForeignKey("documents.id"), index=True)
    source_file: Mapped[str] = mapped_column(String(512), default="")
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=datetime.utcnow, index=True
    )


class DocExtractedSoftware(Base):
    __tablename__ = "doc_extracted_software"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    software: Mapped[str] = mapped_column(String(255), index=True)
    meta_field: Mapped[str] = mapped_column(String(128), index=True)
    document_id: Mapped[int] = mapped_column(ForeignKey("documents.id"), index=True)
    source_file: Mapped[str] = mapped_column(String(512), default="")
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=datetime.utcnow, index=True
    )


class SocialMedia(Base):
    __tablename__ = "social_media"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    platform: Mapped[str] = mapped_column(String(64), index=True)
    handle: Mapped[str] = mapped_column(String(255), index=True)
    url: Mapped[str] = mapped_column(String(512), default="")
    display_name: Mapped[str] = mapped_column(String(255), default="")
    bio: Mapped[str] = mapped_column(Text, default="")
    notes: Mapped[str] = mapped_column(Text, default="")
    artifact_id: Mapped[int] = mapped_column(ForeignKey("artifacts.id"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=datetime.utcnow, index=True
    )


class DomainInfo(Base):
    __tablename__ = "domain_info"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    domain: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    registrar: Mapped[str] = mapped_column(String(255), default="")
    registrar_email: Mapped[str] = mapped_column(String(255), default="")
    registrar_org: Mapped[str] = mapped_column(String(255), default="")
    creation_date: Mapped[str] = mapped_column(String(64), default="")
    expiration_date: Mapped[str] = mapped_column(String(64), default="")
    updated_date: Mapped[str] = mapped_column(String(64), default="")
    name_servers: Mapped[str] = mapped_column(Text, default="")
    status: Mapped[str] = mapped_column(Text, default="")
    dnssec: Mapped[str] = mapped_column(String(64), default="")
    registrant: Mapped[str] = mapped_column(String(255), default="")
    registrant_email: Mapped[str] = mapped_column(String(255), default="")
    admin_contact: Mapped[str] = mapped_column(String(255), default="")
    admin_email: Mapped[str] = mapped_column(String(255), default="")
    tech_contact: Mapped[str] = mapped_column(String(255), default="")
    tech_email: Mapped[str] = mapped_column(String(255), default="")
    rdap_error: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=datetime.utcnow, index=True
    )


class WebUrl(Base):
    __tablename__ = "web_urls"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    url: Mapped[str] = mapped_column(String(2048), unique=True, index=True)
    domain: Mapped[str] = mapped_column(String(255), index=True)
    title: Mapped[str] = mapped_column(String(512), default="")
    status_code: Mapped[int] = mapped_column(Integer, default=0)
    notes: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=datetime.utcnow, index=True
    )


class DnsZoneTransfer(Base):
    __tablename__ = "dns_zone_transfers"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    domain: Mapped[str] = mapped_column(String(255), index=True)
    nameserver: Mapped[str] = mapped_column(String(255))
    status: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=datetime.utcnow, index=True
    )


class SmtpScan(Base):
    __tablename__ = "smtp_scans"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    mx_host: Mapped[str] = mapped_column(String(255), index=True)
    vrfy: Mapped[str] = mapped_column(String(64), default="")
    expn: Mapped[str] = mapped_column(String(64), default="")
    rcpt: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=datetime.utcnow, index=True
    )


class PasswordSprayService(Base):
    __tablename__ = "password_spray_services"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=datetime.utcnow, index=True
    )


class PasswordSprayAttempt(Base):
    __tablename__ = "password_spray_attempts"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    service_id: Mapped[int] = mapped_column(
        ForeignKey("password_spray_services.id"), index=True
    )
    password: Mapped[str] = mapped_column(String(255), default="")
    attempted_at: Mapped[str] = mapped_column(String(64), default="")
    notes: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=datetime.utcnow, index=True
    )


class AdCredential(Base):
    __tablename__ = "ad_credentials"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    cred_type: Mapped[str] = mapped_column(String(32), index=True)
    domain: Mapped[str] = mapped_column(String(255), default="")
    username: Mapped[str] = mapped_column(String(255), default="")
    password: Mapped[str] = mapped_column(String(255), default="")
    hostname: Mapped[str] = mapped_column(String(255), default="")
    dump_text: Mapped[str] = mapped_column(Text, default="")
    notes: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=datetime.utcnow, index=True
    )


class ProfilingRow(Base):
    __tablename__ = "profiling_rows"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    category: Mapped[str] = mapped_column(String(256), default="")
    description: Mapped[str] = mapped_column(Text, default="")
    comments: Mapped[str] = mapped_column(Text, default="")
    order_index: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=datetime.utcnow, index=True
    )


class RegistrarInfo(Base):
    __tablename__ = "registrar_info"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    domain: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    asn: Mapped[str] = mapped_column(String(64), default="")
    registrar: Mapped[str] = mapped_column(String(255), default="")
    registrar_email: Mapped[str] = mapped_column(String(255), default="")
    registrar_org: Mapped[str] = mapped_column(String(255), default="")
    netblocks: Mapped[str] = mapped_column(Text, default="")
    subdomain_ips: Mapped[str] = mapped_column(Text, default="")
    creation_date: Mapped[str] = mapped_column(String(64), default="")
    expiration_date: Mapped[str] = mapped_column(String(64), default="")
    notes: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=datetime.utcnow, index=True
    )


class RegistrarExclusion(Base):
    """Root domains hidden from the registrar views. Data (prowl IPs,
    registrar info) is kept; re-shown from /osint/registrars."""

    __tablename__ = "registrar_exclusions"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    domain: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=datetime.utcnow, index=True
    )


class AppSettings(Base):
    __tablename__ = "app_settings"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    key: Mapped[str] = mapped_column(String(128), unique=True, index=True)
    value: Mapped[str] = mapped_column(Text, default="")

class DomainCorrelation(Base):
    __tablename__ = "domain_correlations"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    primary_domain: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    aliases: Mapped[str] = mapped_column(Text, default="")


class TimelineDay(Base):
    __tablename__ = "timeline_days"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    day_date: Mapped[str] = mapped_column(String(10), default="")
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=datetime.utcnow, index=True
    )
    entries: Mapped[list["TimelineEntry"]] = relationship(
        back_populates="day", cascade="all, delete-orphan"
    )


class TimelineEntry(Base):
    __tablename__ = "timeline_entries"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    day_id: Mapped[int] = mapped_column(ForeignKey("timeline_days.id"), index=True)
    content: Mapped[str] = mapped_column(Text, default="")
    order_index: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=datetime.utcnow, index=True
    )
    day: Mapped["TimelineDay"] = relationship(back_populates="entries")


class SmbShare(Base):
    __tablename__ = "smb_shares"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    host: Mapped[str] = mapped_column(String(255), index=True)
    share: Mapped[str] = mapped_column(String(255), index=True)
    access: Mapped[str] = mapped_column(String(64), default="", index=True)
    notes: Mapped[str] = mapped_column(Text, default="")
    source_file: Mapped[str] = mapped_column(String(260), default="")
    user_id: Mapped[int | None] = mapped_column(
        ForeignKey("name_items.id"), nullable=True, index=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=datetime.utcnow, index=True
    )


class WebScreenshot(Base):
    __tablename__ = "web_screenshots"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    fqdn: Mapped[str] = mapped_column(String(255), index=True)
    port: Mapped[int] = mapped_column(Integer, index=True)
    scheme: Mapped[str] = mapped_column(String(8), default="https")
    screenshot_path: Mapped[str] = mapped_column(String(512), default="")
    http_status: Mapped[int] = mapped_column(Integer, default=0)
    http_title: Mapped[str] = mapped_column(String(512), default="")
    http_content_length: Mapped[int] = mapped_column(Integer, default=0)
    error: Mapped[str] = mapped_column(Text, default="")
    target_ip: Mapped[str] = mapped_column(String(64), default="")
    capture_mode: Mapped[str] = mapped_column(String(16), default="dns")
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=datetime.utcnow, index=True
    )


class WebProtocolProbe(Base):
    __tablename__ = "web_protocol_probes"
    __table_args__ = (
        UniqueConstraint("fqdn", "port", "target_ip", name="uq_web_probe_target"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    fqdn: Mapped[str] = mapped_column(String(255), index=True)
    port: Mapped[int] = mapped_column(Integer, index=True)
    target_ip: Mapped[str] = mapped_column(String(64), default="")
    scheme: Mapped[str] = mapped_column(String(16), default="")
    http_status: Mapped[int] = mapped_column(Integer, default=0)
    https_status: Mapped[int] = mapped_column(Integer, default=0)
    error: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=datetime.utcnow, index=True
    )


class ToolApiKey(Base):
    __tablename__ = "tool_api_keys"
    __table_args__ = (
        UniqueConstraint("tool", "key_name", "field", name="uq_tool_key_name_field"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    tool: Mapped[str] = mapped_column(String(32), index=True)
    key_name: Mapped[str] = mapped_column(String(64), index=True)
    field: Mapped[str] = mapped_column(String(16), default="key")
    value: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=datetime.utcnow, index=True
    )


class ServiceApiKey(Base):
    """API credentials stored once per *service* (e.g. shodan, censys).

    A service's values are fanned out to every tool that consumes it, in that
    tool's own source/field layout (see tools.SERVICE_CATALOG). This replaces
    the old per-tool ToolApiKey rows; the old table is kept for compatibility
    but is no longer written by the key flow.
    """

    __tablename__ = "service_api_keys"
    __table_args__ = (
        UniqueConstraint("service", "field", name="uq_service_field"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    service: Mapped[str] = mapped_column(String(64), index=True)
    field: Mapped[str] = mapped_column(String(16), default="key")
    value: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=datetime.utcnow, index=True
    )


class UploadLog(Base):
    __tablename__ = "upload_log"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    kind: Mapped[str] = mapped_column(String(32), index=True)
    label: Mapped[str] = mapped_column(String(128), default="")
    filename: Mapped[str] = mapped_column(String(260), default="")
    added: Mapped[int] = mapped_column(Integer, default=0)
    skipped: Mapped[int] = mapped_column(Integer, default=0)
    failed: Mapped[int] = mapped_column(Integer, default=0)
    unmatched: Mapped[str] = mapped_column(Text, default="[]")
    details: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=datetime.utcnow, index=True
    )


class WebParameter(Base):
    """A web request parameter captured from BBOT (WEB_PARAMETER events)."""

    __tablename__ = "web_parameters"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(255), index=True)
    url: Mapped[str] = mapped_column(String(2048), default="", index=True)
    query_string: Mapped[str] = mapped_column(Text, default="")
    notes: Mapped[str] = mapped_column(Text, default="")
    source: Mapped[str] = mapped_column(String(255), default="")
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=datetime.utcnow, index=True
    )


class RawDnsRecord(Base):
    """A non-A/AAAA DNS record (TXT/NS/SOA/CAA/BIMI/TLS-RPT/...) from BBOT."""

    __tablename__ = "raw_dns_records"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    fqdn: Mapped[str] = mapped_column(String(255), index=True)
    record_type: Mapped[str] = mapped_column(String(32), index=True)
    record_data: Mapped[str] = mapped_column(Text, default="")
    source: Mapped[str] = mapped_column(String(255), default="")
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=datetime.utcnow, index=True
    )


class CodeRepository(Base):
    """A code repository (GitHub/GitLab/...) referenced in BBOT output."""

    __tablename__ = "code_repositories"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    platform: Mapped[str] = mapped_column(String(64), index=True, default="")
    org: Mapped[str] = mapped_column(String(255), default="", index=True)
    repo: Mapped[str] = mapped_column(String(255), default="", index=True)
    url: Mapped[str] = mapped_column(String(2048), default="", index=True)
    description: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=datetime.utcnow, index=True
    )


class Technology(Base):
    """A detected technology with no host:port context (BBOT TECHNOLOGY)."""

    __tablename__ = "technologies"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(255), index=True)
    version: Mapped[str] = mapped_column(String(255), default="")
    netloc: Mapped[str] = mapped_column(String(255), default="", index=True)
    confidence: Mapped[int] = mapped_column(Integer, default=0)
    cpe: Mapped[str] = mapped_column(String(255), default="")
    source: Mapped[str] = mapped_column(String(255), default="")
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=datetime.utcnow, index=True
    )


class IPRange(Base):
    """A CIDR / IP range reported by BBOT (IP_RANGE events)."""

    __tablename__ = "ip_ranges"
    __table_args__ = (UniqueConstraint("cidr", name="uq_ip_range_cidr"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    cidr: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    source: Mapped[str] = mapped_column(String(255), default="")
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=datetime.utcnow, index=True
    )

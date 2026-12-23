#!/usr/bin/env python3
import argparse
import fcntl
import hashlib
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

API_URL_DEFAULT = "https://soc-ubuntu.horizonte.local:8443/api/v1/ingest"
CERT_PATH_DEFAULT = "/opt/projeto-horizonte/certs/soc-ubuntu.crt"
AUDIT_LOG_DEFAULT = "/var/log/audit/audit.log"

STATE_DIR = Path("/opt/projeto-horizonte/agent-linux/state")
LOCK_FILE = STATE_DIR / "coletor_linux.lock"
CURSOR_FILE = STATE_DIR / "journal_cursor.txt"
AUDIT_STATE_FILE = STATE_DIR / "audit_offset.json"
QUEUE_FILE = STATE_DIR / "fila_pendente.jsonl"
QUARANTINE_FILE = STATE_DIR / "fila_quarentena.jsonl"

MAX_QUEUE_BYTES = 50 * 1024 * 1024  # 50 MiB
WARN_QUEUE_RATIO = 0.80             # 80% (40 MiB)
HOSTNAME = socket.gethostname()


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def load_token() -> str:
    token = os.getenv("SOC_API_TOKEN", "").strip()
    if token:
        return token
    env_path = Path("/opt/projeto-horizonte/backend/.env")
    if env_path.exists():
        for line in env_path.read_text(encoding="utf-8").splitlines():
            if line.startswith("SOC_API_TOKEN="):
                return line.split("=", 1)[1].strip()
    raise RuntimeError("SOC_API_TOKEN nao encontrado no ambiente nem em .env")


def build_ssl_context(cert_path: str) -> ssl.SSLContext:
    return ssl.create_default_context(cafile=cert_path)


def extract_ip(text: str) -> str:
    # Suporta IPv4 e IPv6 em mensagens sshd / UFW
    m_v4 = re.search(r"\b(?:from|SRC=)\s*(\d{1,3}(?:\.\d{1,3}){3})\b", text)
    if m_v4:
        return m_v4.group(1)
    m_v6 = re.search(r"\b(?:from|SRC=)\s*([0-9a-fA-F:]{3,39})\b", text)
    if m_v6 and ":" in m_v6.group(1):
        return m_v6.group(1)
    return ""


def post_payload(
    api_url: str, token: str, ssl_ctx: ssl.SSLContext, payload: Dict[str, Any]
) -> Tuple[str, str]:
    """
    Retorna (acao, detalhe):
      - 'ok': entregue (2xx)
      - 'quarantine': erro permanente de payload (400, 422) ou conflito (409)
      - 'auth_halt': erro de autenticacao/autorizacao (401, 403)
      - 'retry': falha transitoria (429, 5xx, timeout, rede)
    """
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    idem_key = payload.get("event_uid") or hashlib.sha256(body).hexdigest()
    req = urllib.request.Request(
        api_url,
        data=body,
        method="POST",
        headers={
            "Content-Type": "application/json; charset=utf-8",
            "X-SOC-Token": token,
            "Idempotency-Key": idem_key,
        },
    )
    try:
        with urllib.request.urlopen(req, context=ssl_ctx, timeout=10) as resp:
            if 200 <= resp.status < 300:
                return "ok", f"HTTP {resp.status}"
            return "retry", f"HTTP {resp.status}"
    except urllib.error.HTTPError as exc:
        code = exc.code
        if code in (401, 403):
            return "auth_halt", f"HTTPError {code}: {exc.reason}"
        if code in (400, 409, 422):
            return "quarantine", f"HTTPError {code}: {exc.reason}"
        return "retry", f"HTTPError {code}: {exc.reason}"
    except Exception as exc:
        return "retry", f"{exc.__class__.__name__}: {exc}"


def _write_text_durable(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as fh:
        fh.write(content)
        fh.flush()
        os.fsync(fh.fileno())

    dir_fd = os.open(str(path.parent), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def _append_text_durable(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(content)
        fh.flush()
        os.fsync(fh.fileno())

    # Persiste também a entrada do arquivo no diretório.
    dir_fd = os.open(str(path.parent), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def _replace_file_durable(tmp_path: Path, dest_path: Path, content: str) -> None:
    _write_text_durable(tmp_path, content)
    os.replace(tmp_path, dest_path)
    dir_fd = os.open(str(dest_path.parent), os.O_RDONLY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def send_to_quarantine(raw_line: str, reason: str) -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    record = {
        "quarantined_at_utc": utc_now_iso(),
        "reason": reason,
        "raw": raw_line,
    }
    _append_text_durable(QUARANTINE_FILE, json.dumps(record, ensure_ascii=False) + "\n")


def enqueue_item(payload: Dict[str, Any]) -> bool:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    serialized = json.dumps(payload, ensure_ascii=False) + "\n"
    encoded_len = len(serialized.encode("utf-8"))
    current_size = QUEUE_FILE.stat().st_size if QUEUE_FILE.exists() else 0

    if current_size + encoded_len > MAX_QUEUE_BYTES:
        print(
            f"[{utc_now_iso()}] ALERTA CRITICO: Fila atingiu limite maximo de 50 MiB. "
            "Evento encaminhado para quarentena para preservar evidencia.",
            file=sys.stderr,
        )
        send_to_quarantine(serialized.strip(), "queue_full_50MiB")
        return False

    if current_size + encoded_len >= int(MAX_QUEUE_BYTES * WARN_QUEUE_RATIO):
        pct = ((current_size + encoded_len) / MAX_QUEUE_BYTES) * 100
        print(
            f"[{utc_now_iso()}] AVISO: Fila de contingencia em {pct:.1f}% da capacidade (limite 50 MiB).",
            file=sys.stderr,
        )

    _append_text_durable(QUEUE_FILE, serialized)
    return True


def drain_queue(api_url: str, token: str, ssl_ctx: ssl.SSLContext) -> Tuple[int, int, bool]:
    if not QUEUE_FILE.exists():
        return 0, 0, False
    lines = [ln for ln in QUEUE_FILE.read_text(encoding="utf-8").splitlines() if ln.strip()]
    if not lines:
        return 0, 0, False

    sent = 0
    auth_halted = False
    remaining: List[str] = []

    for idx, line in enumerate(lines):
        try:
            item = json.loads(line)
        except json.JSONDecodeError as exc:
            send_to_quarantine(line, f"malformed_json: {exc}")
            continue

        action, detail = post_payload(api_url, token, ssl_ctx, item)
        if action == "ok":
            sent += 1
        elif action == "quarantine":
            print(f"[{utc_now_iso()}] Item movido para quarentena ({detail}).", file=sys.stderr)
            send_to_quarantine(line, detail)
        elif action == "auth_halt":
            print(f"[{utc_now_iso()}] ERRO AUTENTICACAO ({detail}): drenagem suspensa.", file=sys.stderr)
            auth_halted = True
            remaining.extend(lines[idx:])
            break
        else:
            remaining.extend(lines[idx:])
            break

    if remaining:
        tmp_file = QUEUE_FILE.with_suffix(".tmp")
        _replace_file_durable(tmp_file, QUEUE_FILE, "\n".join(remaining) + "\n")
    else:
        QUEUE_FILE.unlink(missing_ok=True)
        dir_fd = os.open(
            str(QUEUE_FILE.parent),
            os.O_RDONLY | getattr(os, "O_DIRECTORY", 0),
        )
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)

    return sent, len(remaining), auth_halted


def classify_journal_entry(entry: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    msg = str(entry.get("MESSAGE", "")).strip()
    if not msg:
        return None

    comm = str(entry.get("_COMM", "") or entry.get("SYSLOG_IDENTIFIER", "system")).strip()
    pid = str(entry.get("_PID", ""))
    cursor = str(entry.get("__CURSOR", "")).strip()

    ts_usec = entry.get("__REALTIME_TIMESTAMP")
    if ts_usec and str(ts_usec).isdigit():
        event_ts = datetime.fromtimestamp(int(ts_usec) / 1_000_000, tz=timezone.utc).isoformat()
    else:
        event_ts = utc_now_iso()

    event_code: Optional[str] = None
    category: Optional[str] = None
    severity = "info"
    actor = ""
    src_ip = extract_ip(msg)

    # 1. SSH Falhas (indicio isolado = low; correlacao de multiplos = high no backend)
    if comm == "sshd" and (
        "Failed password" in msg
        or "Invalid user" in msg
        or "Connection closed by authenticating user" in msg
    ):
        event_code = "LINUX_SSH_AUTH_FAIL"
        category = "authentication_failure"
        severity = "low"
        m_user = re.search(
            r"\b(?:for\s+(?:invalid user\s+)?|invalid user\s+)(\S+)",
            msg,
            re.IGNORECASE,
        )
        actor = m_user.group(1) if m_user else ""

    # 2. SSH Sucesso
    elif comm == "sshd" and ("Accepted password" in msg or "Accepted publickey" in msg):
        event_code = "LINUX_SSH_AUTH_OK"
        category = "authentication_success"
        severity = "info"
        m_user = re.search(r"\bfor\s+(\S+)\s+from\b", msg)
        actor = m_user.group(1) if m_user else ""

    # 3. Sudo (execucao = registro privilegiado 'info'; falhas repetidas = 'high')
    elif comm == "sudo":
        m_actor = re.match(r"^(\S+)\s*:", msg)
        actor = m_actor.group(1) if m_actor else ""
        if not src_ip:
            m_tty = re.search(r"TTY=([^\s;]+)", msg)
            src_ip = f"tty:{m_tty.group(1)}" if m_tty else "local"
        if "incorrect password attempts" in msg:
            event_code = "LINUX_SUDO_FAIL"
            category = "privilege_escalation_attempt"
            severity = "high"
        elif "authentication failure" in msg or "NOT in sudoers" in msg:
            event_code = "LINUX_SUDO_FAIL"
            category = "privilege_escalation_attempt"
            severity = "medium"
        elif "COMMAND=" in msg:
            event_code = "LINUX_SUDO_EXEC"
            category = "privileged_command_record"
            severity = "info"
        else:
            return None

    # 4. Firewall UFW (bloqueio isolado = low)
    elif "[UFW BLOCK]" in msg:
        event_code = "LINUX_UFW_BLOCK"
        category = "firewall_block"
        severity = "low"

    else:
        return None

    uid_seed = cursor if cursor else f"{HOSTNAME}|{event_ts}|{comm}|{msg}"
    uid_hash = hashlib.sha256(uid_seed.encode("utf-8")).hexdigest()[:24]
    event_uid = f"{HOSTNAME}:journald:{uid_hash}"

    return {
        "schema_version": "1.0",
        "tipo_coleta": "evento",
        "coletor": "ubuntu-python",
        "origem_modo": "real",
        "host": HOSTNAME,
        "timestamp_utc": event_ts,
        "event_uid": event_uid,
        "source": {
            "channel": "systemd-journald",
            "service": comm,
            "pid": pid,
            "cursor": cursor,
        },
        "event": {
            "code": event_code,
            "category": category,
            "severity": severity,
            "actor": actor,
            "source_ip": src_ip,
            "message": msg[:1000],
        },
    }


def get_latest_cursor() -> Optional[str]:
    proc = subprocess.run(
        ["journalctl", "-n", "1", "-o", "json", "--no-pager"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=15,
        check=False,
    )
    for line in proc.stdout.splitlines():
        if not line.strip():
            continue
        try:
            data = json.loads(line)
            return data.get("__CURSOR")
        except json.JSONDecodeError:
            continue
    return None


def read_new_entries(
    after_cursor: str, limit: int = 500
) -> Tuple[List[Dict[str, Any]], str]:
    if limit < 1:
        raise ValueError("limit deve ser positivo")

    proc = subprocess.run(
        [
            "journalctl",
            f"--after-cursor={after_cursor}",
            f"--lines=+{limit}",
            "-o",
            "json",
            "--no-pager",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
        check=False,
    )
    if proc.returncode != 0:
        err = (proc.stderr or "").strip()
        if "Failed to seek to cursor" in err:
            print(
                f"[{utc_now_iso()}] ERRO: cursor journald rejeitado; "
                f"checkpoint preservado ({after_cursor}). "
                "Leitura do journald suspensa para evitar pular eventos. "
                "Necessaria recuperacao controlada.",
                file=sys.stderr,
            )
            return [], after_cursor
        raise RuntimeError(f"Falha no journalctl: {err}")

    entries: List[Dict[str, Any]] = []
    last_cursor = after_cursor
    for line in proc.stdout.splitlines():
        if not line.strip():
            continue
        try:
            data = json.loads(line)
            if "__CURSOR" in data:
                last_cursor = data["__CURSOR"]
            entries.append(data)
        except json.JSONDecodeError:
            continue
    return entries, last_cursor


IDENTITY_TARGET_FILES = {
    "/etc/passwd", "/etc/passwd+", "/etc/passwd-",
    "/etc/shadow", "/etc/shadow+", "/etc/shadow-",
    "/etc/group", "/etc/group+", "/etc/group-",
    "/etc/gshadow", "/etc/gshadow+", "/etc/gshadow-",
    "/etc/subuid", "/etc/subuid+", "/etc/subuid-",
    "/etc/subgid", "/etc/subgid+", "/etc/subgid-",
}

_SYSCALL_RE = re.compile(r"\bsyscall=(\d+)")


def _base_identity_file(target_path: str) -> str:
    if target_path.endswith(("+", "-")) and target_path[:-1] in IDENTITY_TARGET_FILES:
        return target_path[:-1]
    return target_path

_AUDIT_SERIAL_RE = re.compile(r"msg=audit\((\d+\.\d+):(\d+)\)")


def _extract_audit_serial(line: str) -> Tuple[str, str]:
    m_ts = _AUDIT_SERIAL_RE.search(line)
    if m_ts:
        ev_ts = datetime.fromtimestamp(float(m_ts.group(1)), tz=timezone.utc).isoformat()
        return f"{m_ts.group(1)}:{m_ts.group(2)}", ev_ts
    fallback_id = hashlib.sha256(line.encode("utf-8")).hexdigest()[:16]
    return fallback_id, utc_now_iso()


def _iter_lines_from_offset(file_path: Path, start_offset: int) -> Tuple[List[str], int]:
    st = file_path.stat()
    offset = 0 if start_offset < 0 or start_offset > st.st_size else start_offset
    lines: List[str] = []
    with file_path.open("r", encoding="utf-8", errors="replace") as fh:
        fh.seek(offset)
        for line in fh:
            lines.append(line)
        end_offset = fh.tell()
    return lines, end_offset


def _collect_rotated_lines(active_path: Path, saved_inode: int, saved_offset: int) -> List[str]:
    parent = active_path.parent
    candidates: List[Path] = []
    for n in range(10, 0, -1):
        cand = parent / f"{active_path.name}.{n}"
        if cand.exists() and cand.resolve() != active_path.resolve() and os.access(cand, os.R_OK):
            candidates.append(cand)

    if not candidates:
        return []

    found_idx = None
    for idx, cand in enumerate(candidates):
        try:
            if cand.stat().st_ino == saved_inode:
                found_idx = idx
                break
        except OSError:
            continue

    collected: List[str] = []
    if found_idx is not None:
        base_lines, _ = _iter_lines_from_offset(candidates[found_idx], saved_offset)
        collected.extend(base_lines)
        for newer_cand in candidates[found_idx + 1:]:
            newer_lines, _ = _iter_lines_from_offset(newer_cand, 0)
            collected.extend(newer_lines)
        return collected

    print(
        f"[{utc_now_iso()}] AVISO: inode anterior {saved_inode} nao localizado nos arquivos rotacionados "
        f"(possivel multipla rotacao entre ciclos); lendo arquivos rotacionados disponiveis em ordem.",
        file=sys.stderr,
    )
    for cand in candidates:
        cand_lines, _ = _iter_lines_from_offset(cand, 0)
        collected.extend(cand_lines)
    return collected


def collect_auditd_identity(audit_path: str) -> List[Dict[str, Any]]:
    path = Path(audit_path)
    if not path.exists() or not os.access(path, os.R_OK):
        return []

    st = path.stat()
    inode = st.st_ino
    size = st.st_size

    checkpoint_recovery = False
    saved_inode, saved_offset = 0, 0

    if AUDIT_STATE_FILE.exists():
        raw_state = AUDIT_STATE_FILE.read_text(encoding="utf-8")

        try:
            state = json.loads(raw_state)

            if not isinstance(state, dict):
                raise ValueError("checkpoint nao e um objeto JSON")

            cand_inode = state.get("inode")
            cand_offset = state.get("offset")

            if type(cand_inode) is not int or type(cand_offset) is not int:
                raise ValueError("inode e offset devem ser inteiros")

            if cand_inode <= 0 or cand_offset < 0:
                raise ValueError("inode ou offset fora do intervalo permitido")

            saved_inode = cand_inode
            saved_offset = cand_offset

        except Exception as exc:
            stamp = datetime.now(timezone.utc).strftime(
                "%Y%m%dT%H%M%S%fZ"
            )
            corrupt_path = AUDIT_STATE_FILE.with_name(
                f"audit_offset.json.corrupt.{stamp}"
            )

            _write_text_durable(corrupt_path, raw_state)

            checkpoint_recovery = True

            print(
                f"[{utc_now_iso()}] AVISO: checkpoint auditd invalido "
                f"({exc}); original preservado em {corrupt_path}. "
                "Recuperacao dos logs retidos desde o inicio.",
                file=sys.stderr,
            )

    else:
        checkpoint_recovery = True
        print(
            f"[{utc_now_iso()}] AVISO: checkpoint auditd ausente; "
            "recuperando logs retidos desde o inicio.",
            file=sys.stderr,
        )

    raw_lines: List[str] = []

    if checkpoint_recovery:
        # Sem inode confiavel: todas as rotacoes retidas sao consideradas.
        raw_lines.extend(_collect_rotated_lines(path, 0, 0))

        # Depois, o arquivo ativo e lido desde o inicio.
        active_lines, new_offset = _iter_lines_from_offset(path, 0)
        raw_lines.extend(active_lines)

    elif saved_inode != inode:
        raw_lines.extend(
            _collect_rotated_lines(path, saved_inode, saved_offset)
        )

        active_lines, new_offset = _iter_lines_from_offset(path, 0)
        raw_lines.extend(active_lines)

    else:
        active_lines, new_offset = _iter_lines_from_offset(
            path, saved_offset
        )
        raw_lines.extend(active_lines)

    identity_serials: Dict[str, str] = {}
    serial_order: List[str] = []
    for line in raw_lines:
        if 'key="identity"' not in line:
            continue
        audit_serial, ev_ts = _extract_audit_serial(line)
        if audit_serial not in identity_serials:
            identity_serials[audit_serial] = ev_ts
            serial_order.append(audit_serial)

    grouped: Dict[str, Dict[str, Any]] = {
        serial: {
            "timestamp_utc": identity_serials[serial],
            "audit_serial": serial,
            "types": set(),
            "actors": set(),
            "targets": [],
            "lines": [],
        }
        for serial in serial_order
    }

    for line in raw_lines:
        audit_serial, _ = _extract_audit_serial(line)
        if audit_serial not in grouped:
            continue

        grp = grouped[audit_serial]
        stripped = line.strip()
        if stripped not in grp["lines"]:
            grp["lines"].append(stripped)

        m_type = re.search(r"\btype=([A-Z0-9_]+)", line)
        if m_type:
            grp["types"].add(m_type.group(1))

        m_exe = re.search(r'exe="([^"]+)"', line)
        m_comm = re.search(r'comm="([^"]+)"', line)
        m_auid = re.search(r"\bauid=(\d+)", line)
        if m_comm or m_exe or m_auid:
            actor = m_comm.group(1) if m_comm else (m_exe.group(1) if m_exe else "root")
            if m_auid and m_auid.group(1) != "4294967295":
                actor = f"{actor} (auid={m_auid.group(1)})"
            grp["actors"].add(actor)

        for target in re.findall(r'name="([^"]+)"', line):
            if target and not target.endswith("/") and target not in {".", ".."}:
                if target not in grp["targets"]:
                    grp["targets"].append(target)

    events: List[Dict[str, Any]] = []
    identity_candidates: List[Dict[str, Any]] = []

    for serial in serial_order:
        grp = grouped[serial]
        types = grp["types"]
        targets = grp["targets"]
        identity_files = [t for t in targets if t in IDENTITY_TARGET_FILES]
        actor_str = ", ".join(sorted(grp["actors"])) or "root"

        if "CONFIG_CHANGE" in types:
            ev_code = "LINUX_AUDIT_RULE_CHANGE"
            ev_category = "configuration"
            ev_severity = "low"
            target_label = targets[0] if targets else "audit_rule"
            summary = f"Alteracao de regra auditd (key=identity) em {target_label}"
            joined_excerpt = " || ".join(grp["lines"])[:700]
            uid_hash = hashlib.sha256(
                f"{HOSTNAME}|audit|{ev_code}|{serial}|{target_label}".encode("utf-8")
            ).hexdigest()[:24]
            events.append(
                {
                    "schema_version": "1.0",
                    "tipo_coleta": "evento",
                    "coletor": "ubuntu-python",
                    "origem_modo": "real",
                    "host": HOSTNAME,
                    "timestamp_utc": grp["timestamp_utc"],
                    "event_uid": f"{HOSTNAME}:auditd:{uid_hash}",
                    "source": {
                        "channel": "linux-auditd",
                        "service": "auditd",
                        "key": "identity",
                        "audit_id": serial,
                    },
                    "event": {
                        "code": ev_code,
                        "category": ev_category,
                        "severity": ev_severity,
                        "actor": actor_str,
                        "source_ip": "local-kernel",
                        "message": f"{summary}: {joined_excerpt}",
                    },
                }
            )
            continue

        if not identity_files and "SYSCALL" not in types:
            continue

        syscalls = set()
        for ln in grp["lines"]:
            m_sys = _SYSCALL_RE.search(ln)
            if m_sys:
                syscalls.add(m_sys.group(1))

        resolved_targets = identity_files or targets
        base_targets = (
            sorted({_base_identity_file(t) for t in resolved_targets})
            if resolved_targets
            else ["identity_syscall"]
        )

        identity_candidates.append(
            {
                "serial": serial,
                "timestamp_utc": grp["timestamp_utc"],
                "actor": actor_str,
                "syscalls": syscalls,
                "resolved_targets": resolved_targets,
                "base_targets": base_targets,
                "lines": grp["lines"],
            }
        )

    for cand in identity_candidates:
        # Cada audit_serial permanece independente ate haver correlacao precisa com PID/tempo.
        merged_lines = list(dict.fromkeys(cand["lines"]))
        target_label = cand["resolved_targets"][0] if cand["resolved_targets"] else "identity_syscall"
        all_targets = ", ".join(cand["resolved_targets"]) if cand["resolved_targets"] else target_label
        summary = f"Evento de identidade (key=identity) em {all_targets}"
        joined_excerpt = " || ".join(merged_lines)[:700]
        uid_hash = hashlib.sha256(
            f"{HOSTNAME}|audit|LINUX_IDENTITY_FILE_CHANGE|{cand['serial']}|{target_label}".encode("utf-8")
        ).hexdigest()[:24]

        events.append(
            {
                "schema_version": "1.0",
                "tipo_coleta": "evento",
                "coletor": "ubuntu-python",
                "origem_modo": "real",
                "host": HOSTNAME,
                "timestamp_utc": cand["timestamp_utc"],
                "event_uid": f"{HOSTNAME}:auditd:{uid_hash}",
                "source": {
                    "channel": "linux-auditd",
                    "service": "auditd",
                    "key": "identity",
                    "audit_id": cand["serial"],
                },
                "event": {
                    "code": "LINUX_IDENTITY_FILE_CHANGE",
                    "category": "account_management",
                    "severity": "medium",
                    "actor": cand["actor"],
                    "source_ip": "local-kernel",
                    "message": f"{summary}: {joined_excerpt}",
                },
            }
        )

    # Guarda o checkpoint fora do payload para persistir somente apos envio/enfileiramento.
    global _PENDING_AUDIT_STATE
    _PENDING_AUDIT_STATE = {"inode": inode, "offset": new_offset}
    return events

_PENDING_AUDIT_STATE: Optional[Dict[str, Any]] = None

def _persist_audit_checkpoint(state_obj: Dict[str, Any]) -> None:
    tmp = AUDIT_STATE_FILE.with_suffix(".tmp")
    _replace_file_durable(tmp, AUDIT_STATE_FILE, json.dumps(state_obj))

def _flush_pending_audit_checkpoints(
    _payloads: List[Dict[str, Any]], all_preserved: bool
) -> None:
    global _PENDING_AUDIT_STATE

    if not all_preserved:
        print(
            f"[{utc_now_iso()}] AVISO: checkpoint auditd adiado por falha na preservacao de eventos.",
            file=sys.stderr,
        )
        return

    if _PENDING_AUDIT_STATE:
        _persist_audit_checkpoint(_PENDING_AUDIT_STATE)
        _PENDING_AUDIT_STATE = None

def dispatch_payloads(
    payloads: List[Dict[str, Any]],
    api_url: str,
    token: str,
    ssl_ctx: ssl.SSLContext,
    auth_halted: bool,
) -> Tuple[int, int, bool, bool]:
    sent_now = 0
    enqueued_now = 0
    all_preserved = True

    for payload in payloads:
        try:
            if auth_halted:
                if enqueue_item(payload):
                    enqueued_now += 1
                # enqueue_item(False) significa limite da fila:
                # o item foi encaminhado à quarentena antes do retorno.
                continue

            action, detail = post_payload(api_url, token, ssl_ctx, payload)

            if action == "ok":
                sent_now += 1

            elif action == "quarantine":
                print(
                    f"[{utc_now_iso()}] Payload rejeitado ({detail}); enviado para quarentena.",
                    file=sys.stderr,
                )
                send_to_quarantine(
                    json.dumps(payload, ensure_ascii=False), detail
                )

            elif action == "auth_halt":
                print(
                    f"[{utc_now_iso()}] ERRO AUTENTICACAO ({detail}); enfileirando localmente.",
                    file=sys.stderr,
                )
                auth_halted = True
                if enqueue_item(payload):
                    enqueued_now += 1
                # Se False, enqueue_item encaminhou à quarentena.

            else:
                if enqueue_item(payload):
                    enqueued_now += 1
                # Se False, enqueue_item encaminhou à quarentena.
                print(
                    f"[{utc_now_iso()}] Falha transitoria ({detail}); evento enfileirado."
                )

        except Exception as exc:
            all_preserved = False
            print(
                f"[{utc_now_iso()}] FALHA CRITICA ao preservar evento: {exc}",
                file=sys.stderr,
            )

    return sent_now, enqueued_now, auth_halted, all_preserved


def run_cycle(api_url: str, token: str, ssl_ctx: ssl.SSLContext, audit_path: str) -> None:
    global _PENDING_AUDIT_STATE
    _PENDING_AUDIT_STATE = None

    STATE_DIR.mkdir(parents=True, exist_ok=True)
    sent_q, pending_q, auth_halted = drain_queue(api_url, token, ssl_ctx)

    if not CURSOR_FILE.exists():
        initial_cursor = get_latest_cursor()
        if initial_cursor:
            _write_text_durable(CURSOR_FILE, initial_cursor)
        collect_auditd_identity(audit_path)
        print(f"[{utc_now_iso()}] Cursor inicial do journald gravado; aguardando novos eventos.")
        return

    current_cursor = CURSOR_FILE.read_text(encoding="utf-8").strip()
    entries, new_cursor = read_new_entries(current_cursor, limit=500)

    payloads: List[Dict[str, Any]] = []
    for raw in entries:
        classified = classify_journal_entry(raw)
        if classified is not None:
            payloads.append(classified)

    payloads.extend(collect_auditd_identity(audit_path))

    sent_now, enqueued_now, _, all_preserved = dispatch_payloads(
        payloads, api_url, token, ssl_ctx, auth_halted
    )
    _flush_pending_audit_checkpoints(payloads, all_preserved)

    if all_preserved and new_cursor and new_cursor != current_cursor:
        tmp = CURSOR_FILE.with_suffix(".tmp")
        _replace_file_durable(tmp, CURSOR_FILE, new_cursor)
    elif not all_preserved and new_cursor and new_cursor != current_cursor:
        print(
            f"[{utc_now_iso()}] AVISO: cursor journald adiado por falha na preservacao de eventos.",
            file=sys.stderr,
        )

    print(
        f"[{utc_now_iso()}] Ciclo Linux: lidos={len(entries)}; relevantes={len(payloads)}; "
        f"enviados={sent_now}; enfileirados={enqueued_now}; fila_drenada={sent_q}; pendentes={pending_q + enqueued_now}"
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Coletor Linux Mini-SOC Projeto Horizonte")
    parser.add_argument("--api-url", default=API_URL_DEFAULT)
    parser.add_argument("--cert-path", default=CERT_PATH_DEFAULT)
    parser.add_argument("--audit-log", default=AUDIT_LOG_DEFAULT)
    parser.add_argument("--interval", type=int, default=5)
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args()

    STATE_DIR.mkdir(parents=True, exist_ok=True)
    with LOCK_FILE.open("w", encoding="utf-8") as lock_fh:
        try:
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print(
                f"[{utc_now_iso()}] Outra instancia de coletor_linux.py ja esta em execucao. Abortando.",
                file=sys.stderr,
            )
            sys.exit(1)

        token = load_token()
        ssl_ctx = build_ssl_context(args.cert_path)

        if args.once:
            run_cycle(args.api_url, token, ssl_ctx, args.audit_log)
            return

        while True:
            run_cycle(args.api_url, token, ssl_ctx, args.audit_log)
            time.sleep(args.interval)


if __name__ == "__main__":
    main()

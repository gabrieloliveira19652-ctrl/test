import hmac
import time
import hashlib
import json
import os
import secrets
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Dict, Generator, List, Optional

from fastapi import Cookie, Request, Response, FastAPI, Header, HTTPException, Query, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse

DB_PATH = os.getenv("SOC_DB_PATH", "/opt/projeto-horizonte/data/soc_horizonte.db")
API_TOKEN = os.getenv("SOC_API_TOKEN", "")
MAX_BODY_BYTES = 1_048_576  # 1 MiB
TIPOS_VALIDOS = {"evento", "baseline", "collector_health"}

if not API_TOKEN:
    raise RuntimeError("SOC_API_TOKEN nao configurado no ambiente.")

app = FastAPI(title="Projeto Horizonte - Mini-SOC API & Dashboard", version="1.2.0")


@contextmanager
def get_db() -> Generator[sqlite3.Connection, None, None]:
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA synchronous=FULL;")
        conn.execute("PRAGMA busy_timeout=10000;")
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db() -> None:
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    with get_db() as conn:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS ingested_records (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                idempotency_key TEXT NOT NULL UNIQUE,
                event_uid TEXT UNIQUE,
                payload_sha256 TEXT NOT NULL,
                tipo_coleta TEXT NOT NULL,
                coletor TEXT NOT NULL,
                origem_modo TEXT NOT NULL,
                host TEXT NOT NULL,
                timestamp_utc TEXT NOT NULL,
                received_at_utc TEXT NOT NULL,
                payload_json TEXT NOT NULL
            );
            """
        )
        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_ingested_modo_host
            ON ingested_records (origem_modo, host, received_at_utc);
            """
        )

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS soc_sessions (
                session_hash TEXT PRIMARY KEY,
                created_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                revoked_at INTEGER
            );
            """
        )


@app.on_event("startup")
def on_startup() -> None:
    init_db()



def _session_hash(cookie_val: str) -> str:
    return hashlib.sha256(cookie_val.encode("utf-8")).hexdigest()


def _create_session() -> tuple[str, int]:
    now = int(time.time())
    expires_at = now + 28800

    # Identificador aleatório de 256 bits.
    cookie_val = secrets.token_urlsafe(32)
    session_hash = _session_hash(cookie_val)

    with get_db() as conn:
        conn.execute(
            """
            INSERT INTO soc_sessions (
                session_hash,
                created_at,
                expires_at,
                revoked_at
            )
            VALUES (?, ?, ?, NULL)
            """,
            (session_hash, now, expires_at),
        )

    return cookie_val, expires_at


def _verify_session_cookie(cookie_val: Optional[str]) -> bool:
    if not cookie_val or len(cookie_val) > 256:
        return False

    session_hash = _session_hash(cookie_val)
    now = int(time.time())

    with get_db() as conn:
        row = conn.execute(
            """
            SELECT 1
            FROM soc_sessions
            WHERE session_hash = ?
              AND revoked_at IS NULL
              AND expires_at > ?
            LIMIT 1
            """,
            (session_hash, now),
        ).fetchone()

    return row is not None


def verify_token(
    x_soc_token: Optional[str] = None,
    soc_session: Optional[str] = None,
) -> None:
    if x_soc_token is not None:
        if not hmac.compare_digest(x_soc_token, API_TOKEN):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Token de autenticacao invalido.",
            )
        return

    if soc_session is not None:
        if not _verify_session_cookie(soc_session):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Sessao invalida, revogada ou expirada.",
            )
        return

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Autenticacao obrigatoria.",
    )


def validate_iso_timestamp(value: str) -> None:
    try:
        datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="timestamp_utc invalido; esperado formato ISO-8601.",
        )


def validate_payload(payload: Dict[str, Any]) -> None:
    if payload.get("schema_version") != "1.0":
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="schema_version invalido.",
        )

    tipo = payload.get("tipo_coleta")
    if tipo not in TIPOS_VALIDOS:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="tipo_coleta invalido.",
        )

    if payload.get("origem_modo") not in {"real", "simulado"}:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="origem_modo invalido.",
        )

    for campo in ("coletor", "host", "timestamp_utc"):
        valor = payload.get(campo)
        if not isinstance(valor, str) or not valor.strip():
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"Campo obrigatorio invalido: {campo}",
            )

    validate_iso_timestamp(payload["timestamp_utc"].strip())

    if tipo == "evento":
        if not isinstance(payload.get("event"), dict):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Objeto event invalido.",
            )
        if not isinstance(payload.get("source"), dict):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Objeto source invalido.",
            )
        event_uid = payload.get("event_uid")
        if not isinstance(event_uid, str) or not event_uid.strip():
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="event_uid obrigatorio para tipo_coleta='evento'.",
            )
    elif tipo == "baseline":
        if not isinstance(payload.get("summary"), dict):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Objeto summary invalido.",
            )
        if not isinstance(payload.get("checks"), list):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Lista checks invalida.",
            )
    elif tipo == "collector_health":
        if not isinstance(payload.get("event"), dict):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Objeto event invalido em collector_health.",
            )
        if not isinstance(payload.get("evidence"), dict):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Objeto evidence invalido em collector_health.",
            )


@app.get("/", include_in_schema=False)
def root_redirect() -> RedirectResponse:
    return RedirectResponse(url="/dashboard")


@app.get("/health")
def healthcheck() -> Dict[str, str]:
    return {"status": "ok", "service": "projeto-horizonte-soc"}


@app.post("/api/v1/ingest", status_code=status.HTTP_201_CREATED)
async def ingest_payload(
    request: Request,
    x_soc_token: Optional[str] = Header(default=None, alias="X-SOC-Token"),
    idempotency_key: Optional[str] = Header(default=None, alias="Idempotency-Key"),
) -> Dict[str, Any]:
    verify_token(x_soc_token)

    body_bytes = await request.body()
    if len(body_bytes) > MAX_BODY_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail="Payload excede o limite maximo de 1 MiB.",
        )

    try:
        payload = json.loads(body_bytes.decode("utf-8"))
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Corpo JSON invalido.",
        )

    if not isinstance(payload, dict):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="O payload deve ser um objeto JSON.",
        )

    validate_payload(payload)

    canonical_json = json.dumps(
        payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    )
    payload_sha256 = hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()

    raw_event_uid = payload.get("event_uid")
    event_uid = str(raw_event_uid).strip() if raw_event_uid else None
    delivery_uid = (idempotency_key or "").strip() or event_uid or payload_sha256

    tipo_coleta = payload["tipo_coleta"].strip()
    coletor = payload["coletor"].strip()
    origem_modo = payload["origem_modo"].strip()
    host = payload["host"].strip()
    timestamp_utc = payload["timestamp_utc"].strip()
    received_at = datetime.now(timezone.utc).isoformat()

    try:
        with get_db() as conn:
            existing = conn.execute(
                """
                SELECT payload_sha256 FROM ingested_records
                WHERE idempotency_key = ? OR (event_uid IS NOT NULL AND event_uid = ?)
                LIMIT 1
                """,
                (delivery_uid, event_uid),
            ).fetchone()

            if existing is not None:
                if secrets.compare_digest(existing["payload_sha256"], payload_sha256):
                    return {
                        "accepted": True,
                        "duplicate": True,
                        "delivery_uid": delivery_uid,
                        "origem_modo": origem_modo,
                        "tipo_coleta": tipo_coleta,
                    }
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="Conflito de idempotencia: chave ja registrada com conteudo diferente.",
                )

            conn.execute(
                """
                INSERT INTO ingested_records (
                    idempotency_key, event_uid, payload_sha256, tipo_coleta,
                    coletor, origem_modo, host, timestamp_utc, received_at_utc, payload_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    delivery_uid,
                    event_uid,
                    payload_sha256,
                    tipo_coleta,
                    coletor,
                    origem_modo,
                    host,
                    timestamp_utc,
                    received_at,
                    canonical_json,
                ),
            )
    except HTTPException:
        raise
    except sqlite3.Error as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Erro ao persistir registro: {exc.__class__.__name__}",
        )

    return {
        "accepted": True,
        "duplicate": False,
        "delivery_uid": delivery_uid,
        "origem_modo": origem_modo,
        "tipo_coleta": tipo_coleta,
    }


@app.get("/api/v1/stats")
def get_stats(
    origem_modo: Optional[str] = Query(default=None, pattern="^(real|simulado)$"),
    x_soc_token: Optional[str] = Header(default=None, alias="X-SOC-Token"),
    soc_session: Optional[str] = Cookie(default=None),
) -> Dict[str, Any]:
    verify_token(x_soc_token, soc_session)

    where_clause = ""
    params: List[Any] = []
    if origem_modo:
        where_clause = "WHERE origem_modo = ?"
        params.append(origem_modo)

    with get_db() as conn:
        rows = conn.execute(
            f"""
            SELECT id, tipo_coleta, coletor, origem_modo, host, timestamp_utc, received_at_utc, payload_json
            FROM ingested_records
            {where_clause}
            ORDER BY id DESC
            """,
            params,
        ).fetchall()

    total_registros = len(rows)
    total_eventos = 0
    auth_failures = 0
    priv_changes = 0
    high_severity = 0
    hosts_seen: Dict[str, int] = {}
    latest_baseline: Optional[Dict[str, Any]] = None

    for r in rows:
        host = r["host"]
        hosts_seen[host] = hosts_seen.get(host, 0) + 1
        data = json.loads(r["payload_json"])
        tipo = r["tipo_coleta"]

        if tipo == "baseline" and latest_baseline is None:
            latest_baseline = {
                "host": host,
                "timestamp_utc": r["timestamp_utc"],
                "summary": data.get("summary") or data.get("resumo") or {},
                "checks": data.get("checks") or data.get("itens") or data.get("verificacoes") or [],
            }

        if tipo in {"evento", "collector_health"}:
            total_eventos += 1
            ev = data.get("event", {})
            code = str(ev.get("code") or ev.get("event_id") or "")
            cat = str(ev.get("category") or "").lower()
            sev = str(ev.get("severity") or "").lower()

            if sev in {"high", "critical", "error"}:
                high_severity += 1
            if code in {"4625", "LINUX_SSH_AUTH_FAIL"} or "failure" in cat:
                auth_failures += 1
            if code in {"4728", "4732", "4756", "4720", "LINUX_SUDO_EXEC", "LINUX_SUDO_FAIL", "LINUX_USERADD", "LINUX_USERMOD"} or "privilege" in cat:
                priv_changes += 1

    return {
        "filtro_origem_modo": origem_modo or "todos",
        "total_registros": total_registros,
        "total_eventos": total_eventos,
        "auth_failures": auth_failures,
        "priv_changes": priv_changes,
        "high_severity": high_severity,
        "hosts": hosts_seen,
        "latest_baseline": latest_baseline,
    }


def extract_field(obj: Any, keys: List[str]) -> str:
    if not isinstance(obj, dict):
        return ""
    for k in keys:
        val = obj.get(k)
        if isinstance(val, str) and val.strip() and val.strip() != "-":
            return val.strip()
        if isinstance(val, dict):
            sub = val.get("name") or val.get("user") or val.get("ip") or val.get("address")
            if isinstance(sub, str) and sub.strip() and sub.strip() != "-":
                return sub.strip()
    for v in obj.values():
        if isinstance(v, dict):
            found = extract_field(v, keys)
            if found:
                return found
    return ""


@app.get("/api/v1/records")
def list_records(
    origem_modo: Optional[str] = Query(default=None, pattern="^(real|simulado)$"),
    tipo_coleta: Optional[str] = Query(default=None),
    host: Optional[str] = Query(default=None),
    limit: int = Query(default=50, ge=1, le=500),
    x_soc_token: Optional[str] = Header(default=None, alias="X-SOC-Token"),
    soc_session: Optional[str] = Cookie(default=None),
) -> Dict[str, Any]:
    verify_token(x_soc_token, soc_session)

    clauses: List[str] = []
    params: List[Any] = []
    if origem_modo:
        clauses.append("origem_modo = ?")
        params.append(origem_modo)
    if tipo_coleta:
        clauses.append("tipo_coleta = ?")
        params.append(tipo_coleta)
    if host:
        clauses.append("host LIKE ?")
        params.append(f"{host}%")

    where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    params.append(limit)

    with get_db() as conn:
        rows = conn.execute(
            f"""
            SELECT id, event_uid, payload_sha256, tipo_coleta, coletor,
                   origem_modo, host, timestamp_utc, received_at_utc, payload_json
            FROM ingested_records
            {where_sql}
            ORDER BY id DESC
            LIMIT ?
            """,
            params,
        ).fetchall()

    items: List[Dict[str, Any]] = []
    for r in rows:
        payload_obj = json.loads(r["payload_json"])
        ev = payload_obj.get("event", {})
        items.append(
            {
                "id": r["id"],
                "event_uid": r["event_uid"],
                "payload_sha256": r["payload_sha256"],
                "tipo_coleta": r["tipo_coleta"],
                "coletor": r["coletor"],
                "origem_modo": r["origem_modo"],
                "host": r["host"],
                "timestamp_utc": r["timestamp_utc"],
                "received_at_utc": r["received_at_utc"],
                "code": ev.get("code") or ev.get("event_id") or ev.get("codigo") or r["tipo_coleta"],
                "severity": ev.get("severity") or ev.get("severidade") or ("info" if r["tipo_coleta"] == "baseline" else "medium"),
                "actor": (
                    extract_field(payload_obj, [
                        "actor", "target_user", "target_username", "subject_user",
                        "subject_username", "usuario_alvo", "usuario", "ator",
                        "conta", "account_name", "TargetUserName", "SubjectUserName"
                    ]) or "-"
                ),
                "source_ip": (
                    extract_field(payload_obj, [
                        "source_ip", "ip_origem", "ip", "endereco_ip",
                        "ip_address", "client_ip", "workstation", "IpAddress", "WorkstationName"
                    ]) or "-"
                ),
                "message": (
                    ev.get("message") or ev.get("mensagem") or ev.get("descricao")
                    or ev.get("summary") or payload_obj.get("message")
                    or json.dumps(payload_obj.get("summary") or payload_obj.get("resumo") or ev, ensure_ascii=False)
                ),
                "payload": payload_obj,
            }
        )

    return {"count": len(items), "items": items}


DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="pt-BR">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Projeto Horizonte v2.0 — Mini-SOC</title>
  <style>
    :root {
      --bg: #0b0f17;
      --sidebar: #0e131d;
      --card: #131a26;
      --card-2: #182030;
      --border: #232d42;
      --text: #e6edf7;
      --muted: #8b9bb4;
      --accent: #f97316;
      --accent-soft: rgba(249, 115, 22, 0.16);
      --blue: #38bdf8;
      --green: #10b981;
      --green-soft: rgba(16, 185, 129, 0.15);
      --red: #ef4444;
      --red-soft: rgba(239, 68, 68, 0.16);
      --yellow: #f59e0b;
      --yellow-soft: rgba(245, 158, 11, 0.16);
    }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      background: var(--bg);
      color: var(--text);
      font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
      display: flex;
      min-height: 100vh;
      font-size: 14px;
    }
    .sidebar {
      width: 68px;
      background: var(--sidebar);
      border-right: 1px solid var(--border);
      display: flex;
      flex-direction: column;
      align-items: center;
      padding: 18px 0;
      gap: 16px;
      position: fixed;
      top: 0; bottom: 0; left: 0;
      z-index: 20;
    }
    .brand-icon {
      width: 40px; height: 40px;
      border-radius: 12px;
      background: linear-gradient(135deg, #f97316, #ea580c);
      display: flex; align-items: center; justify-content: center;
      font-weight: 800; color: #fff; font-size: 15px;
      margin-bottom: 8px;
    }
    .nav-btn {
      width: 42px; height: 42px;
      border-radius: 10px;
      border: 1px solid transparent;
      background: transparent;
      color: var(--muted);
      cursor: pointer;
      display: flex; align-items: center; justify-content: center;
      font-size: 17px;
      transition: 0.18s;
    }
    .nav-btn:hover { background: var(--accent-soft); color: var(--accent); border-color: rgba(249,115,22,0.35); }
    .main {
      margin-left: 68px;
      flex: 1;
      padding: 20px 28px 40px;
      max-width: calc(100vw - 68px);
    }
    .topbar {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      padding-bottom: 16px;
      border-bottom: 1px solid var(--border);
      margin-bottom: 20px;
    }
    .tabs { display: flex; gap: 8px; flex-wrap: wrap; }
    .tab-pill {
      padding: 7px 13px;
      border-radius: 999px;
      border: 1px solid var(--border);
      background: var(--card);
      color: var(--muted);
      font-weight: 600;
      font-size: 12.5px;
      cursor: pointer;
    }
    .tab-pill.active, .tab-pill:hover { background: var(--accent); color: #fff; border-color: var(--accent); }
    .controls { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
    input, select {
      background: var(--card);
      border: 1px solid var(--border);
      color: var(--text);
      padding: 8px 11px;
      border-radius: 8px;
      font-size: 12.5px;
      outline: none;
    }
    input:focus, select:focus { border-color: var(--accent); }
    .btn {
      padding: 8px 13px;
      border-radius: 8px;
      border: 1px solid var(--border);
      background: var(--card-2);
      color: var(--text);
      font-weight: 600;
      font-size: 12.5px;
      cursor: pointer;
    }
    .btn-primary { background: var(--accent); border-color: var(--accent); color: #fff; }
    .btn:hover { border-color: var(--accent); }
    .page-title-row {
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 12px;
      margin-bottom: 18px;
    }
    .page-title { font-size: 21px; font-weight: 700; display: flex; align-items: center; gap: 10px; }
    .env-chip {
      font-size: 11px;
      text-transform: uppercase;
      padding: 3px 9px;
      border-radius: 999px;
      background: var(--green-soft);
      color: var(--green);
      border: 1px solid rgba(16,185,129,0.3);
    }
    .severity-bar { display: flex; gap: 8px; flex-wrap: wrap; }
    .sev-pill {
      font-size: 12px;
      padding: 5px 11px;
      border-radius: 999px;
      background: var(--card);
      border: 1px solid var(--border);
      color: var(--muted);
    }
    .sev-pill strong { color: var(--text); }
    .error-box {
      display: none;
      background: var(--red-soft);
      border: 1px solid var(--red);
      color: #fecaca;
      padding: 10px 14px;
      border-radius: 8px;
      margin-bottom: 16px;
      font-size: 13px;
    }
    .kpi-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
      gap: 16px;
      margin-bottom: 18px;
    }
    .card {
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 18px;
    }
    .kpi-head {
      display: flex;
      justify-content: space-between;
      color: var(--muted);
      font-size: 11.5px;
      font-weight: 600;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      margin-bottom: 8px;
    }
    .kpi-val { font-size: 30px; font-weight: 800; line-height: 1.1; margin-bottom: 6px; }
    .kpi-sub { font-size: 12px; color: var(--muted); }
    .kpi-val.red { color: var(--red); }
    .kpi-val.orange { color: var(--accent); }
    .kpi-val.green { color: var(--green); }
    .kpi-val.blue { color: var(--blue); }
    .score-card {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 20px;
      margin-bottom: 18px;
      background: linear-gradient(90deg, var(--card) 0%, #162033 100%);
    }
    .score-left { flex: 1; min-width: 260px; }
    .score-num { font-size: 26px; font-weight: 800; margin: 6px 0 10px; }
    .score-num span { font-size: 14px; color: var(--muted); font-weight: 500; }
    .progress-track {
      width: 100%; height: 10px;
      background: #0b0f17;
      border-radius: 999px;
      overflow: hidden;
      border: 1px solid var(--border);
    }
    .progress-fill { height: 100%; background: linear-gradient(90deg, #10b981, #34d399); width: 0%; transition: width 0.4s ease; }
    .score-breakdown {
      display: flex; flex-wrap: wrap; gap: 10px;
      font-size: 12px;
    }
    .bk-item {
      background: var(--card-2);
      border: 1px solid var(--border);
      padding: 6px 10px;
      border-radius: 8px;
    }
    .mid-grid {
      display: grid;
      grid-template-columns: 1.35fr 1fr;
      gap: 16px;
      margin-bottom: 18px;
    }
    @media (max-width: 1050px) { .mid-grid { grid-template-columns: 1fr; } }
    .section-title {
      font-size: 15px; font-weight: 700;
      margin-bottom: 14px;
      display: flex; justify-content: space-between; align-items: center;
    }
    .tools-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(165px, 1fr));
      gap: 10px;
    }
    .tool-tile {
      background: var(--card-2);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 12px;
    }
    .tool-name { font-weight: 700; font-size: 13px; margin-bottom: 3px; }
    .tool-sub { font-size: 11px; color: var(--muted); margin-bottom: 8px; }
    .dot-status {
      display: inline-flex; align-items: center; gap: 6px;
      font-size: 11px; font-weight: 600; color: var(--muted);
    }
    .dot-status::before {
      content: ""; width: 7px; height: 7px; border-radius: 50%; background: var(--muted);
    }
    .dot-status.live { color: var(--green); }
    .dot-status.live::before { background: var(--green); box-shadow: 0 0 8px var(--green); }
    .dot-status.stale { color: var(--yellow); }
    .dot-status.stale::before { background: var(--yellow); }
    .chart-wrap {
      width: 100%; height: 175px;
      background: #0d121c;
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 10px;
      display: flex; flex-direction: column; justify-content: space-between;
    }
    table { width: 100%; border-collapse: collapse; font-size: 12.5px; }
    th {
      text-align: left; color: var(--muted); font-weight: 600; font-size: 11px;
      text-transform: uppercase; letter-spacing: 0.05em;
      padding: 10px; border-bottom: 1px solid var(--border);
    }
    td { padding: 10px; border-bottom: 1px solid rgba(35,45,66,0.65); vertical-align: top; }
    tr:hover td { background: rgba(255,255,255,0.02); }
    .badge {
      display: inline-block; padding: 3px 8px; border-radius: 6px;
      font-size: 11px; font-weight: 700; text-transform: uppercase;
    }
    .badge-real { background: var(--green-soft); color: var(--green); border: 1px solid rgba(16,185,129,0.3); }
    .badge-sim { background: var(--yellow-soft); color: var(--yellow); border: 1px solid rgba(245,158,11,0.3); }
    .badge-high { background: var(--red-soft); color: #fca5a5; border: 1px solid rgba(239,68,68,0.35); }
    .badge-info { background: rgba(56,189,248,0.14); color: var(--blue); border: 1px solid rgba(56,189,248,0.3); }
    details pre {
      margin-top: 8px; background: #090d14; border: 1px solid var(--border);
      border-radius: 8px; padding: 10px; font-size: 11.5px; color: #cbd5e1;
      max-height: 280px; overflow: auto; white-space: pre-wrap; word-break: break-all;
    }
    .mb-18 { margin-bottom: 18px; }
  </style>
</head>
<body>
    <script>
    window.formatSpClock = function(ms) {
      try {
        if (typeof ms !== 'number' || Number.isNaN(ms)) return '-';
        return new Intl.DateTimeFormat('pt-BR', {
          timeZone: 'America/Sao_Paulo',
          hour: '2-digit',
          minute: '2-digit',
          second: '2-digit',
          hour12: false
        }).format(new Date(ms)) + ' (-03)';
      } catch (e) {
        return '-';
      }
    };

    window.formatSpTimestamp = function(isoStr) {
      try {
        if (!isoStr) return '';
        const ms = Date.parse(isoStr);
        if (Number.isNaN(ms)) return String(isoStr);
        const parts = new Intl.DateTimeFormat('pt-BR', {
          timeZone: 'America/Sao_Paulo',
          day: '2-digit',
          month: '2-digit',
          year: 'numeric',
          hour: '2-digit',
          minute: '2-digit',
          second: '2-digit',
          hour12: false
        }).formatToParts(new Date(ms));
        const get = (t) => (parts.find((p) => p.type === t) || {}).value || '';
        return `${get('day')}/${get('month')}/${get('year')} ${get('hour')}:${get('minute')}:${get('second')} -03`;
      } catch (e) {
        return String(isoStr || '');
      }
    };
    </script>

  <aside class="sidebar">
    <div class="brand-icon" title="Projeto Horizonte v2.0">PH</div>
    <button class="nav-btn" onclick="scrollToSec('sec-kpis')" title="Visão Geral">📊</button>
    <button class="nav-btn" onclick="scrollToSec('sec-modules')" title="Coletores & Heartbeat">🛡️</button>
    <button class="nav-btn" onclick="scrollToSec('sec-baseline')" title="Baseline AD">✅</button>
    <button class="nav-btn" onclick="scrollToSec('sec-timeline')" title="Timeline Forense">📜</button>
  </aside>

  <main class="main">
    <header class="topbar">
      <div class="tabs">
        <button class="tab-pill active" onclick="scrollToSec('sec-kpis')">Visão Geral</button>
        <button class="tab-pill" onclick="scrollToSec('sec-baseline')">Baseline AD</button>
        <button class="tab-pill" onclick="scrollToSec('sec-timeline')">Eventos & Forense</button>
      </div>
      <div class="controls">
        <input id="searchBox" type="text" placeholder="Filtrar ator, IP ou código..." oninput="applyClientSearch()" />
        <input id="tokenInput" type="password" placeholder="Token para iniciar sessão" style="width:170px;" />
        <button class="btn btn-primary" onclick="loginSession()">Iniciar Sessão</button>
        <select id="modeSelect" onchange="loadDashboard()">
          <option value="real">Origem: Real (Produção)</option>
          <option value="simulado">Origem: Simulado</option>
          <option value="">Origem: Todas</option>
        </select>
        <select id="hostSelect" onchange="loadDashboard()">
          <option value="">Host: Todos</option>
          <option value="DC01">Host: DC01</option>
          <option value="srvlinux">Host: srvlinux</option>
        </select>
        <button class="btn" onclick="loadDashboard()">Atualizar</button>
        <button class="btn" onclick="exportJson()">Exportar JSON</button>
        <button class="btn" onclick="logoutSession()" title="Encerrar cookie de sessão">Sair</button>
      </div>
    </header>

    <div class="page-title-row" id="sec-kpis">
      <div class="page-title">
        Projeto Horizonte — Mini-SOC
        <span class="env-chip" id="sessionBadge">Sessão HttpOnly</span>
      </div>
      <div class="severity-bar">
        <div class="sev-pill">Eventos no Escopo: <strong id="pillTotal">0</strong></div>
        <div class="sev-pill">Controles Conformes: <strong id="pillConform" style="color:#10b981;">--</strong></div>
        <div class="sev-pill">Hosts Ativos: <strong id="pillHosts">0</strong></div>
        <div class="sev-pill">Última Sync: <strong id="lastSync">--:--:--</strong></div>
      </div>
    </div>

    <div id="errorBox" class="error-box"></div>

    <section class="kpi-grid">
      <div class="card">
        <div class="kpi-head"><span>Eventos Coletados</span><span>ESCOPO ATUAL</span></div>
        <div class="kpi-val blue" id="kpiTotal">0</div>
        <div class="kpi-sub">Registros autenticados no banco SQLite</div>
      </div>
      <div class="card">
        <div class="kpi-head"><span>Falhas de Autenticação</span><span>4625 / AUTH</span></div>
        <div class="kpi-val red" id="kpiAuth">0</div>
        <div class="kpi-sub">Tentativas inválidas monitoradas</div>
      </div>
      <div class="card">
        <div class="kpi-head"><span>Privilégios & Grupos</span><span>SUDO / AD</span></div>
        <div class="kpi-val orange" id="kpiPriv">0</div>
        <div class="kpi-sub">Escalação, grupos locais e identidade</div>
      </div>
      <div class="card">
        <div class="kpi-head"><span>Alertas Severidade Alta</span><span>PRIORIDADE</span></div>
        <div class="kpi-val green" id="kpiHigh">0</div>
        <div class="kpi-sub">Eventos críticos para triagem</div>
      </div>
    </section>

    <section class="card score-card">
      <div class="score-left">
        <div class="kpi-head" style="margin-bottom:2px;">
          <span>AD Baseline Compliance Score (DC01)</span>
          <span id="scoreBadge" style="color:var(--muted);">AGUARDANDO</span>
        </div>
        <div class="score-num"><span id="scoreValue" style="font-size:28px;color:#fff;">--</span> <span>/ 1000 pts (proporção de checks conformes)</span></div>
        <div class="progress-track"><div class="progress-fill" id="scoreBar"></div></div>
      </div>
      <div class="score-breakdown" id="scoreBreakdown">
        <div class="bk-item">Conecte uma sessão para auditar a baseline</div>
      </div>
    </section>

    <section class="mid-grid" id="sec-modules">
      <div class="card">
        <div class="section-title">
          <span>Módulos do Mini-SOC (Heartbeat Real)</span>
          <span style="font-size:11.5px;color:var(--muted);" id="healthSyncMeta">Verificando telemetria...</span>
        </div>
        <div class="tools-grid" id="modulesGrid">
          <div class="tool-tile">
            <div class="tool-name">Windows AD Collector</div>
            <div class="tool-sub" id="mod-dc01-meta">DC01 • Security Log</div>
            <div class="dot-status" id="mod-dc01-st">Aguardando</div>
          </div>
          <div class="tool-tile">
            <div class="tool-name">AD Baseline Auditor</div>
            <div class="tool-sub" id="mod-bl-meta">DC01 • Postura & Hardening</div>
            <div class="dot-status" id="mod-bl-st">Aguardando</div>
          </div>
          <div class="tool-tile">
            <div class="tool-name">Linux Journald & Auditd</div>
            <div class="tool-sub" id="mod-lnx-meta">srvlinux • Sudo / Identity</div>
            <div class="dot-status" id="mod-lnx-st">Aguardando</div>
          </div>
          <div class="tool-tile">
            <div class="tool-name">FastAPI / SQLite Core</div>
            <div class="tool-sub">HTTPS :8443 • SHA-256</div>
            <div class="dot-status live" id="mod-api-st">Operacional</div>
          </div>
        </div>
      </div>

      <div class="card">
        <div class="section-title">
          <span>Distribuição Cronológica de Eventos</span>
          <span style="font-size:11.5px;color:var(--muted);" id="chartRangeLabel">Intervalos reais</span>
        </div>
        <div class="chart-wrap">
          <svg id="activitySvg" width="100%" height="125" viewBox="0 0 360 125" preserveAspectRatio="none"></svg>
          <div style="display:flex;justify-content:space-between;font-size:11px;color:var(--muted);">
            <span id="chartStart">--</span>
            <span>Buckets proporcionais no tempo</span>
            <span id="chartEnd">--</span>
          </div>
        </div>
      </div>
    </section>

    <section class="card mb-18" id="sec-baseline">
      <div class="section-title">
        <span>Baseline de Conformidade Active Directory (DC01)</span>
        <span style="font-size:12px;color:var(--muted);" id="baselineMeta">Aguardando coleta...</span>
      </div>
      <div id="baselineBox" style="overflow-x:auto;">
        <p style="color:var(--muted);font-size:13px;">Inicie a sessão acima para carregar a baseline.</p>
      </div>
    </section>

    <section class="card" id="sec-timeline">
      <div class="section-title">
        <span>Linha do Tempo de Eventos e Coletas (Sanitizada contra XSS)</span>
        <span style="font-size:12px;color:var(--muted);">Clique em ▸ para inspecionar o payload JSON completo</span>
      </div>
      <div style="overflow-x:auto;">
        <table>
          <thead>
            <tr>
              <th>ID</th>
              <th>Timestamp (-03)</th>
              <th>Origem</th>
              <th>Host / Coletor</th>
              <th>Código / Tipo</th>
              <th>Ator / IP</th>
              <th>Detalhe & Payload Forense</th>
            </tr>
          </thead>
          <tbody id="recordsBody">
            <tr><td colspan="7" style="color:var(--muted);">Aguardando sessão autenticada...</td></tr>
          </tbody>
        </table>
      </div>
    </section>
  </main>

  <script>
    const tokenEl = document.getElementById('tokenInput');
    const modeEl = document.getElementById('modeSelect');
    const hostEl = document.getElementById('hostSelect');
    const searchEl = document.getElementById('searchBox');
    const errEl = document.getElementById('errorBox');
    let lastItems = [];

    function escapeHtml(value) {
      var s = String(value == null ? "" : value);
      var out = "";
      for (var i = 0; i < s.length; i++) {
        var ch = s.charAt(i);
        var codeNum = s.charCodeAt(i);
        if (codeNum === 38) out += "&amp;";
        else if (codeNum === 60) out += "&lt;";
        else if (codeNum === 62) out += "&gt;";
        else if (codeNum === 34) out += "&quot;";
        else if (codeNum === 39) out += "&#39;";
        else out += ch;
      }
      return out;
    }
    function scrollToSec(id) {
      const el = document.getElementById(id);
      if (el) el.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }

    function showError(msg) {
      if (!errEl) return;
      if (!msg) {
        errEl.style.display = 'none';
        errEl.textContent = '';
        return;
      }
      errEl.style.display = 'block';
      errEl.textContent = msg;
    }

    async function loginSession() {
      const inp = document.getElementById('tokenInput');
      const t = (inp ? inp.value : '').trim();
      if (!t) {
        showError('Digite o SOC_API_TOKEN no campo ao lado e clique em "Iniciar Sessão".');
        if (inp) inp.focus();
        return;
      }
      showError('');
      try {
        const res = await fetch('/api/v1/session/login', {
          method: 'POST',
          credentials: 'include',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ token: t })
        });
        const data = await res.json().catch(function() { return {}; });
        if (!res.ok) {
          throw new Error(data.detail || ('Falha no login (HTTP ' + res.status + ').'));
        }
        if (inp) inp.value = '';
        await loadDashboard();
      } catch (e) {
        showError(e && e.message ? e.message : String(e));
      }
    }

    async function logoutSession() {
      try {
        await fetch('/api/v1/session/logout', { method: 'POST', credentials: 'include' });
      } catch (e) {}
      lastItems = [];
      const tbody = document.getElementById('recordsBody');
      if (tbody) {
        tbody.innerHTML = '<tr><td colspan="7" style="color:var(--muted);">Sessão encerrada.</td></tr>';
      }
    }

    if (tokenEl) {
      tokenEl.addEventListener('keydown', function(e) {
        if (e.key === 'Enter') loginSession();
      });
    }

    async function apiGet(path) {
      const res = await fetch(path, { credentials: 'include' });
      if (!res.ok) {
        const txt = await res.text();
        throw new Error('HTTP ' + res.status + ': ' + txt);
      }
      return res.json();
    }

    function applyTileInfo(info, stId, metaId, labelPrefix, maxMinutes) {
      const stEl = document.getElementById(stId);
      const metaEl = document.getElementById(metaId);
      if (!stEl || !metaEl) return 0;
      if (!info || !info.last_seen) {
        stEl.className = 'dot-status';
        stEl.textContent = 'Sem registros';
        return 0;
      }
      const ageMin = Math.max(0, Math.round((Date.now() - Date.parse(info.last_seen)) / 60000));
      metaEl.textContent = labelPrefix + ' • Último: ' + ageMin + ' min atrás (' + (info.total ?? 0) + ')';
      if (ageMin <= maxMinutes) {
        stEl.className = 'dot-status live';
        stEl.textContent = 'Monitoramento Ativo';
      } else {
        stEl.className = 'dot-status stale';
        stEl.textContent = 'Inativo há ' + ageMin + 'm';
      }
      return 1;
    }

    function updateModulesHealth(healthData) {
      const mods = (healthData && healthData.modules) || {};
      const dcEvt = mods['dc01-powershell:evento'] || mods['dc01-replay-powershell:evento'];
      const blEvt = mods['dc01-powershell:baseline'];
      const lnxEvt = mods['ubuntu-python:evento'];

      const h1 = applyTileInfo(dcEvt, 'mod-dc01-st', 'mod-dc01-meta', 'DC01', 1440);
      applyTileInfo(blEvt, 'mod-bl-st', 'mod-bl-meta', 'DC01', 1440);
      const h2 = applyTileInfo(lnxEvt, 'mod-lnx-st', 'mod-lnx-meta', 'srvlinux', 1440);
      const pillHosts = document.getElementById('pillHosts');
      if (pillHosts) pillHosts.textContent = String(h1 + h2).padStart(2, '0');
      const healthMeta = document.getElementById('healthSyncMeta');
      if (healthMeta) healthMeta.textContent = 'Validado via /api/v1/modules/health';
    }

    function renderChronologicalChart(items) {
      const svg = document.getElementById('activitySvg');
      const startEl = document.getElementById('chartStart');
      const endEl = document.getElementById('chartEnd');
      if (!svg || !startEl || !endEl) return;
      if (!items || !items.length) {
        svg.innerHTML = '';
        startEl.textContent = '--';
        endEl.textContent = '--';
        return;
      }
      const times = items
        .map(function(it) { return Date.parse(it.timestamp_utc); })
        .filter(function(t) { return !Number.isNaN(t); })
        .sort(function(a, b) { return a - b; });
      if (!times.length) return;
      const minT = times[0];
      const maxT = times[times.length - 1];
      startEl.textContent = formatSpClock(minT);
      endEl.textContent = formatSpClock(maxT);

      const buckets = 12;
      const span = Math.max(1000, maxT - minT);
      const counts = new Array(buckets).fill(0);
      for (const t of times) {
        const idx = Math.min(buckets - 1, Math.floor(((t - minT) / span) * buckets));
        counts[idx]++;
      }
      const maxVal = Math.max.apply(null, counts.concat([1]));
      const w = 360, h = 115, pad = 10;
      const pts = counts.map(function(c, idx) {
        const x = pad + (idx * (w - pad * 2)) / (buckets - 1);
        const y = h - pad - ((c / maxVal) * (h - pad * 2));
        return x.toFixed(1) + ',' + y.toFixed(1);
      });
      const areaPts = pad + ',' + (h - pad) + ' ' + pts.join(' ') + ' ' + (w - pad) + ',' + (h - pad);
      svg.innerHTML =
        '<defs>' +
          '<linearGradient id="areaGrad" x1="0" y1="0" x2="0" y2="1">' +
            '<stop offset="0%" stop-color="#38bdf8" stop-opacity="0.45"/>' +
            '<stop offset="100%" stop-color="#38bdf8" stop-opacity="0.02"/>' +
          '</linearGradient>' +
        '</defs>' +
        '<polygon points="' + areaPts + '" fill="url(#areaGrad)" />' +
        '<polyline fill="none" stroke="#38bdf8" stroke-width="2.5" points="' + pts.join(' ') + '" />';
    }

    function renderBaseline(bl) {
      const box = document.getElementById('baselineBox');
      const meta = document.getElementById('baselineMeta');
      const scoreValEl = document.getElementById('scoreValue');
      const scoreBarEl = document.getElementById('scoreBar');
      const scoreBadgeEl = document.getElementById('scoreBadge');
      const bkEl = document.getElementById('scoreBreakdown');

      if (!bl || !bl.checks || !bl.checks.length) {
        if (meta) meta.textContent = 'Nenhuma baseline recebida ainda.';
        if (box) box.innerHTML = '<p style="color:var(--muted);font-size:13px;">Aguardando envio de baseline pelo DC01.</p>';
        return;
      }

      if (meta) meta.textContent = (bl.host || 'DC01') + ' | ' + formatSpTimestamp(bl.timestamp_utc);
      let okCount = 0, revCount = 0, failCount = 0, errCount = 0;
      const totalChecks = bl.checks.length;

      const labels = {
        'DC-SMB1-SERVER': 'Protocolo SMBv1 no Servidor',
        'DC-FIREWALL-DOMAIN': 'Firewall Windows (Perfil Domínio)',
        'DC-FIREWALL-PRIVATE': 'Firewall Windows (Perfil Privado)',
        'DC-FIREWALL-PUBLIC': 'Firewall Windows (Perfil Público)',
        'AD-ENABLED-ACCOUNTS-INACTIVE': 'Contas Ativas Inativas no AD',
        'AD-PASSWORD-NEVER-EXPIRES': 'Senhas Configuradas para Não Expirar'
      };

      const rows = bl.checks.map(function(c) {
        const stRaw = String(c.status || c.resultado || '-');
        const st = stRaw.toLowerCase();
        const isOk = (st === 'ok' || st === 'conforme' || st === 'pass');
        const isRev = (st === 'revisar' || st === 'review' || st === 'warn');
        const isErr = (st === 'erro' || st === 'error');
        if (isOk) okCount++;
        else if (isRev) revCount++;
        else if (isErr) errCount++;
        else failCount++;

        const cls = isOk ? 'badge-real' : (isRev ? 'badge-sim' : 'badge-high');
        const cid = c.id || c.check_id || c.codigo || '-';
        const cname = c.name || c.titulo || c.controle || c.item || c.descricao || labels[cid] || cid;
        const cdet = c.detail || c.detalhe || c.evidencia || c.valor || c.observacao || JSON.stringify(c);
        return '<tr>' +
          '<td><strong>' + escapeHtml(cid) + '</strong></td>' +
          '<td>' + escapeHtml(cname) + '</td>' +
          '<td><span class="badge ' + cls + '">' + escapeHtml(stRaw) + '</span></td>' +
          '<td>' + escapeHtml(cdet) + '</td>' +
        '</tr>';
      }).join('');

      const score = Math.round((okCount / totalChecks) * 1000);
      if (scoreValEl) scoreValEl.textContent = score;
      if (scoreBarEl) scoreBarEl.style.width = Math.round((okCount / totalChecks) * 100) + '%';
      if (scoreBadgeEl) {
        scoreBadgeEl.textContent = okCount + '/' + totalChecks + ' CONFORMES';
        scoreBadgeEl.style.color = failCount === 0 ? '#10b981' : '#ef4444';
      }
      const pillConform = document.getElementById('pillConform');
      if (pillConform) pillConform.textContent = okCount + '/' + totalChecks;

      if (bkEl) {
        bkEl.innerHTML =
          '<div class="bk-item" style="color:#10b981;"><strong>' + okCount + '</strong> conformes</div>' +
          '<div class="bk-item" style="color:#f59e0b;"><strong>' + revCount + '</strong> para revisão</div>' +
          '<div class="bk-item" style="color:#ef4444;"><strong>' + failCount + '</strong> não conformes</div>' +
          '<div class="bk-item" style="color:#8b9bb4;"><strong>' + errCount + '</strong> erros</div>';
      }

      if (box) {
        box.innerHTML = '<table><thead><tr><th>Check</th><th>Controle</th><th>Status</th><th>Evidência</th></tr></thead><tbody>' + rows + '</tbody></table>';
      }
    }

    function applyClientSearch() {
      const q = (searchEl && searchEl.value ? searchEl.value : '').trim().toLowerCase();
      if (!q) { renderTable(lastItems); return; }
      const filtered = lastItems.filter(function(it) {
        return String(it.code || '').toLowerCase().includes(q) ||
          String(it.actor || '').toLowerCase().includes(q) ||
          String(it.source_ip || '').toLowerCase().includes(q) ||
          String(it.host || '').toLowerCase().includes(q) ||
          String(it.message || '').toLowerCase().includes(q);
      });
      renderTable(filtered);
    }

    function renderTable(items) {
      const tbody = document.getElementById('recordsBody');
      if (!tbody) return;
      if (!items || !items.length) {
        tbody.innerHTML = '<tr><td colspan="7" style="color:var(--muted);">Nenhum registro encontrado para os filtros selecionados.</td></tr>';
        return;
      }
      const openIds = new Set(
        Array.from(document.querySelectorAll('details[data-rec-id][open]'))
          .map(function(el) { return el.getAttribute('data-rec-id'); })
      );
      tbody.innerHTML = items.map(function(it) {
        const idStr = escapeHtml(it.id);
        const modoCls = it.origem_modo === 'real' ? 'badge-real' : 'badge-sim';
        const sevCls = (it.severity === 'high' || it.severity === 'critical') ? 'badge-high' : 'badge-info';
        const msgPreview = escapeHtml(String(it.message || '').slice(0, 90));
        const jsonPretty = escapeHtml(JSON.stringify(it.payload, null, 2));
        return '<tr>' +
          '<td>#' + idStr + '</td>' +
          '<td>' + escapeHtml(formatSpTimestamp(it.timestamp_utc)) + '</td>' +
          '<td><span class="badge ' + modoCls + '">' + escapeHtml(it.origem_modo) + '</span></td>' +
          '<td><strong>' + escapeHtml(it.host) + '</strong><br><span style="color:var(--muted);font-size:0.78rem;">' + escapeHtml(it.coletor) + '</span></td>' +
          '<td><span class="badge ' + sevCls + '">' + escapeHtml(it.code) + '</span></td>' +
          '<td>' + escapeHtml(it.actor) + '<br><span style="color:var(--muted);font-size:0.78rem;">' + escapeHtml(it.source_ip) + '</span></td>' +
          '<td><details data-rec-id="' + idStr + '" ' + (openIds.has(String(it.id)) ? 'open' : '') + '><summary style="cursor:pointer;">' + msgPreview + '</summary><pre>' + jsonPretty + '</pre></details></td>' +
        '</tr>';
      }).join('');
    }

    async function exportJson() {
      try {
        const mode = modeEl ? modeEl.value : '';
        const host = hostEl ? hostEl.value : '';
        const qs = new URLSearchParams({ limit: '500' });
        if (mode) qs.set('origem_modo', mode);
        if (host) qs.set('host', host);
        const fullData = await apiGet('/api/v1/records?' + qs.toString());
        const rows = fullData.items || [];
        if (!rows.length) { showError('Não há registros para exportar.'); return; }
        const blob = new Blob([JSON.stringify(rows, null, 2)], { type: 'application/json' });
        const a = document.createElement('a');
        a.href = URL.createObjectURL(blob);
        a.download = 'mini-soc-evidencias-full-' + new Date().toISOString().slice(0, 19).replace(/:/g, '-') + '.json';
        a.click();
      } catch (e) {
        showError(e && e.message ? e.message : String(e));
      }
    }

    async function loadDashboard() {
      showError('');
      const mode = modeEl ? modeEl.value : '';
      const host = hostEl ? hostEl.value : '';
      const qs = new URLSearchParams({ limit: '100' });
      if (mode) qs.set('origem_modo', mode);
      if (host) qs.set('host', host);

      try {
        const results = await Promise.all([
          apiGet('/api/v1/stats?' + qs.toString()),
          apiGet('/api/v1/records?' + qs.toString()),
          apiGet('/api/v1/modules/health')
        ]);
        const stats = results[0] || {};
        const recs = results[1] || {};
        const health = results[2] || {};

        const tot = stats.total_registros ?? stats.total_records ?? 0;
        const auth = stats.auth_failures ?? 0;
        const priv = stats.priv_changes ?? stats.privilege_events ?? 0;
        const high = stats.high_severity ?? 0;

        document.getElementById('kpiTotal').textContent = tot;
        document.getElementById('kpiAuth').textContent = auth;
        document.getElementById('kpiPriv').textContent = priv;
        document.getElementById('kpiHigh').textContent = high;
        document.getElementById('pillTotal').textContent = tot;
        document.getElementById('lastSync').textContent = new Date().toLocaleTimeString();

        updateModulesHealth(health);
        renderBaseline(stats.latest_baseline);
        lastItems = recs.items || [];
        renderChronologicalChart(lastItems);
        applyClientSearch();
      } catch (err) {
        showError(err && err.message ? err.message : String(err));
      }
    }

    loadDashboard();
    setInterval(loadDashboard, 10000);

  </script>
</body>
</html>
"""



@app.post("/api/v1/session/login")
async def session_login(request: Request, response: Response) -> Dict[str, Any]:
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="JSON invalido.",
        )

    token = str((body or {}).get("token") or "").strip()

    if not token or not hmac.compare_digest(token, API_TOKEN):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token invalido.",
        )

    cookie_val, expires_at = _create_session()

    is_https = (
        request.url.scheme == "https"
        or request.headers.get("x-forwarded-proto", "").lower() == "https"
    )

    response.set_cookie(
        key="soc_session",
        value=cookie_val,
        httponly=True,
        secure=is_https,
        samesite="lax",
        max_age=28800,
        path="/",
    )

    return {"authenticated": True, "expires_in": 28800}


@app.post("/api/v1/session/logout")
def session_logout(
    response: Response,
    soc_session: Optional[str] = Cookie(default=None),
) -> Dict[str, Any]:

    if soc_session:
        session_hash = _session_hash(soc_session)

        with get_db() as conn:
            conn.execute(
                """
                UPDATE soc_sessions
                SET revoked_at = ?
                WHERE session_hash = ?
                  AND revoked_at IS NULL
                """,
                (int(time.time()), session_hash),
            )

    response.delete_cookie(
        key="soc_session",
        path="/",
        httponly=True,
        secure=True,
        samesite="lax",
    )

    return {"authenticated": False}


@app.get("/api/v1/modules/health")
def modules_health(
    x_soc_token: Optional[str] = Header(default=None, alias="X-SOC-Token"),
    soc_session: Optional[str] = Cookie(default=None),
) -> Dict[str, Any]:
    verify_token(x_soc_token, soc_session)
    with get_db() as conn:
        rows = conn.execute(
            """
            SELECT coletor, tipo_coleta, MAX(timestamp_utc) AS last_seen, COUNT(*) AS total
            FROM ingested_records
            GROUP BY coletor, tipo_coleta
            """
        ).fetchall()
    modules = {}
    for r in rows:
        key = f"{r['coletor']}:{r['tipo_coleta']}"
        modules[key] = {"last_seen": r["last_seen"], "total": r["total"]}
    return {"modules": modules, "server_utc": datetime.now(timezone.utc).isoformat()}

@app.get("/dashboard", response_class=HTMLResponse, include_in_schema=False)
def dashboard_page() -> HTMLResponse:
    return HTMLResponse(content=DASHBOARD_HTML)

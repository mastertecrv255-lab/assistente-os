#!/usr/bin/env python3
"""
Assistente OS — Agente Sentinela 24/7 (Custo R$ 0/mes via GitHub Actions + Supabase + Gemini Free).
- Monitora em tempo real os logs de TODOS os tecnicos no piloto (crashes, falhas OTA, falhas de botao SIMOVA,
  comandos de voz nao reconhecidos e erros de IA).
- Monitora a saude do portal OTA (latest.json + assistente-os.apk HTTP 200).
- Gera diagnostico tecnico automatico com Gemini (1 chamada gratuita apenas quando ha falha nova).
- Envia alerta imediato para o Telegram do administrador (opcional, 100% gratis) e publica resumo
  completo no GitHub Actions Job Summary.
"""

from __future__ import annotations

import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

def _extract_clean(raw: str, pattern: str | None = None) -> str:
    s = (raw or "").strip()
    if not s:
        return ""
    if pattern:
        m = re.search(pattern, s)
        if m:
            return m.group(0).strip()
    # Fallback: take last token after arrow/colon if user pasted "NAME -> VALUE"
    if "→" in s:
        s = s.split("→")[-1].strip()
    elif "->" in s:
        s = s.split("->")[-1].strip()
    return s.splitlines()[0].strip()


SUPABASE_URL = os.environ.get("SUPABASE_URL", "https://yphwlsjgdkgjrnctrcyh.supabase.co").rstrip("/")
SUPABASE_KEY = _extract_clean(os.environ.get("SUPABASE_PUBLISHABLE_KEY", ""), r"sb_publishable_[A-Za-z0-9_-]{15,80}")
MASTER_CODE = _extract_clean(os.environ.get("MASTER_ACCESS_CODE", ""))
GEMINI_KEY = _extract_clean(os.environ.get("GEMINI_API_KEY", ""), r"AIza[A-Za-z0-9_-]{25,55}")
TG_TOKEN = _extract_clean(os.environ.get("TELEGRAM_BOT_TOKEN", ""), r"\d{7,12}:[A-Za-z0-9_-]{30,60}")
TG_CHAT_ID = _extract_clean(os.environ.get("TELEGRAM_CHAT_ID", ""), r"-?\d{6,15}")
IS_MANUAL_RUN = os.environ.get("SENTINEL_IS_MANUAL", "false").lower() == "true"
LOOKBACK_MINUTES = int(os.environ.get("SENTINEL_LOOKBACK_MINUTES", "45"))
OTA_MANIFEST_URL = os.environ.get(
    "OTA_MANIFEST_URL", "https://mastertecrv255-lab.github.io/assistente-os/latest.json"
)
SUMMARY_FILE = os.environ.get("GITHUB_STEP_SUMMARY", "")

CRITICAL_EVENTS = {
    "FATAL_CRASH",
    "OTA_SESSION_ERROR",
    "OTA_SHA256_MISMATCH",
    "UNCAUGHT",
}
WARN_EVENTS = {
    "TMO_RESOLVED",
    "VOICE_UNPARSED",
    "GEMINI_HTTP_ERROR",
    "GEMINI_NETWORK_ERROR",
    "WEB_SERVER_ERROR",
}


def http_json(url: str, method: str = "GET", headers: dict | None = None, body: dict | None = None, timeout: int = 20):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("User-Agent", "AssistenteOS-Sentinel/1.0")
    if headers:
        for k, v in headers.items():
            req.add_header(k, v)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.status, json.loads(resp.read().decode("utf-8"))


def check_ota_health() -> tuple[bool, str]:
    try:
        st, manifest = http_json(f"{OTA_MANIFEST_URL}?t={int(datetime.now(timezone.utc).timestamp())}")
        if st != 200:
            return False, f"Manifesto OTA retornou HTTP {st}"
        apk_url = manifest.get("apkUrl", "")
        ver = manifest.get("versionName", "?")
        code = manifest.get("versionCode", "?")
        expected_bytes = manifest.get("bytes", 0)
        head_req = urllib.request.Request(f"{apk_url}?v={code}", method="HEAD")
        head_req.add_header("User-Agent", "AssistenteOS-Sentinel/1.0")
        with urllib.request.urlopen(head_req, timeout=15) as r:
            cl = int(r.headers.get("Content-Length", "0") or "0")
            if r.status != 200 or cl < 1_000_000:
                return False, f"APK v{ver} retornou HTTP {r.status} ({cl} bytes)"
            if expected_bytes and abs(cl - int(expected_bytes)) > 4096:
                return False, f"APK v{ver} tamanho divergente (esperado {expected_bytes}, CDN {cl})"
            return True, f"OK — v{ver} (build {code}) online ({cl / 1_048_576:.2f} MB)"
    except Exception as exc:
        return False, f"Falha ao verificar OTA: {exc}"


def parse_event_ts(raw_ts: str) -> datetime | None:
    if not raw_ts:
        return None
    clean = raw_ts.strip().replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(clean)
        if dt.tzinfo is None:
            # Device local timestamps in Brazil are UTC-3
            dt = dt.replace(tzinfo=timezone(timedelta(hours=-3)))
        return dt.astimezone(timezone.utc)
    except Exception:
        return None


def classify_event(row: dict) -> tuple[str, str] | None:
    ev = str(row.get("event_type", "")).upper()
    raw_payload = str(row.get("payload_json", ""))
    try:
        payload = json.loads(raw_payload) if raw_payload else {}
    except Exception:
        payload = {}

    if ev in CRITICAL_EVENTS or "FAIL" in ev:
        detail = payload.get("msg") or payload.get("error") or payload.get("tag") or raw_payload[:160]
        return "CRITICAL", f"{ev}: {detail}"

    if ev == "SIMOVA_SCAN" and str(payload.get("tag", "")).upper().startswith("FAIL"):
        return "CRITICAL", f"SIMOVA_FAIL ({payload.get('tag')}): banner={payload.get('banner', '')}"

    if ev == "TMO_RESOLVED" and str(payload.get("status", "")).upper() == "NOT_FOUND":
        return "WARN", f"VOZ_NAO_ENCONTRADA: \"{payload.get('query', '')}\""

    if ev in WARN_EVENTS:
        detail = payload.get("error") or payload.get("code") or payload.get("spoken") or raw_payload[:120]
        return "WARN", f"{ev}: {detail}"

    return None


def ask_gemini_diagnosis(summary_text: str) -> str:
    if not GEMINI_KEY:
        return ""
    prompt = (
        "Voce e o engenheiro de confiabilidade do app Android 'Assistente OS' (automacao por voz do SIMOVA John Deere).\n"
        "Analise os erros reais abaixo coletados nos celulares dos tecnicos na ultima janela e responda em portugues BR direto (max 10 linhas):\n"
        "1. Causa raiz mais provavel de cada falha critica;\n"
        "2. Se houver erro de vocabulario (VOZ_NAO_ENCONTRADA), sugira o mapeamento de sinonimo exato (ex: 'quilometragem' -> KM Hora);\n"
        "3. Acao prioritaria recomendada.\n\n"
        f"EVENTOS:\n{summary_text[:3500]}"
    )
    url = f"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent?key={GEMINI_KEY}"
    body = {
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {"temperature": 0.2, "maxOutputTokens": 450},
    }
    try:
        _, data = http_json(url, method="POST", headers={"Content-Type": "application/json"}, body=body, timeout=25)
        parts = data.get("candidates", [{}])[0].get("content", {}).get("parts", [])
        return "".join(p.get("text", "") for p in parts).strip()
    except Exception as exc:
        return f"(Gemini diagnostico indisponivel agora: {exc})"


def resolve_telegram_chat_id() -> str:
    if TG_CHAT_ID:
        return TG_CHAT_ID
    if not TG_TOKEN:
        return ""
    # Auto-discover chat_id from the owner's /start message to their own bot (no @userinfobot needed!)
    try:
        _, data = http_json(f"https://api.telegram.org/bot{TG_TOKEN}/getUpdates?limit=20", timeout=15)
        for upd in reversed(data.get("result") or []):
            msg = upd.get("message") or upd.get("edited_message") or upd.get("channel_post") or {}
            chat = msg.get("chat") or {}
            cid = chat.get("id")
            if cid is not None:
                return str(cid)
    except Exception as exc:
        print(f"[WARN] Auto-descoberta Telegram chat_id falhou: {exc}", file=sys.stderr)
    return ""


def send_telegram(text: str) -> tuple[bool, str]:
    if not TG_TOKEN:
        return False, "token_missing"
    chat_id = resolve_telegram_chat_id()
    if not chat_id:
        return False, "chat_id_missing (envie /start no seu bot do Telegram)"
    url = f"https://api.telegram.org/bot{TG_TOKEN}/sendMessage"
    try:
        http_json(
            url,
            method="POST",
            headers={"Content-Type": "application/json"},
            body={"chat_id": chat_id, "text": text[:3900], "disable_web_page_preview": True},
            timeout=15,
        )
        return True, f"sent_to_{chat_id}"
    except Exception as exc:
        print(f"[WARN] Falha ao enviar Telegram: {exc}", file=sys.stderr)
        return False, str(exc)


def main() -> int:
    now_utc = datetime.now(timezone.utc)
    cutoff = now_utc - timedelta(minutes=LOOKBACK_MINUTES)
    brt_now = now_utc.astimezone(timezone(timedelta(hours=-3))).strftime("%d/%m/%Y %H:%M BRT")

    ota_ok, ota_msg = check_ota_health()
    report_lines = [
        f"## 🛡️ Sentinela 24/7 — Assistente OS ({brt_now})",
        f"- **Portal OTA:** {'✅' if ota_ok else '🔴'} {ota_msg}",
        f"- **Chaves detectadas:** Supabase={'✅' if SUPABASE_KEY else '❌'} | Master={'✅' if MASTER_CODE else '❌'} | Gemini={'✅' if GEMINI_KEY else '➖'} | TelegramBot={'✅' if TG_TOKEN else '❌'}",
    ]

    if not SUPABASE_KEY or not MASTER_CODE:
        report_lines.append("- ⚠️ Segredos `SUPABASE_PUBLISHABLE_KEY` / `MASTER_ACCESS_CODE` não configurados ainda no GitHub Actions.")
        output = "\n".join(report_lines)
        print(output)
        if SUMMARY_FILE:
            with open(SUMMARY_FILE, "a", encoding="utf-8") as fh:
                fh.write(output + "\n")
        return 0

    try:
        _, dash = http_json(
            f"{SUPABASE_URL}/rest/v1/rpc/get_fleet_dashboard",
            method="POST",
            headers={"apikey": SUPABASE_KEY, "Content-Type": "application/json"},
            body={"p_access_code": MASTER_CODE, "p_branch_filter": ""},
            timeout=25,
        )
    except Exception as exc:
        err_msg = f"🔴 Sentinela: falha ao consultar Supabase: {exc}"
        print(err_msg, file=sys.stderr)
        send_telegram(err_msg)
        return 1

    techs = dash.get("technicians") or []
    logs = dash.get("logs") or []

    criticals = []
    warns = []
    by_user = defaultdict(Counter)

    for row in logs:
        ts = parse_event_ts(str(row.get("event_ts") or row.get("created_at") or ""))
        if ts is not None and ts < cutoff:
            continue
        classified = classify_event(row)
        if not classified:
            continue
        sev, msg = classified
        badge = str(row.get("technician_badge") or "anon")
        line = f"[{badge}] {msg}"
        by_user[badge][sev] += 1
        if sev == "CRITICAL":
            criticals.append(line)
        else:
            warns.append(line)

    # Deduplicate while preserving counts
    crit_counts = Counter(criticals)
    warn_counts = Counter(warns)

    report_lines.append(f"- **Técnicos registrados:** {len(techs)} | **Janela analisada:** últimos {LOOKBACK_MINUTES} min")
    report_lines.append(f"- **Falhas Críticas:** {len(criticals)} | **Avisos/Voz:** {len(warns)}")

    if crit_counts:
        report_lines.append("\n### 🔴 Falhas Críticas Detectadas")
        for msg, cnt in crit_counts.most_common(12):
            report_lines.append(f"- ({cnt}x) `{msg}`")

    if warn_counts:
        report_lines.append("\n### 🟠 Avisos & Frases Não Reconhecidas")
        for msg, cnt in warn_counts.most_common(12):
            report_lines.append(f"- ({cnt}x) `{msg}`")

    ai_diag = ""
    if crit_counts or warn_counts or not ota_ok:
        ai_diag = ask_gemini_diagnosis("\n".join(report_lines))
        if ai_diag:
            report_lines.append("\n### 🧠 Diagnóstico Automático da IA")
            report_lines.append(ai_diag)

        # Send concise alert to Telegram if configured!
        if crit_counts or not ota_ok or IS_MANUAL_RUN:
            tg_lines = [
                f"🚨 SENTINELA ASSISTENTE OS ({brt_now})",
                f"OTA: {'OK' if ota_ok else 'FALHA'} — {ota_msg}",
                f"Críticos: {len(criticals)} | Avisos: {len(warns)}",
            ]
            for msg, cnt in crit_counts.most_common(5):
                tg_lines.append(f"• ({cnt}x) {msg[:120]}")
            if ai_diag:
                tg_lines.append("\n🧠 IA:\n" + ai_diag[:900])
            ok_tg, tg_info = send_telegram("\n".join(tg_lines))
            report_lines.append(f"- **Telegram:** {'✅ Enviado (' + tg_info + ')' if ok_tg else 'ℹ️ ' + tg_info}")
    else:
        report_lines.append("\n✅ **Tudo 100% saudável na janela atual — zero falhas críticas!**")
        if IS_MANUAL_RUN and TG_TOKEN:
            ok_tg, tg_info = send_telegram(
                f"✅ SENTINELA ASSISTENTE OS ({brt_now})\n"
                f"Conexão validada com sucesso!\n"
                f"OTA: {ota_msg}\n"
                f"Técnicos: {len(techs)} | Falhas críticas (últimos {LOOKBACK_MINUTES} min): 0"
            )
            report_lines.append(f"- **Telegram (teste manual):** {'✅ Enviado (' + tg_info + ')' if ok_tg else '⚠️ ' + tg_info}")

    output = "\n".join(report_lines)
    print(output)
    if SUMMARY_FILE:
        with open(SUMMARY_FILE, "a", encoding="utf-8") as fh:
            fh.write(output + "\n")
    return 0 if ota_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())

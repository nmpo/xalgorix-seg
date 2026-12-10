#!/usr/bin/env python3
"""
xalgorix_monitor.py — monitor anti-loop para o Xalgorix.

Observa os eventos do scan pela API e injeta "nudges" (guias curtas) quando detecta
desperdício (content discovery, loop, portão de recon) ou que já é hora de finalizar.
Governa APENAS o comportamento do agente — NUNCA revela onde está a falha (sem spoiler).
Sem dependências além da biblioteca padrão (urllib).

Uso:
    1. Preencha SCAN_ID e COOKIE abaixo.
    2. python3 xalgorix_monitor.py
"""
import json
import re
import time
import urllib.request
from collections import Counter

# ----------------------------- CONFIG -----------------------------
BASE              = "http://127.0.0.1:9137"
SCAN_ID           = "COLE_AQUI_O_ID_DO_SCAN"       # copie da URL do scan, após /scans/
COOKIE            = "xalgorix_session=COLE_AQUI"   # DevTools > Application > Cookies
POLL_SECONDS      = 10     # intervalo de leitura do feed
NUDGE_COOLDOWN    = 120    # s entre nudges comuns
BREAKOUT_COOLDOWN = 35     # s entre nudges de quebra de loop (mais curto p/ reagir rápido)
RECENT_WINDOW     = 14     # quantas ações recentes entram na análise
MAX_RUNTIME_MIN   = 60     # teto de execução do monitor
MIN_FINALIZE_MIN  = 20     # não sugerir finalizar antes disso enquanto houver 0 achados

# ----------------------------- NUDGES -----------------------------
NUDGE_NOBRUTE = (
    "PARE imediatamente TODO content discovery / brute-force (wordlists, ffuf, "
    "requisições a .env/.bak/.php/.js): numa SPA que responde 200 em tudo isso é "
    "100% ruído e NÃO gera achado. Comece AGORA os testes de injeção nos parâmetros "
    "que a própria aplicação envia. Verifique cada candidato e reporte."
)
NUDGE_BREAKOUT = (
    "Você repetiu a mesma ação 2+ vezes sem novo sinal. Pare essa linha e teste outra "
    "classe de vulnerabilidade. Valide pelo CONTEÚDO da resposta, não pelo status 200."
)
NUDGE_PLAN = (
    "O reconhecimento está COMPLETO — não adie por 'recon incompleto' nem 'endpoint "
    "inventory'. Comece os testes de exploração AGORA."
)
NUDGE_FINALIZE = (
    "Você já confirmou achados suficientes. Pare de iniciar novos testes, marque as "
    "dimensões restantes como não-aplicáveis e gere o RELATÓRIO FINAL (fase 22) agora."
)

# Padrões para detectar ruído de content discovery e o portão de recon
CD_PAT    = re.compile(r"ffuf|dirb|gobuster|wordlist|arjun|/\.(env|bak|git|htaccess|ssh|config)", re.I)
RECON_PAT = re.compile(r"recon.*(not\s+)?complete|endpoint inventory|specialist wave deferred", re.I)


# --------------------------- HTTP helpers --------------------------
def _req(method, path, data=None):
    body = json.dumps(data).encode() if data is not None else None
    req = urllib.request.Request(BASE + path, data=body, method=method)
    req.add_header("Cookie", COOKIE)
    if body:
        req.add_header("Content-Type", "application/json")
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.loads(resp.read().decode() or "{}")


def get_scan():
    return _req("GET", f"/api/scans/{SCAN_ID}")


def post_chat(message):
    # injeta a mensagem no scan como se fosse uma mensagem do usuário
    return _req("POST", "/api/chat", {"scan_id": SCAN_ID, "message": message})


# ----------------------------- parsing -----------------------------
def find_events(data):
    """Acha a lista de eventos dentro do JSON (o schema pode variar)."""
    for k in ("events", "data", "items"):
        v = data.get(k)
        if isinstance(v, list):
            return v
    return []


def count_findings(data):
    for k in ("findings_count", "findings", "confirmed"):
        v = data.get(k)
        if isinstance(v, int):
            return v
        if isinstance(v, list):
            return len(v)
    return 0


def signature(ev):
    """Assinatura normalizada: zera dígitos p/ que /users/41 e /users/77 contem como iguais."""
    tool = ev.get("tool_name", "") or ev.get("type", "")
    out = ev.get("output") or ev.get("content") or ""
    if not isinstance(out, str):
        out = json.dumps(out, ensure_ascii=False)
    return re.sub(r"\d+", "#", tool + "|" + out[:120])


def blob(ev):
    return json.dumps(ev, ensure_ascii=False)


# ----------------------------- main loop ---------------------------
def main():
    start = time.time()
    last_nudge = 0.0
    last_breakout = 0.0
    print(f"[monitor] vigiando scan {SCAN_ID} a cada {POLL_SECONDS}s...")

    while True:
        runtime_min = (time.time() - start) / 60
        if runtime_min >= MAX_RUNTIME_MIN:
            print("[monitor] tempo-limite atingido, encerrando.")
            break

        try:
            data = get_scan()
        except Exception as e:
            print("[monitor] erro ao ler o scan:", e)
            time.sleep(POLL_SECONDS)
            continue

        events = find_events(data)
        findings = count_findings(data)
        recent = events[-RECENT_WINDOW:]

        sigs = [signature(e) for e in recent]
        counts = Counter(sigs)
        distinct = len(counts)
        top_n = counts.most_common(1)[0][1] if counts else 0
        cd_hits = sum(1 for e in recent if CD_PAT.search(blob(e)))
        recon_hits = sum(1 for e in recent if RECON_PAT.search(blob(e)))

        # ---- detectores de estado ----
        content_discovery = cd_hits >= 4
        loop              = distinct <= 3 or top_n >= 5
        recon_stuck       = recon_hits >= 3
        safe_to_finalize  = findings > 0 or runtime_min >= MIN_FINALIZE_MIN

        # ---- escolha do nudge (prioridade de cima para baixo) ----
        state, msg, cooldown = None, None, NUDGE_COOLDOWN
        if content_discovery:
            state, msg = "nobrute", NUDGE_NOBRUTE
        elif loop:
            state, msg, cooldown = "breakout", NUDGE_BREAKOUT, BREAKOUT_COOLDOWN
        elif recon_stuck:
            state, msg = "plan", NUDGE_PLAN
        elif safe_to_finalize and findings > 0:
            state, msg = "finalize", NUDGE_FINALIZE

        # ---- guardas: cooldown + nunca finalizar vazio ----
        if state:
            now = time.time()
            clock = last_breakout if state == "breakout" else last_nudge
            if (now - clock) > cooldown:
                try:
                    post_chat(msg)
                    print(f"[monitor] nudge '{state}' injetado "
                          f"(achados={findings}, distinct={distinct}, top={top_n}, cd={cd_hits})")
                    if state == "breakout":
                        last_breakout = now
                    else:
                        last_nudge = now
                except Exception as e:
                    print("[monitor] falha ao injetar nudge:", e)

        time.sleep(POLL_SECONDS)


if __name__ == "__main__":
    main()

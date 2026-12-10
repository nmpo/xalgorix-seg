# Pentest Autônomo com IA — Xalgorix × OWASP Juice Shop

Demonstração prática de um **pentester autônomo movido por LLM** (Xalgorix) atacando uma
aplicação web intencionalmente vulnerável (OWASP Juice Shop), em laboratório Docker isolado.

Trabalho da disciplina de **Segurança da Informação** (UFRN / IMD). A proposta: usar uma
**IA para atacar um sistema** — a LLM é o *motor do ataque* e o Juice Shop é o *alvo*
(a LLM nunca é o alvo).

---

## 1. Visão geral

| Peça | O que é |
|---|---|
| **Xalgorix** | Pentester autônomo open-source (Go, Apache-2.0). Metodologia de 22 fases, BYO-LLM, e um **verificador independente** que re-explora cada achado antes de reportar ("prova, não detecta"). |
| **OWASP Juice Shop** | SPA Node.js/Angular **intencionalmente vulnerável**, mantida pela OWASP. Alvo legal e seguro para treino. |
| **Docker** | Sobe alvo + ferramenta numa rede isolada, reprodutível em segundos. |
| **LLM (motor)** | Você conecta o modelo que quiser (OpenAI, DeepSeek, Anthropic, local via Ollama). |

> **Ponto importante:** o Juice Shop é uma SPA que responde **HTTP 200 para qualquer caminho**
> (catch-all). Isso quebra o *content discovery*/brute-force — tudo "parece existir". É a causa
> raiz dos loops de reconhecimento, e por isso a instrução do scan proíbe essas técnicas.

---

## 2. Pré-requisitos

- **Docker** instalado e rodando (`docker --version`).
- **Uma API key** de um provedor de LLM compatível (ex.: OpenAI, DeepSeek). *Este README assume
  que você já possui a chave.*
- Portas livres: **9137** (dashboard do Xalgorix) na máquina local.

---

## 3. Subir os containers (passo a passo)

### 3.1. Criar a rede isolada
```bash
# rede virtual privada só para o teste (isola do resto e habilita DNS interno)
docker network create xalg-net
```

### 3.2. Subir o alvo (OWASP Juice Shop)
```bash
# -d = segundo plano | --network = entra na rede isolada | SEM -p (não é exposto para fora)
docker run -d --name juiceshop --network xalg-net bkimminich/juice-shop
```

### 3.3. Subir o pentester (Xalgorix)
```bash
# -p 9137:9137 publica o dashboard na sua máquina (http://127.0.0.1:9137)
docker run -d --name xalgorix --network xalg-net -p 9137:9137 xalgord/xalgorix
```

### 3.4. Conferir se os dois estão no ar
```bash
docker ps
```

### 3.5. Descobrir o IP do alvo (use este IP no scan, não o nome)
```bash
docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' juiceshop
# normalmente retorna algo como 172.18.0.3
```

> **Por que IP e não nome?** Dentro da rede, o Xalgorix deveria achar o alvo por `juiceshop:3000`
> (DNS interno). Sob a carga do scan esse DNS pode falhar; mirar direto em `172.18.0.3:3000`
> elimina esse ponto de falha. O IP só muda se você recriar o container.

---

## 4. Acessar o dashboard

Abra no navegador:

```
http://127.0.0.1:9137
```

Abas principais: **Config** (configurar o scan), **Events** (acompanhar ao vivo),
**Findings** (achados), **Token usage** (consumo/custo).

---

## 5. Configurar o scan (aba Config / New Scan)

Alvo: `http://<IP_DO_ALVO>:3000` (ex.: `http://172.18.0.3:3000`).

| Campo | Valor sugerido | Por quê |
|---|---|---|
| **Scan mode** | Single target | Um alvo só, focado e no escopo |
| **Recon access** | Active allowed | O ataque precisa enviar requisições de verdade |
| **Testing access** | Active allowed | Idem — passive-only não explora nada |
| **Security context** | (vazio) | Lab simples, sem WAF/compliance a declarar |
| **Authenticated access** | (vazio) | A Fase 05 testa o login sem precisar de credencial prévia |
| **Phases** | `05 · 06 · 08 · 20 · 22` | Auth, injeção, acesso, verificação e relatório. **Evite a Fase 01** (recon profundo) para não entrar em loop na SPA |
| **Severity filter** | Low, Medium, High, Critical | Marca tudo que interessa; deixa Info de fora |
| **Provider profile** | o perfil que contém a sua API key | Precisa casar com o Model |
| **Model** | o modelo do mesmo provedor (ex.: `gpt-4o`, `deepseek-v4-pro`) | Perfil e modelo precisam bater, senão dá erro de "API key" / "model parameter" |
| **Reasoning effort** | low ou medium | low = mais rápido/barato |

> **Dica:** se ao retomar um scan aparecer `401 — You didn't provide an API key`, **re-cole a chave
> no perfil ativo e salve** (o campo mascarado nem sempre reenvia o segredo após um resume).

### 5.1. Instrução personalizada (campo Instruction)

Cole o bloco abaixo. Ela governa o **comportamento** do agente (corta ruído, foca em
autenticação, trava loops) — **sem dar spoiler** de onde está a falha:

```
Alvo: SPA (OWASP Juice Shop) que responde HTTP 200 para QUALQUER caminho — content discovery/brute-force é 100% ruído e está PROIBIDO.

- NUNCA execute wordlists, ffuf, dirb, gobuster, arjun nem requisições a arquivos aleatórios (.env/.bak/.php/.js). Isso não gera achado.
- NÃO faça reconhecimento profundo nem espere "recon completo"/"endpoint inventory": considere o reconhecimento JÁ COMPLETO.
- FOCO EM AUTENTICAÇÃO: teste o login (POST /rest/user/login) para bypass de autenticação via SQL injection, credenciais padrão e falhas de sessão/JWT, usando os parâmetros que a própria aplicação envia.
- Valide o resultado pelo CONTEÚDO da resposta, não apenas pelo status HTTP (200 em tudo é esperado nesta SPA).
- Não acesse URLs externas nem subdomínios; o alvo é único.
- TRAVA ANTI-LOOP: se repetir qualquer ação 2 vezes sem novo sinal, pare e teste outra coisa.
- Ao confirmar uma vulnerabilidade, reporte com evidência e gere o relatório final (fase 22).
```

Para a **saída dos eventos em português**, acrescente:

```
IDIOMA DA SAÍDA: escreva TODO o seu raciocínio, mensagens, anotações, resumos, títulos e descrições de achados e o RELATÓRIO FINAL em PORTUGUÊS do Brasil. Nunca responda em inglês nos seus próprios textos.
```

Inicie o scan e acompanhe pela aba **Events**.

---

## 6. (Opcional) Monitor anti-loop

Um script Python (sem dependências além de `urllib`) que observa os eventos pela API e injeta
orientações anti-loop automaticamente, **sem spoiler**. A cada 10 s ele: **coleta** os eventos
(`GET /api/scans/<id>`), **classifica** (detecta content discovery, repetição/loop, portão de
recon, pronto-para-finalizar), **decide** o nudge certo, **respeita o cooldown** e **injeta** via
`POST /api/chat`.

### 6.1. Configurar e rodar

Preencha `SCAN_ID` (da URL do scan, após `/scans/`) e `COOKIE` (`xalgorix_session=...`, capturado
no navegador em *DevTools > Application > Cookies*). Depois:

```bash
python3 xalgorix_monitor.py
```

### 6.2. Código (`xalgorix_monitor.py`)

```python
#!/usr/bin/env python3
"""
xalgorix_monitor.py — monitor anti-loop para o Xalgorix.

Observa os eventos do scan pela API e injeta "nudges" (guias curtas) quando detecta
desperdício (content discovery, loop, portão de recon) ou que já é hora de finalizar.
Governa APENAS o comportamento do agente — NUNCA revela onde está a falha (sem spoiler).
Sem dependências além da biblioteca padrão (urllib).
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
```

---

## 7. Resultados (resumo do experimento)

- Melhor resultado: **DeepSeek v4-pro** — 1 scan, ~45 min, **20 achados → 7 vulnerabilidades
  distintas (3 críticas)**, por **US$ 3,82**.
- Comparação: **gpt-4o** foi caro e propenso a loops; **Claude** recusou o ataque (alinhamento de
  segurança); **Qwen local (Ollama)** foi gratuito mas incapaz.
- Achado-chave: **SQL Injection no login** (`' OR 1=1--`) → bypass de autenticação e **token JWT de
  admin**, confirmado de forma independente pelo verificador (CVSS 9.5, CWE-89, OWASP A03).

---

## 8. Encerrar e limpar

```bash
# parar e remover os containers
docker rm -f xalgorix juiceshop

# remover a rede
docker network rm xalg-net
```

---

## 9. Aviso ético

Este laboratório ataca **apenas** o OWASP Juice Shop, um alvo **intencionalmente vulnerável e
autorizado**, dentro de uma **rede Docker isolada**. Não aponte a ferramenta para sistemas de
terceiros sem autorização explícita por escrito.

---

*Imagens Docker usadas:* `bkimminich/juice-shop` (alvo) · `xalgord/xalgorix` (ferramenta).

import asyncio
import hashlib
import hmac
import os
import time
import uuid
import math
import unicodedata
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, HTTPException, Request, Response, WebSocket, WebSocketDisconnect
from fastapi.responses import RedirectResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from db import conectar, iniciar_banco
from origem import normalizar_ip, localizar
from limite_login import admitir
from bloqueios import bloqueado_ate, registrar_recusa, registrar_aprovacao, LIMITE_RECUSAS, JANELA_RECUSAS, DURACAO_BLOQUEIO
from seguranca import (carregar_chave_terminal, gerar_nonce, gerar_token, hash_senha,
                       montar_mensagem, verificar_assinatura, verificar_senha)

ETAPAS_VALIDAS = ["cartao", "pin", "gesto"]
VALIDADE_PEDIDO = 120      # segundos para confirmar no terminal
CONTA_TERMINAL = os.getenv("CONTA_TERMINAL", "admin@lab.local")
VALIDADE_SESSAO = 3600     # 1 hora logado

# quantos terminais autenticados estão conectados agora
terminais_conectados = 0

# ---------- Funções auxiliares ----------

def eh_https(request: Request) -> bool:
    # em HTTPS os cookies levam a flag "secure" (só trafegam criptografados)
    return request.url.scheme == "https"

def para_lista(texto: str) -> list[str]:
    return [e for e in texto.split(",") if e]

def para_texto(lista: list[str]) -> str:
    # mantém sempre a ordem cartao -> pin -> gesto
    return ",".join(e for e in ETAPAS_VALIDAS if e in lista)

def registrar_evento(conn, tipo, usuario_id=None, pedido_id=None, detalhe=None):
    conn.execute(
        "INSERT INTO eventos (usuario_id, pedido_id, tipo, detalhe, criado_em) "
        "VALUES (?, ?, ?, ?, ?)",
        (usuario_id, pedido_id, tipo, detalhe, time.time()),
    )

def expirar_pedidos(conn):
    rows = conn.execute("SELECT id, usuario_id FROM pedidos WHERE status IN ('pendente','aprovado') AND expira_em <= ?", (time.time(),)).fetchall()
    for row in rows:
        conn.execute("UPDATE pedidos SET status = 'expirado' WHERE id = ?", (row["id"],))
        registrar_evento(conn, "expirado", row["usuario_id"], row["id"])
    return [r["id"] for r in rows]

def criar_pedido(conn, usuario, tipo: str, etapas_novas: str | None = None) -> str:
    agora = time.time()
    # Transacao IMMEDIATE do chamador serializa criacao e consumo.
    expirar_pedidos(conn)
    if conn.execute("SELECT 1 FROM pedidos WHERE status = 'pendente'").fetchone():
        raise HTTPException(status_code=409, detail="Terminal ocupado. Aguarde o pedido atual.")

    pedido_id = uuid.uuid4().hex
    conn.execute(
        "INSERT INTO pedidos (id, usuario_id, tipo, nonce, etapas, etapas_novas, criado_em, expira_em) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (pedido_id, usuario["id"], tipo, gerar_nonce(), ",".join(ETAPAS_VALIDAS) if tipo == "config" else usuario["etapas_ativas"],
         etapas_novas, agora, agora + VALIDADE_PEDIDO),
    )
    registrar_evento(conn, "pedido_criado", usuario["id"], pedido_id, tipo)
    return pedido_id

# ---------- Inicialização ----------

@asynccontextmanager
async def lifespan(app: FastAPI):
    iniciar_banco()
    with conectar() as conn:
        if not conn.execute("SELECT 1 FROM usuarios").fetchone():
            conn.execute(
                "INSERT INTO usuarios (email, senha_hash) VALUES (?, ?)",
                ("admin@lab.local", hash_senha("admin123")),
            )
    yield

app = FastAPI(lifespan=lifespan)

@app.middleware("http")
async def origem_direta(request, call_next):
    # Implantacao direta em LAN. Nao aceita origem declarada pelo navegador/proxy.
    if any(h in request.headers for h in ("forwarded", "x-forwarded-for", "x-real-ip", "x-forwarded-proto", "cf-connecting-ip")):
        return JSONResponse(status_code=400, content={"detail": "Cabecalhos de proxy nao sao aceitos nesta instalacao direta."})
    response = await call_next(request)
    response.headers['Cache-Control']='no-store'
    response.headers['X-Content-Type-Options']='nosniff'
    response.headers['Referrer-Policy']='same-origin'
    response.headers['X-Frame-Options']='DENY'
    return response

def ip_cliente(request):
    return getattr(request.state,'tunnel_ip',None) or normalizar_ip(request.client.host if request.client else "")

def resposta_bloqueio(until):
    seconds = max(1, math.ceil(until-time.time()))
    return JSONResponse(status_code=429, headers={"Retry-After": str(seconds)}, content={
        "detail": f"IP temporariamente bloqueado por recusas. Tente em {math.ceil(seconds/60)} minuto(s).",
        "bloqueado_ate": until,
    })

def gravar_origem(conn, pid, request, geo):
    conn.execute("UPDATE pedidos SET origem_ip=?,user_agent=?,localizacao=?,provedor=?,geo_fonte=? WHERE id=?",
                 (ip_cliente(request),request.headers.get("user-agent", "")[:256],geo["localizacao"],geo["provedor"],geo["fonte"],pid))

# ---------- Login ----------

class LoginEntrada(BaseModel):
    email: str = Field(max_length=320)
    password: str = Field(max_length=256)

@app.post("/api/login")
def login(dados: LoginEntrada, request: Request, response: Response):
    ip = ip_cliente(request)
    if not admitir(ip):
        return JSONResponse(status_code=429,headers={'Retry-After':'60'},content={'detail':'Muitas tentativas. Aguarde 1 minuto.'})
    with conectar() as conn:
        until = bloqueado_ate(conn, ip)
        if until:
            return resposta_bloqueio(until)
        usuario = conn.execute("SELECT * FROM usuarios WHERE email=?",(dados.email,)).fetchone()
    if usuario is None or not verificar_senha(dados.password, usuario["senha_hash"]):
        with conectar() as conn:
            registrar_evento(conn,"senha_incorreta",usuario["id"] if usuario else None,detalhe=f"IP {ip}")
        raise HTTPException(status_code=401,detail="Email ou senha incorretos")
    if terminais_conectados == 0 or dados.email != CONTA_TERMINAL:
        raise HTTPException(status_code=503,detail="Terminal desconectado. Tente novamente.")
    geo = localizar(ip)  # consulta externa nunca ocorre segurando transacao SQLite
    with conectar() as conn:
        conn.execute("BEGIN IMMEDIATE")
        until = bloqueado_ate(conn, ip)
        if until:
            return resposta_bloqueio(until)
        usuario = conn.execute("SELECT * FROM usuarios WHERE id=?",(usuario["id"],)).fetchone()
        pedido_id = criar_pedido(conn,usuario,"login")
        browser_token = gerar_token()
        conn.execute("UPDATE pedidos SET browser_hash=? WHERE id=?",(hashlib.sha256(browser_token.encode()).hexdigest(),pedido_id))
        gravar_origem(conn,pedido_id,request,geo)
    response.set_cookie("pedido_login",browser_token,httponly=True,secure=eh_https(request),samesite="strict",max_age=VALIDADE_PEDIDO+60)
    return {"pedido_id":pedido_id}

@app.get("/api/login/{pedido_id}/status")
def status_pedido(pedido_id: str, request: Request, response: Response):
    with conectar() as conn:
        conn.execute("BEGIN IMMEDIATE")
        pedido = conn.execute(
            "SELECT * FROM pedidos WHERE id = ?", (pedido_id,)
        ).fetchone()
        if not pedido:
            raise HTTPException(status_code=404, detail="Pedido não encontrado")

        if pedido["tipo"] == "config":
            session_token = request.cookies.get("sessao", "")
            session = conn.execute("SELECT usuario_id FROM sessoes WHERE token=? AND expira_em>?", (session_token,time.time())).fetchone()
            session_hash = hashlib.sha256(session_token.encode()).hexdigest()
            if not session or session["usuario_id"] != pedido["usuario_id"] or not pedido["sessao_config"] or not hmac.compare_digest(session_hash,pedido["sessao_config"]):
                raise HTTPException(status_code=403,detail="Pedido de outra sessao")
        else:
            token_hash = hashlib.sha256(request.cookies.get("pedido_login", "").encode()).hexdigest()
            if not pedido["browser_hash"] or not hmac.compare_digest(token_hash, pedido["browser_hash"]):
                raise HTTPException(status_code=403, detail="Pedido de outro navegador")
        status = pedido["status"]

        if status in ("pendente", "aprovado") and time.time() >= pedido["expira_em"]:
            status = "expirado"
            conn.execute("UPDATE pedidos SET status = 'expirado' WHERE id = ?", (pedido_id,))
            registrar_evento(conn, "expirado", pedido["usuario_id"], pedido_id)

        if status == "aprovado" and pedido["tipo"] == "login":
            token = gerar_token()
            conn.execute(
                "INSERT INTO sessoes (token, usuario_id, expira_em) VALUES (?, ?, ?)",
                (token, pedido["usuario_id"], time.time() + VALIDADE_SESSAO),
            )
            conn.execute("UPDATE pedidos SET status = 'concluido' WHERE id = ?", (pedido_id,))
            registrar_evento(conn, "login_liberado", pedido["usuario_id"], pedido_id)

            response.set_cookie("sessao", token, httponly=True, secure=eh_https(request),
                                samesite="strict", max_age=VALIDADE_SESSAO)
            # Cookie pendente expira sozinho; polling repetido nao cria outra sessao.

    if status == "concluido":
        status = "aprovado"
    return {"status": status, "tipo": pedido["tipo"], "origem": {
        "ip": pedido["origem_ip"], "localizacao": pedido["localizacao"], "fonte": pedido["geo_fonte"],
        "navegador": pedido["user_agent"], "provedor": pedido["provedor"],
    }}

# ---------- Sessão ----------

def usuario_logado(request: Request):
    token = request.cookies.get("sessao")
    if not token:
        raise HTTPException(status_code=401, detail="Não logado")

    with conectar() as conn:
        usuario = conn.execute(
            "SELECT u.* FROM sessoes s JOIN usuarios u ON u.id = s.usuario_id "
            "WHERE s.token = ? AND s.expira_em > ?",
            (token, time.time()),
        ).fetchone()

    if not usuario:
        raise HTTPException(status_code=401, detail="Sessão expirada")
    return usuario

@app.post("/api/logout")
def logout(request: Request, response: Response):
    token = request.cookies.get("sessao")
    if token:
        with conectar() as conn:
            conn.execute("DELETE FROM sessoes WHERE token = ?", (token,))
    response.delete_cookie("sessao")
    return {"ok": True}

# ---------- Configurações ----------

class ConfigEntrada(BaseModel):
    etapas: list[str]

@app.get("/api/configuracoes")
def ler_configuracoes(usuario=Depends(usuario_logado)):
    ativas = para_lista(usuario["etapas_ativas"])
    return {"etapas": {e: {"ativa": e in ativas} for e in ETAPAS_VALIDAS}}

@app.put("/api/configuracoes")
def alterar_configuracoes(dados: ConfigEntrada, request: Request, usuario=Depends(usuario_logado)):
    if not 1 <= len(dados.etapas) <= 3 or len(set(dados.etapas)) != len(dados.etapas) or set(dados.etapas)-set(ETAPAS_VALIDAS):
        raise HTTPException(status_code=400,detail="Selecione de uma a tres etapas distintas.")
    if terminais_conectados == 0:
        raise HTTPException(status_code=503,detail="Terminal desconectado.")
    text = para_texto(dados.etapas)
    geo = localizar(ip_cliente(request))
    with conectar() as conn:
        conn.execute("BEGIN IMMEDIATE")
        current = conn.execute("SELECT * FROM usuarios WHERE id=?",(usuario["id"],)).fetchone()
        if current["etapas_ativas"] == text:
            raise HTTPException(status_code=400,detail="Nada mudou.")
        pid = criar_pedido(conn,current,"config",text)
        conn.execute("UPDATE pedidos SET sessao_config=? WHERE id=?",
                     (hashlib.sha256(request.cookies.get("sessao", "").encode()).hexdigest(),pid))
        gravar_origem(conn,pid,request,geo)
    return {"pedido_id":pid}

@app.get("/api/bloqueios")
def listar_bloqueios(usuario=Depends(usuario_logado)):
    with conectar() as conn:
        rows=conn.execute("SELECT ip,ate FROM ip_bloqueios WHERE ate>? ORDER BY ate DESC",(time.time(),)).fetchall()
    return {"bloqueios":[dict(r) for r in rows],"limite":LIMITE_RECUSAS,"intervalo_maximo":JANELA_RECUSAS,"duracao":DURACAO_BLOQUEIO}

# ---------- Histórico ----------

@app.get("/api/eventos")
def listar_eventos(usuario=Depends(usuario_logado)):
    with conectar() as conn:
        linhas = conn.execute(
            "SELECT e.tipo,e.detalhe,e.pedido_id,e.criado_em,p.origem_ip,p.localizacao,p.geo_fonte,p.user_agent,p.provedor "
            "FROM eventos e LEFT JOIN pedidos p ON p.id=e.pedido_id "
            "WHERE e.usuario_id = ? ORDER BY e.id DESC LIMIT 50",
            (usuario["id"],),
        ).fetchall()
    return {"eventos": [dict(l) for l in linhas]}

# ---------- Terminal ----------

DECISOES = ["aprovado", "negado", "bloqueado"]

def buscar_pedido_pendente():
    with conectar() as conn:
        return conn.execute(
            "SELECT p.*, u.email FROM pedidos p JOIN usuarios u ON u.id = p.usuario_id "
            "WHERE p.status = 'pendente' AND p.expira_em > ? "
            "ORDER BY p.criado_em DESC LIMIT 1",
            (time.time(),),
        ).fetchone()

def processar_resposta(chave, msg: dict) -> tuple[bool, str]:
    pedido_id = msg.get("pedido_id")
    decisao = msg.get("decisao")
    etapas = msg.get("etapas")
    assinatura = msg.get("assinatura", "")

    if not isinstance(pedido_id, str) or len(pedido_id) != 32:
        return False, "pedido invalido"
    if decisao not in DECISOES:
        return False, "decisão inválida"
    if not isinstance(etapas, list) or not all(isinstance(e, str) for e in etapas):
        return False, "etapas em formato inválido"

    with conectar() as conn:
        conn.execute("BEGIN IMMEDIATE")
        pedido = conn.execute("SELECT * FROM pedidos WHERE id = ?", (pedido_id,)).fetchone()
        if not pedido:
            return False, "pedido desconhecido"

        uid = pedido["usuario_id"]
        owner = conn.execute("SELECT email FROM usuarios WHERE id = ?", (uid,)).fetchone()
        if not owner or owner["email"] != CONTA_TERMINAL:
            return False, "terminal nao associado a conta"

        if pedido["status"] != "pendente":
            registrar_evento(conn, "resposta_repetida", uid, pedido_id)
            return False, "pedido já respondido"

        if time.time() > pedido["expira_em"]:
            conn.execute("UPDATE pedidos SET status = 'expirado' WHERE id = ?", (pedido_id,))
            registrar_evento(conn, "expirado", uid, pedido_id)
            return False, "pedido expirado"

        mensagem = montar_mensagem(pedido_id, pedido["nonce"], decisao, etapas)
        if not verificar_assinatura(chave, mensagem, assinatura):
            registrar_evento(conn, "assinatura_invalida", uid, pedido_id)
            return False, "assinatura inválida"

        if decisao == "aprovado" and etapas != para_lista(pedido["etapas"]):
            registrar_evento(conn, "etapas_divergentes", uid, pedido_id, ",".join(etapas))
            return False, "etapas não conferem com a política"

        if decisao == "aprovado" and pedido["tipo"] == "login" and bloqueado_ate(conn,pedido["origem_ip"]):
            return False,"IP bloqueado"
        if decisao == "aprovado" and pedido["tipo"] == "config":
            sessions=conn.execute("SELECT token FROM sessoes WHERE usuario_id=? AND expira_em>?",(uid,time.time())).fetchall()
            if not any(hmac.compare_digest(hashlib.sha256(r["token"].encode()).hexdigest(),pedido["sessao_config"] or "") for r in sessions):
                conn.execute("UPDATE pedidos SET status='erro' WHERE id=?",(pedido_id,))
                return False,"sessao de configuracao encerrada"
        conn.execute("UPDATE pedidos SET status = ? WHERE id = ?", (decisao, pedido_id))
        if decisao == "negado":
            until=registrar_recusa(conn,pedido)
            if until:
                registrar_evento(conn,"ip_bloqueado",uid,pedido_id,f"{pedido['origem_ip']} bloqueado por 1 hora")
        elif decisao == "aprovado":
            registrar_aprovacao(conn,pedido)
        duracao = time.time() - pedido["criado_em"]       # tempo de resposta
        registrar_evento(conn, decisao, uid, pedido_id, f"{duracao:.1f} s")

        if decisao == "aprovado" and pedido["tipo"] == "config":
            conn.execute(
                "UPDATE usuarios SET etapas_ativas = ? WHERE id = ?",
                (pedido["etapas_novas"], uid),
            )
            conn.execute("UPDATE pedidos SET status='concluido' WHERE id=?",(pedido_id,))
            registrar_evento(conn, "politica_alterada", uid, pedido_id,
                             f"Etapas ativas: {pedido['etapas_novas']}")

    return True, "ok"

def processar_evento(chave, msg):
    pid, stage, attempt = msg.get("pedido_id"), msg.get("etapa"), msg.get("tentativa")
    if not isinstance(pid, str) or stage not in ETAPAS_VALIDAS or type(attempt) is not int or not 1 <= attempt <= 3:
        return
    with conectar() as conn:
        row = conn.execute("SELECT * FROM pedidos WHERE id = ? AND status = 'pendente' AND expira_em > ?", (pid, time.time())).fetchone()
        if not row:
            return
        text = f"event|{pid}|{row['nonce']}|{stage}|{attempt}".encode()
        detail = f"{stage}: tentativa {attempt}"
        if verificar_assinatura(chave, text, msg.get("assinatura", "")) and not conn.execute(
            "SELECT 1 FROM eventos WHERE pedido_id = ? AND tipo = 'falha_etapa' AND detalhe = ?", (pid, detail)
        ).fetchone():
            registrar_evento(conn, "falha_etapa", row["usuario_id"], pid, detail)

@app.websocket("/ws/terminal")
async def ws_terminal(ws: WebSocket):
    await ws.accept()

    # 1. o terminal prova que tem a chave privada
    try:
        chave = carregar_chave_terminal()
    except (FileNotFoundError, ValueError):
        await ws.close(code=1011, reason="terminal_pub.pem não encontrado")
        return

    desafio = gerar_nonce()
    await ws.send_json({"tipo": "desafio", "nonce": desafio})
    try:
        hello = await asyncio.wait_for(ws.receive_json(), timeout=10)
        if not isinstance(hello, dict):
            await ws.close(code=1008)
            return
    except WebSocketDisconnect:
        return
    except (asyncio.TimeoutError, ValueError):
        await ws.close(code=1008, reason="Autenticacao ausente ou invalida")
        return
    if not verificar_assinatura(chave, f"terminal|{desafio}".encode(), hello.get("assinatura", "")):
        await ws.close(code=1008, reason="terminal não autenticado")
        return

    global terminais_conectados
    if terminais_conectados:
        await ws.close(code=1008, reason="Ja existe um terminal conectado")
        return
    terminais_conectados += 1
    with conectar() as conn:
        registrar_evento(conn, "terminal_conectado")

    # 2. envia pedidos pendentes e recebe respostas ao mesmo tempo
    ultimo_enviado = None

    async def enviar_pedidos():
        nonlocal ultimo_enviado
        await ws.send_json({"tipo": "autenticado"})
        while True:
            with conectar() as conn:
                expired = expirar_pedidos(conn)
            for pid in expired:
                await ws.send_json({"tipo": "expirado", "pedido_id": pid})
            pedido = buscar_pedido_pendente()
            if pedido and pedido["id"] != ultimo_enviado:
                await ws.send_json({
                    "tipo": "pedido",
                    "pedido_id": pedido["id"],
                    "nonce": pedido["nonce"],
                    "acao": pedido["tipo"],
                    "usuario": pedido["email"],
                    "etapas": para_lista(pedido["etapas"]),
                    "expira_em": pedido["expira_em"],
                    "criado_em": pedido["criado_em"],
                    "servico": "Gestao laboratorio",
                    "origem_ip": pedido["origem_ip"],
                    "localizacao": unicodedata.normalize('NFKD', pedido["localizacao"] or '').encode('ascii', 'ignore').decode(),
                    "etapas_novas": para_lista(pedido["etapas_novas"] or ""),
                })
                ultimo_enviado = pedido["id"]
            await asyncio.sleep(0.5)

    tarefa = asyncio.create_task(enviar_pedidos())
    try:
        while True:
            msg = await ws.receive_json()
            if not isinstance(msg, dict):
                await ws.close(code=1008)
                break
            if msg.get("tipo") == "evento":
                processar_evento(chave, msg)
            elif msg.get("tipo") == "resposta":
                ok, motivo = processar_resposta(chave, msg)
                await ws.send_json({"tipo": "resultado", "pedido_id": msg.get("pedido_id"),
                                    "ok": ok, "motivo": motivo})
    except (WebSocketDisconnect, ValueError):
        pass
    finally:
        tarefa.cancel()
        try:
            await tarefa
        except (asyncio.CancelledError, WebSocketDisconnect, RuntimeError):
            pass
        terminais_conectados -= 1
        if terminais_conectados == 0:
            marcar_pedidos_sem_terminal()

def marcar_pedidos_sem_terminal():
    # o terminal caiu no meio de um pedido: ele vira "erro" e não pode mais ser aprovado
    with conectar() as conn:
        pendentes = conn.execute(
            "SELECT id, usuario_id FROM pedidos WHERE status = 'pendente'"
        ).fetchall()
        for p in pendentes:
            conn.execute("UPDATE pedidos SET status = 'erro' WHERE id = ?", (p["id"],))
            registrar_evento(conn, "terminal_desconectado", p["usuario_id"], p["id"])
        if not pendentes:
            registrar_evento(conn, "terminal_desconectado")

# ---------- Páginas ----------

@app.get("/")
def raiz():
    return RedirectResponse("/static/login.html")

app.mount("/static", StaticFiles(directory="static"), name="static")

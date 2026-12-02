import base64
import hashlib
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient

SERVER = Path(__file__).resolve().parents[1] / "servidor"
sys.path.insert(0, str(SERVER))
# StaticFiles do projeto original usa o diretorio servidor como cwd.
import os
os.chdir(SERVER)
import db
import main
import seguranca

@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "ARQUIVO", str(tmp_path / "test.db"))
    monkeypatch.setattr(main, "terminais_conectados", 1)
    key = ec.generate_private_key(ec.SECP256R1())
    monkeypatch.setattr(main, "carregar_chave_terminal", lambda: key.public_key())
    with TestClient(main.app, base_url="https://testserver") as client:
        yield client, key

def create(client):
    r = client.post("/api/login", json={"email":"admin@lab.local", "password":"admin123"})
    assert r.status_code == 200, r.text
    with db.conectar() as conn:
        return dict(conn.execute("SELECT * FROM pedidos WHERE id=?", (r.json()["pedido_id"],)).fetchone())

def sign(key, message):
    return base64.b64encode(key.sign(message, ec.ECDSA(hashes.SHA256()))).decode()

def reply(key, p, decision="aprovado", stages=None):
    stages = main.ETAPAS_VALIDAS if stages is None else stages
    return dict(tipo="resposta", pedido_id=p["id"], decisao=decision, etapas=stages,
                assinatura=sign(key, seguranca.montar_mensagem(p["id"], p["nonce"], decision, stages)))

def test_approval_session_binding_replay_and_policy(env):
    client, key = env
    p = create(client)
    assert p["etapas"] == "cartao,pin,gesto"
    assert client.cookies["pedido_login"] != p["id"]
    assert hashlib.sha256(client.cookies["pedido_login"].encode()).hexdigest() == p["browser_hash"]
    assert main.processar_resposta(key.public_key(), reply(key,p))[0]
    assert not main.processar_resposta(key.public_key(), reply(key,p))[0]

def test_browser_cannot_claim_with_request_id(env):
    client,key=env
    p=create(client)
    assert main.processar_resposta(key.public_key(),reply(key,p))[0]
    token=client.cookies["pedido_login"]
    client.cookies.clear()
    client.cookies.set("pedido_login",p["id"])
    assert client.get(f"/api/login/{p['id']}/status").status_code==403
    client.cookies.clear(); client.cookies.set("pedido_login",token)
    assert client.get(f"/api/login/{p['id']}/status").json()["status"]=="aprovado"
    assert client.get("/api/configuracoes").status_code==200
    assert client.put("/api/configuracoes",json={"etapas":["cartao"]}).status_code==200
    assert client.get(f"/api/login/{p['id']}/status").status_code==200
    with db.conectar() as conn:
        assert conn.execute("SELECT COUNT(*) FROM sessoes").fetchone()[0]==1
    assert not main.processar_resposta(key.public_key(),reply(key,p))[0]

@pytest.mark.parametrize("attack",["altered","nonce","order","missing","foreign_key","bad_base64","null"])
def test_reject_invalid(env,attack):
    client,key=env; p=create(client); message=reply(key,p)
    if attack=="altered": message["decisao"]="negado"
    if attack=="nonce": message=reply(key,dict(p,nonce="0"*32))
    if attack=="order": message=reply(key,p,stages=["pin","cartao","gesto"])
    if attack=="missing": message=reply(key,p,stages=["cartao","pin"])
    if attack=="foreign_key": message=reply(ec.generate_private_key(ec.SECP256R1()),p)
    if attack=="bad_base64": message["assinatura"]="!!!"
    if attack=="null": message["assinatura"]=None
    assert not main.processar_resposta(key.public_key(),message)[0]
    assert client.get(f"/api/login/{p['id']}/status").json()["status"]=="pendente"

def test_expiry_and_offline(env):
    client,key=env; p=create(client)
    with db.conectar() as conn: conn.execute("UPDATE pedidos SET expira_em=?",(time.time()-1,))
    assert not main.processar_resposta(key.public_key(),reply(key,p))[0]
    assert client.get(f"/api/login/{p['id']}/status").json()["status"]=="expirado"
    p=create(client); main.marcar_pedidos_sem_terminal()
    assert not main.processar_resposta(key.public_key(),reply(key,p))[0]
    assert client.get(f"/api/login/{p['id']}/status").json()["status"]=="erro"

def test_single_active_and_atomic_reply(env):
    client,key=env; p=create(client)
    r=client.post("/api/login",json={"email":"admin@lab.local","password":"admin123"})
    assert r.status_code==409
    message=reply(key,p)
    with ThreadPoolExecutor(2) as executor:
        results=list(executor.map(lambda _: main.processar_resposta(key.public_key(),message)[0],range(2)))
    assert sorted(results)==[False,True]

@pytest.mark.parametrize("decision",["negado","bloqueado"])
def test_negative_decision(env,decision):
    client,key=env; p=create(client)
    assert main.processar_resposta(key.public_key(),reply(key,p,decision,["cartao"]))[0]
    assert client.get(f"/api/login/{p['id']}/status").json()["status"]==decision
    assert client.get("/api/configuracoes").status_code==401

def test_event_signature_and_duplicate(env):
    client,key=env; p=create(client)
    msg=dict(pedido_id=p["id"],etapa="pin",tentativa=1)
    msg["assinatura"]=sign(key,f"event|{p['id']}|{p['nonce']}|pin|1".encode())
    main.processar_evento(key.public_key(),msg); main.processar_evento(key.public_key(),msg)
    msg["etapa"]="gesto"; main.processar_evento(key.public_key(),msg)
    with db.conectar() as conn:
        assert conn.execute("SELECT COUNT(*) FROM eventos WHERE tipo='falha_etapa'").fetchone()[0]==1

def test_websocket_end_to_end(env,monkeypatch):
    client,key=env
    monkeypatch.setattr(main,"terminais_conectados",0)
    with client.websocket_connect("/ws/terminal") as ws:
        challenge=ws.receive_json()
        ws.send_json({"tipo":"hello","assinatura":sign(key,f"terminal|{challenge['nonce']}".encode())})
        assert ws.receive_json()["tipo"]=="autenticado"
        p=create(client)
        packet=ws.receive_json()
        assert packet["pedido_id"]==p["id"] and packet["etapas"]==main.ETAPAS_VALIDAS
        assert packet["usuario"]=="admin@lab.local" and packet["criado_em"]>0
        ws.send_json(reply(key,p))
        assert ws.receive_json()["ok"] is True
        assert client.get(f"/api/login/{p['id']}/status").json()["status"]=="aprovado"

def test_wrong_terminal_account(env):
    client,key=env; p=create(client)
    with db.conectar() as conn: conn.execute("UPDATE usuarios SET email='outro@lab.local'")
    assert not main.processar_resposta(key.public_key(),reply(key,p))[0]

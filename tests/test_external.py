from test_server import env, main, db
from acesso_externo import EntradaTunnel
from fastapi.testclient import TestClient
import limite_login
from types import SimpleNamespace

HEADERS={'host':'demo.trycloudflare.com','cf-connecting-ip':'8.8.8.8','x-forwarded-proto':'https','origin':'https://demo.trycloudflare.com'}

class Peer:
    def __init__(self,app,ip='127.0.0.1'): self.app=app; self.ip=ip
    async def __call__(self,scope,receive,send):
        scope=dict(scope,client=(self.ip,1234))
        await self.app(scope,receive,send)

def test_tunnel_origin_isolation(env,monkeypatch):
    client,key=env
    seen=[]
    monkeypatch.setattr(main,'localizar',lambda ip: (seen.append(ip) or dict(localizacao='teste',provedor='',fonte='teste')))
    proxy=TestClient(Peer(EntradaTunnel(main.app)),base_url='https://demo.trycloudflare.com')
    headers=dict(HEADERS,**{'x-forwarded-for':'6.6.6.6','x-real-ip':'6.6.6.6'})
    r=proxy.post('/api/login',headers=headers,json={'email':'admin@lab.local','password':'admin123'})
    assert r.status_code==200,r.text
    assert seen==['8.8.8.8']
    assert 'Secure' in r.headers['set-cookie']
    with db.conectar() as conn:
        assert conn.execute('SELECT origem_ip FROM pedidos').fetchone()[0]=='8.8.8.8'
    assert client.get('/',headers={'cf-connecting-ip':'8.8.8.8'}).status_code==400
    assert proxy.get('/openapi.json',headers=HEADERS).status_code==404
    assert proxy.get('/ws/terminal',headers=HEADERS).status_code==404
    missing=dict(HEADERS); missing.pop('cf-connecting-ip')
    assert proxy.get('/',headers=missing).status_code==400
    missing=dict(HEADERS); missing.pop('origin')
    assert proxy.post('/api/login',headers=missing,json={}).status_code==403
    bad=TestClient(Peer(EntradaTunnel(main.app),'192.168.0.8'))
    assert bad.get('/',headers=HEADERS).status_code==400

def test_rate_limit_before_password_and_expiry(env,monkeypatch):
    client,key=env; calls=[]
    monkeypatch.setattr(main,'verificar_senha',lambda *args:(calls.append(1) or False))
    for _ in range(10):
        assert client.post('/api/login',json={'email':'admin@lab.local','password':'wrong'}).status_code==401
    assert client.post('/api/login',json={'email':'admin@lab.local','password':'wrong'}).status_code==429
    assert len(calls)==10
    with db.conectar() as conn: conn.execute('UPDATE limite_login SET instante=instante-61')
    assert client.post('/api/login',json={'email':'admin@lab.local','password':'wrong'}).status_code==401

def test_global_admission_bound(env):
    for i in range(60): assert limite_login.admitir('192.168.1.'+str(i))
    assert not limite_login.admitir('192.168.2.1')

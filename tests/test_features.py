import itertools
import time
from types import SimpleNamespace

import pytest
from test_server import env, create, reply, db, main
import bloqueios
import origem

COMBINATIONS = [list(c) for n in (1, 2, 3) for c in itertools.combinations(main.ETAPAS_VALIDAS, n)]

def authenticated(client, key):
    p = create(client)
    assert main.processar_resposta(key.public_key(), reply(key, p))[0]
    assert client.get(f"/api/login/{p['id']}/status").status_code == 200

def config_request(client, stages):
    r = client.put('/api/configuracoes', json={'etapas': stages})
    assert r.status_code == 200, r.text
    with db.conectar() as conn:
        return dict(conn.execute('SELECT * FROM pedidos WHERE id=?', (r.json()['pedido_id'],)).fetchone())

@pytest.mark.parametrize('stages', COMBINATIONS)
def test_all_combinations_and_signed_policy(env, stages):
    client, key = env
    authenticated(client, key)
    # Start from a different policy, including testing a return to all three.
    with db.conectar() as conn:
        conn.execute("UPDATE usuarios SET etapas_ativas=?", ('pin' if len(stages)==3 else 'cartao,pin,gesto',))
    p = config_request(client, stages)
    assert p['etapas'] == 'cartao,pin,gesto'
    assert not main.processar_resposta(key.public_key(), reply(key, p, stages=['pin']))[0]
    assert main.processar_resposta(key.public_key(), reply(key, p))[0]
    assert not main.processar_resposta(key.public_key(), reply(key, p))[0]
    assert client.get(f"/api/login/{p['id']}/status").json()['status'] == 'aprovado'
    db.iniciar_banco()
    p = create(client)
    assert p['etapas'] == ','.join(stages)
    assert not main.processar_resposta(key.public_key(), reply(key, p, stages=[]))[0]
    assert main.processar_resposta(key.public_key(), reply(key, p, stages=stages))[0]

@pytest.mark.parametrize('stages', [[], ['pin','pin'], ['invalid'], ['pin','cartao','gesto','pin']])
def test_invalid_policy(env, stages):
    client,key=env; authenticated(client,key)
    assert client.put('/api/configuracoes',json={'etapas':stages}).status_code==400

@pytest.mark.parametrize('mode', ['deny','logout','expired','other_session'])
def test_configuration_requires_live_original_session(env,mode):
    client,key=env; authenticated(client,key)
    p=config_request(client,['gesto'])
    if mode=='deny':
        assert main.processar_resposta(key.public_key(),reply(key,p,'negado',[]))[0]
    elif mode=='expired':
        with db.conectar() as conn: conn.execute('UPDATE pedidos SET expira_em=? WHERE id=?',(time.time()-1,p['id']))
        assert not main.processar_resposta(key.public_key(),reply(key,p))[0]
    else:
        client.post('/api/logout')
        if mode=='other_session':
            with db.conectar() as conn: conn.execute('INSERT INTO sessoes VALUES (?,?,?)',('other',1,time.time()+300))
            client.cookies.set('sessao','other')
        assert client.get(f"/api/login/{p['id']}/status").status_code==403
        assert not main.processar_resposta(key.public_key(),reply(key,p))[0]
    with db.conectar() as conn:
        assert conn.execute('SELECT etapas_ativas FROM usuarios').fetchone()[0]=='cartao,pin,gesto'
        assert conn.execute('SELECT COUNT(*) FROM ip_recusas').fetchone()[0]==0

def test_origin_spoof_and_private_location(env,monkeypatch):
    client,key=env
    monkeypatch.setattr(main,'ip_cliente',lambda request:'192.168.0.7')
    monkeypatch.setattr(origem,'consultar_publico',lambda ip:pytest.fail('Private IP must not be sent externally'))
    for header in ['Forwarded','X-Forwarded-For','X-Real-IP','X-Forwarded-Proto']:
        assert client.post('/api/login',headers={header:'1.1.1.1'},json={'email':'admin@lab.local','password':'admin123'}).status_code==400
    client.headers['user-agent']='a'*300
    p=create(client)
    assert p['origem_ip']=='192.168.0.7' and len(p['user_agent'])==256
    assert p['geo_fonte']=='rede local'
    assert client.get(f"/api/login/{p['id']}/status").json()['origem']['ip']=='192.168.0.7'

def test_geo_cache_failure_and_normalization(monkeypatch):
    origem._cache.clear()
    assert origem.normalizar_ip('::ffff:192.168.0.7')=='192.168.0.7'
    assert origem.normalizar_ip('not an ip')=='desconhecido'
    calls=[]
    def lookup(ip):
        calls.append(ip)
        return dict(localizacao='Cidade estimada',provedor='ISP',fonte='teste')
    monkeypatch.setenv('GEOIP_ENABLED','1')
    monkeypatch.setattr(origem,'consultar_publico',lookup)
    assert origem.localizar('8.8.8.8')['provedor']=='ISP'
    origem.localizar('8.8.8.8'); assert len(calls)==1
    monkeypatch.setattr(origem,'consultar_publico',lambda ip:(_ for _ in ()).throw(OSError()))
    assert origem.localizar('1.1.1.1')['fonte']=='indisponivel'
    monkeypatch.setenv('GEOIP_ENABLED','0')
    assert origem.localizar('8.8.8.8')['fonte']=='desativada'

def test_five_denials_max_gap_block_persists_and_expires(env,monkeypatch):
    client,key=env
    monkeypatch.setattr(main,'ip_cliente',lambda request:'192.168.0.7')
    now=[time.time()]
    monkeypatch.setattr(bloqueios,'time',SimpleNamespace(time=lambda:now[0]))
    for i in range(5):
        p=create(client)
        msg=reply(key,p,'negado',[])
        assert main.processar_resposta(key.public_key(),msg)[0]
        assert not main.processar_resposta(key.public_key(),msg)[0]
        if i<4: now[0]+=300
    # Total span is 20 minutes: this is a consecutive-gap rule, not a 5-minute window.
    with db.conectar() as conn:
        until=bloqueios.bloqueado_ate(conn,'192.168.0.7')
        assert until==now[0]+3600
        assert conn.execute('SELECT quantidade FROM ip_sequencias').fetchone()[0]==5
        assert conn.execute('SELECT COUNT(*) FROM ip_recusas').fetchone()[0]==5
    db.iniciar_banco()
    r=client.post('/api/login',json={'email':'admin@lab.local','password':'admin123'})
    assert r.status_code==429 and int(r.headers['retry-after'])>0
    monkeypatch.setattr(main,'ip_cliente',lambda request:'192.168.0.8')
    p=create(client); assert main.processar_resposta(key.public_key(),reply(key,p,'negado',[]))[0]
    monkeypatch.setattr(main,'ip_cliente',lambda request:'192.168.0.7')
    now[0]=until
    p=create(client); assert main.processar_resposta(key.public_key(),reply(key,p,'negado',[]))[0]
    with db.conectar() as conn:
        assert conn.execute("SELECT quantidade FROM ip_sequencias WHERE ip='192.168.0.7'").fetchone()[0]==1

def test_gap_and_approval_reset_only_valid_denials_count(env,monkeypatch):
    client,key=env
    monkeypatch.setattr(main,'ip_cliente',lambda request:'192.168.0.7')
    now=[time.time()]
    monkeypatch.setattr(bloqueios,'time',SimpleNamespace(time=lambda:now[0]))
    for _ in range(2):
        p=create(client); assert main.processar_resposta(key.public_key(),reply(key,p,'negado',[]))[0]
    now[0]+=301
    p=create(client); assert main.processar_resposta(key.public_key(),reply(key,p,'negado',[]))[0]
    with db.conectar() as conn: assert conn.execute('SELECT quantidade FROM ip_sequencias').fetchone()[0]==1
    p=create(client)
    bad=reply(key,p,'negado',[]); bad['assinatura']='invalid'
    assert not main.processar_resposta(key.public_key(),bad)[0]
    assert main.processar_resposta(key.public_key(),reply(key,p,'bloqueado',[]))[0]
    with db.conectar() as conn: assert conn.execute('SELECT quantidade FROM ip_sequencias').fetchone()[0]==1
    p=create(client); assert main.processar_resposta(key.public_key(),reply(key,p))[0]
    with db.conectar() as conn: assert conn.execute('SELECT COUNT(*) FROM ip_sequencias').fetchone()[0]==0

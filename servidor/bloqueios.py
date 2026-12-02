import time

LIMITE_RECUSAS = 5
JANELA_RECUSAS = 5 * 60  # intervalo maximo entre duas recusas consecutivas
DURACAO_BLOQUEIO = 60 * 60

def bloqueado_ate(conn, ip):
    row = conn.execute("SELECT ate FROM ip_bloqueios WHERE ip = ? AND ate > ?", (ip,time.time())).fetchone()
    return row["ate"] if row else None

def registrar_recusa(conn, pedido):
    ip = pedido["origem_ip"]
    if not ip or ip == "desconhecido" or pedido["tipo"] != "login":
        return None
    now = time.time()
    inserted = conn.execute("INSERT OR IGNORE INTO ip_recusas (pedido_id,ip,criado_em) VALUES (?,?,?)", (pedido["id"],ip,now))
    if inserted.rowcount != 1:
        return None
    prior = conn.execute("SELECT quantidade,ultima_recusa FROM ip_sequencias WHERE ip=?",(ip,)).fetchone()
    count = prior["quantidade"]+1 if prior and now-prior["ultima_recusa"] <= JANELA_RECUSAS else 1
    conn.execute("INSERT INTO ip_sequencias(ip,quantidade,ultima_recusa) VALUES(?,?,?) ON CONFLICT(ip) DO UPDATE SET quantidade=excluded.quantidade,ultima_recusa=excluded.ultima_recusa",(ip,count,now))
    if count >= LIMITE_RECUSAS:
        until = now + DURACAO_BLOQUEIO
        conn.execute("INSERT INTO ip_bloqueios(ip,ate) VALUES(?,?) ON CONFLICT(ip) DO UPDATE SET ate=excluded.ate",(ip,until))
        return until
    return None

def registrar_aprovacao(conn, pedido):
    if pedido["tipo"] == "login" and pedido["origem_ip"]:
        conn.execute("DELETE FROM ip_sequencias WHERE ip=?",(pedido["origem_ip"],))

import sqlite3
from contextlib import contextmanager

ARQUIVO = "autenticador.db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS usuarios (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT NOT NULL UNIQUE,
    senha_hash TEXT NOT NULL,
    etapas_ativas TEXT NOT NULL DEFAULT 'cartao,pin,gesto'
);

CREATE TABLE IF NOT EXISTS pedidos (
    id            TEXT PRIMARY KEY,
    usuario_id    INTEGER NOT NULL REFERENCES usuarios(id),
    tipo          TEXT NOT NULL,          -- 'login' ou 'config'
    nonce         TEXT NOT NULL,
    etapas        TEXT NOT NULL,          -- cópia da política na hora do pedido
    etapas_novas  TEXT,                   -- só para tipo 'config'
    status        TEXT NOT NULL DEFAULT 'pendente',
    criado_em     REAL NOT NULL,
    expira_em     REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS sessoes (
    token       TEXT PRIMARY KEY,
    usuario_id  INTEGER NOT NULL REFERENCES usuarios(id),
    expira_em   REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS eventos (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    usuario_id  INTEGER,
    pedido_id   TEXT,
    tipo        TEXT NOT NULL,
    detalhe     TEXT,
    criado_em   REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS ip_recusas (
    pedido_id TEXT PRIMARY KEY REFERENCES pedidos(id),
    ip TEXT NOT NULL,
    criado_em REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS recusas_por_ip ON ip_recusas(ip,criado_em);
CREATE TABLE IF NOT EXISTS ip_bloqueios (ip TEXT PRIMARY KEY, ate REAL NOT NULL);
CREATE TABLE IF NOT EXISTS ip_sequencias (ip TEXT PRIMARY KEY, quantidade INTEGER NOT NULL, ultima_recusa REAL NOT NULL);
"""

@contextmanager
def conectar():
    conn = sqlite3.connect(ARQUIVO)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

def iniciar_banco():
    with conectar() as conn:
        conn.executescript(SCHEMA)
        columns = {r[1] for r in conn.execute("PRAGMA table_info(pedidos)")}
        if "browser_hash" not in columns:
            conn.execute("ALTER TABLE pedidos ADD COLUMN browser_hash TEXT")
        for name, definition in {
            'origem_ip': 'TEXT', 'user_agent': 'TEXT', 'localizacao': 'TEXT',
            'provedor': 'TEXT', 'geo_fonte': 'TEXT', 'sessao_config': 'TEXT'
        }.items():
            if name not in columns:
                conn.execute(f"ALTER TABLE pedidos ADD COLUMN {name} {definition}")
        # Preserva a selecao do usuario entre reinicios.
        # Pedidos de uma execucao anterior nunca sobrevivem ao reinicio do servidor.
        conn.execute("UPDATE pedidos SET status = 'erro' WHERE status IN ('pendente','aprovado')")

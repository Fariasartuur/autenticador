"""Limite de admissao antes de verificar senha: por IP e global, persistido."""
import time
from db import conectar

def admitir(ip):
    now=time.time()
    with conectar() as conn:
        conn.execute('BEGIN IMMEDIATE')
        conn.execute('CREATE TABLE IF NOT EXISTS limite_login (ip TEXT NOT NULL, instante REAL NOT NULL)')
        conn.execute('DELETE FROM limite_login WHERE instante<=?',(now-60,))
        total,own=conn.execute('SELECT COUNT(*),COALESCE(SUM(ip=?),0) FROM limite_login',(ip,)).fetchone()
        if own>=10 or total>=60:
            return False
        conn.execute('INSERT INTO limite_login VALUES (?,?)',(ip,now))
    return True

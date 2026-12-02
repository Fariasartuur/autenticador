"""Executa servidor real em loopback, HTTPS e WSS com certificado validado."""
import base64
import datetime
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import sys
import time
import ipaddress

import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from websockets.sync.client import connect
import json

def test_real_https_wss(tmp_path):
    server=Path(__file__).resolve().parents[1]/"servidor"
    shutil.copytree(server/"static",tmp_path/"static")
    tlskey=ec.generate_private_key(ec.SECP256R1())
    devicekey=ec.generate_private_key(ec.SECP256R1())
    subject=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"test-local")])
    now=datetime.datetime.now(datetime.timezone.utc)
    cert=(x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
          .public_key(tlskey.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(now-datetime.timedelta(minutes=1)).not_valid_after(now+datetime.timedelta(days=1))
          .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),critical=False)
          .add_extension(x509.BasicConstraints(ca=True,path_length=None),critical=True)
          .sign(tlskey,hashes.SHA256()))
    (tmp_path/"cert.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (tmp_path/"key.pem").write_bytes(tlskey.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
    (tmp_path/"terminal_pub.pem").write_bytes(devicekey.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo))
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0)); port=sock.getsockname()[1]
    env=dict(os.environ,PYTHONPATH=str(server))
    args=[sys.executable,"-m","uvicorn","main:app","--host","127.0.0.1","--port",str(port),
          "--ssl-keyfile","key.pem","--ssl-certfile","cert.pem","--ws-max-size","4096","--no-proxy-headers"]
    with (tmp_path/"uvicorn.log").open("w") as log:
        proc=subprocess.Popen(args,cwd=tmp_path,env=env,stdout=log,stderr=log,
                              creationflags=subprocess.CREATE_NO_WINDOW if os.name=="nt" else 0)
        try:
            context=ssl.create_default_context(cafile=str(tmp_path/"cert.pem"))
            with httpx.Client(base_url=f"https://127.0.0.1:{port}",verify=context,trust_env=False,timeout=10) as browser:
                for _ in range(100):
                    try:
                        browser.get("/"); break
                    except httpx.TransportError:
                        assert proc.poll() is None, (tmp_path/"uvicorn.log").read_text()
                        time.sleep(0.1)
                else: raise AssertionError("Servidor nao iniciou")
                def signature(message):
                    return base64.b64encode(devicekey.sign(message.encode(),ec.ECDSA(hashes.SHA256()))).decode()
                with connect(f"wss://127.0.0.1:{port}/ws/terminal",ssl=context,open_timeout=10) as ws:
                    challenge=json.loads(ws.recv(timeout=10))
                    ws.send(json.dumps({"tipo":"hello","assinatura":signature("terminal|"+challenge["nonce"])}))
                    assert json.loads(ws.recv(timeout=10))["tipo"]=="autenticado"
                    r=browser.post("/api/login",json={"email":"admin@lab.local","password":"admin123"})
                    assert r.status_code==200
                    assert "Secure" in r.headers["set-cookie"] and "HttpOnly" in r.headers["set-cookie"]
                    request=json.loads(ws.recv(timeout=10))
                    assert request['origem_ip']=='127.0.0.1'
                    assert request['localizacao']=='Rede local / IP nao publico'
                    message=f"{request['pedido_id']}|{request['nonce']}|aprovado|cartao,pin,gesto"
                    ws.send(json.dumps(dict(tipo="resposta",pedido_id=request["pedido_id"],decisao="aprovado",
                                           etapas=["cartao","pin","gesto"],assinatura=signature(message))))
                    assert json.loads(ws.recv(timeout=10))["ok"] is True
                    assert browser.get(f"/api/login/{request['pedido_id']}/status").json()["status"]=="aprovado"
                    assert browser.get("/api/eventos").status_code==200
        finally:
            proc.terminate()
            try: proc.wait(timeout=5)
            except subprocess.TimeoutExpired: proc.kill(); proc.wait(timeout=5)

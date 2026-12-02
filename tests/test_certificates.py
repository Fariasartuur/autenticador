import sys
from pathlib import Path
from cryptography import x509

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'servidor'))
import gerar_certificado

def test_ip_san_for_browser_and_mbedtls2(monkeypatch):
    monkeypatch.setattr(gerar_certificado, 'ip_da_rede', lambda: '192.168.0.4')
    names=gerar_certificado.montar_nomes(['192.168.0.4'])
    assert {str(n.value) for n in names if isinstance(n,x509.IPAddress)} == {'127.0.0.1','192.168.0.4'}
    assert {n.value for n in names if isinstance(n,x509.DNSName)} == {'localhost','127.0.0.1','192.168.0.4'}

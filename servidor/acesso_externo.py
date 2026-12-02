"""Entrada exclusiva do cloudflared, vinculada SOMENTE a 127.0.0.1:8001."""
import asyncio
from urllib.parse import urlsplit
from starlette.responses import JSONResponse
from origem import normalizar_ip

class EntradaTunnel:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope['type'] != 'http':
            if scope['type'] == 'websocket':
                await send({'type':'websocket.close','code':1008})
            return
        headers = {}
        for key,value in scope['headers']:
            headers.setdefault(key.decode().lower(), []).append(value.decode('latin1'))
        ips=headers.get('cf-connecting-ip',[])
        host=headers.get('host',[''])[0]
        hostname=urlsplit('https://'+host).hostname or ''
        peer=scope.get('client') or ('',0)
        valid=(peer[0] in ('127.0.0.1','::1') and len(ips)==1
               and normalizar_ip(ips[0])!='desconhecido'
               and hostname.endswith('.trycloudflare.com')
               and headers.get('x-forwarded-proto')==['https'])
        if not valid:
            return await JSONResponse({'detail':'Origem do tunel invalida'},status_code=400)(scope,receive,send)
        # Nao publica protocolo do terminal nem a documentacao interativa.
        if scope['path'].startswith(('/ws/','/docs','/redoc','/openapi')):
            return await JSONResponse({'detail':'Nao encontrado'},status_code=404)(scope,receive,send)
        if scope['method'] not in ('GET','HEAD','OPTIONS'):
            origin=headers.get('origin',[])
            if origin!=['https://'+host] or headers.get('sec-fetch-site',['same-origin'])[0] not in ('same-origin','none'):
                return await JSONResponse({'detail':'Origem do navegador invalida'},status_code=403)(scope,receive,send)
        scope=dict(scope)
        scope['scheme']='https'
        scope['state']=dict(scope.get('state') or {}, tunnel_ip=normalizar_ip(ips[0]))
        # Remova alegacoes de proxy antes de encaminhar ao app; o IP vem do canal separado.
        blocked={b'forwarded',b'x-forwarded-for',b'x-real-ip',b'x-forwarded-proto',b'cf-connecting-ip'}
        scope['headers']=[(k,v) for k,v in scope['headers'] if k.lower() not in blocked]
        await self.app(scope,receive,send)

async def executar():
    import uvicorn
    import main
    from db import conectar
    from seguranca import verificar_senha
    # Lifespan executado uma unica vez; os dois listeners compartilham o terminal.
    async with main.lifespan(main.app):
        with conectar() as conn:
            users=conn.execute('SELECT senha_hash FROM usuarios').fetchall()
            if any(verificar_senha('admin123',r['senha_hash']) for r in users):
                raise RuntimeError('Troque a senha inicial antes de habilitar acesso externo.')
        common=dict(lifespan='off',proxy_headers=False,workers=1,ws_max_size=4096)
        local=uvicorn.Server(uvicorn.Config(main.app,host='0.0.0.0',port=8000,ssl_keyfile='key.pem',ssl_certfile='cert.pem',**common))
        public=uvicorn.Server(uvicorn.Config(EntradaTunnel(main.app),host='127.0.0.1',port=8001,**common))
        tasks=[asyncio.create_task(s.serve()) for s in (local,public)]
        try:
            await asyncio.wait(tasks,return_when=asyncio.FIRST_COMPLETED)
        finally:
            local.should_exit=public.should_exit=True
            await asyncio.gather(*tasks,return_exceptions=True)

if __name__=='__main__':
    asyncio.run(executar())

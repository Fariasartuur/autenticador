# Demonstracao com acesso externo

O notebook continua sendo o servidor e precisa permanecer ligado, sem suspensao. O ESP32 continua na rede local, com a calibracao e o certificado existentes. O tunel oferece um endereco HTTPS temporario para visitantes em outras redes. Nao usa Google Cloud e nao abre portas no roteador.

## Iniciar

1. Encerre o Uvicorn anterior com Ctrl+C. Dentro da pasta `servidor`, execute:

```powershell
..\.venv\Scripts\python.exe acesso_externo.py
```

2. Em outro PowerShell, na pasta principal do projeto, execute:

```powershell
.\tools\tunel.ps1
Get-Content .\tunel.log -Tail 20
```

O endereco `https://...trycloudflare.com` aparece no log. O cliente oficial `cloudflared.exe` precisa estar na pasta `tools`; nesta instalacao ele ja foi instalado. Para outro computador, obtenha o executavel Windows amd64 das releases oficiais em https://github.com/cloudflare/cloudflared/releases e confira o SHA256 informado no asset.

3. Abra o link no celular com Wi-Fi desligado (dados moveis). Entre com a conta e a senha local do arquivo privado `ACESSO-PRIVADO.txt`. O pacote ZIP nao inclui essa senha nem o banco de dados. Confira a origem no ESP32, pressione # e execute as etapas selecionadas.

## Encerrar

Na pasta principal:

```powershell
.\tools\tunel.ps1 -Parar
```

O acesso externo termina; a porta local 8000 continua funcionando enquanto o servidor estiver aberto. Ctrl+C no terminal do servidor encerra ambas as entradas. Ao criar outro tunel, o endereco muda. Nao compartilhe `ACESSO-PRIVADO.txt` publicamente.

## Separacao das conexoes

- Porta 8000: HTTPS/WSS na rede local, com certificado verificado pelo ESP32. Ignora qualquer tentativa de alegar outro IP por cabecalhos (rejeita a requisicao).
- Porta 8001: HTTP somente em 127.0.0.1, para o cliente cloudflared no mesmo computador. Nunca abra essa porta no firewall ou no roteador. O trecho externo usa HTTPS e o tunel criptografado; somente o trecho interno de loopback usa HTTP.
- A entrada do tunel exige CF-Connecting-IP, HTTPS externo e hostname trycloudflare.com; descarta outras alegacoes de IP e exige origem do navegador em operacoes de alteracao. O IP fornecido pela borda Cloudflare e usado no historico e nos bloqueios.
- O protocolo WSS do terminal e a documentacao interativa nao ficam acessiveis pela entrada publica.
- Os dois listeners compartilham o mesmo processo e a mesma conexao do ESP32. Nao execute um segundo servidor independente nem use multiplos workers.
- A senha inicial admin123 impede a inicializacao do modo externo. Na instalacao atual ela foi substituida por uma senha aleatoria e as sessoes anteriores foram encerradas.
- Limite de login: ate 10 pedidos por IP em 60 segundos e 60 no total, antes de verificar a senha. HTTP 429 orienta aguardar um minuto. Separadamente, cinco recusas assinadas pelo ESP32, com intervalo maximo de cinco minutos, bloqueiam o IP por uma hora.

Somente programas locais confiaveis devem acessar a porta 8001: um programa executado no proprio notebook poderia se passar pelo conector. Esse e um limite de confianca da instalacao local, nao um isolamento contra usuarios maliciosos do mesmo computador.

## Limites da demonstracao

Quick Tunnels sao destinados a testes, nao garantem disponibilidade e mudam de endereco quando recriados. O trafego passa pela Cloudflare, que termina o HTTPS publico. IPs publicos podem ser consultados no provedor de localizacao configurado; isso continua sendo uma estimativa. Pessoas diferentes podem compartilhar o mesmo IP e, portanto, o mesmo bloqueio.

Esta publicacao nao transforma o prototipo em um servico de producao. Para uso continuo, adote dominio estavel, gestao de contas, operacao e monitoramento apropriados.

Referencia oficial: https://developers.cloudflare.com/tunnel/get-started/quick-tunnels/

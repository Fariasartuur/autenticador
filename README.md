# Autenticador ESP32 + servidor do projeto

**Acesso pela internet durante a demonstracao:** siga `ACESSO-EXTERNO.md`. Esse modo usa `acesso_externo.py`, mantendo HTTPS/WSS local na porta 8000 e uma entrada separada de loopback para Cloudflare Tunnel. O comando Uvicorn abaixo continua sendo a opcao apenas local. A senha inicial precisa ser substituida antes de habilitar o modo externo.

Implementação baseada no repositório https://github.com/Fariasartuur/autenticador, commit `5c282fe1acc9f558bbfcd250120de3bc1a820fda`, e no PDF fornecido. Mantém os componentes e GPIOs do código de diagnóstico enviado. A versão do servidor incluída deve ser usada junto com este firmware; o firmware depende da nova mensagem `autenticado`.

## O que está incluído

- `firmware/`: projeto PlatformIO, Arduino-ESP32 2.0.17 (plataforma 6.9.0), ESP32 DevKit clássico/WROOM, RC522, ADXL345, SSD1306 e teclado 4x3.
- `servidor/`: servidor e site originais com etapas selecionáveis (uma, duas ou três), origem e bloqueio por IP, vínculo ao navegador, consumo transacional, histórico de falhas e protocolo estendido.
- `tools/configurar.py`: assistente local para cadastrar rede e credenciais; não gera nem recebe a chave privada ECDSA.
- `tests/`: testes automatizados do servidor. `TESTES.md` contém o roteiro físico e os limites da validação.
- `terminal_simulado/`: simulador original para estudar o protocolo. NÃO execute enquanto estiver usando a identidade do ESP32: na primeira execução ele substitui `terminal_pub.pem` pela sua própria chave pública.

Faça backup do banco e arquivos locais antes de incorporar estas mudanças. Para usar no seu clone, copie `firmware`, `tools`, `tests`, `requirements-test.txt` e os arquivos atualizados de `servidor`. Na inicialização, a migração preserva as etapas escolhidas e adiciona os registros de origem e bloqueio. Pedidos incompletos anteriores são invalidados. Contas novas começam com as três etapas.

## Ligações: preserve a montagem que já foi testada

| Componente | Ligação ao ESP32 |
|---|---|
| OLED SDA / SCL | 21 / 22; endereço 0x3C, 128x64 |
| ADXL345 SDA / SCL | 21 / 22; endereço 0x53 |
| RC522 SDA/SS, RST | 4, 16 (SDA deste módulo é o seletor SPI) |
| RC522 SCK, MISO, MOSI | 18, 19, 23 |
| RGB cátodo comum: R, G, B | 27, 32, 33; resistor em cada cor; comum em GND |
| Botão de negar | 17 e GND; pull-up interno |
| Teclado linhas 1..4 | 13, 14, 25, 26 |
| Teclado colunas 1..3 | 34, 35, 36; cada coluna com pull-up externo de 10 kΩ para 3,3 V |

Os GPIOs 34, 35 e 36 são somente entradas e não têm pull-up interno. A varredura manual mantém as linhas inativas em alta impedância; não substitua por uma biblioteca que configure as colunas como saídas. Use GND comum e níveis lógicos de 3,3 V; RC522 em 3,3 V. Confira a alimentação específica dos seus módulos e os resistores de pull-up I²C. Esta pinagem não é uma configuração para ESP32-C3/S3; módulos WROVER podem reservar 16/17 para PSRAM.

## Passo a passo no Windows (PowerShell)

Abra a pasta extraída `autenticador-esp32` no terminal. Use Python 3.12 e, para gravar, PlatformIO (CLI ou extensão no VS Code).

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt platformio==6.1.18
```

1. Descubra o IPv4 Wi-Fi do notebook com `ipconfig`; mantenha notebook e ESP32 na mesma rede. Substitua `192.168.1.100` abaixo pelo endereço real. O ESP32 usa Wi-Fi de 2,4 GHz. Se o IP mudar, repita a geração do certificado e do `autenticador_config.h` e regrave.

```powershell
.\.venv\Scripts\python.exe servidor\gerar_certificado.py 192.168.1.100
.\.venv\Scripts\python.exe tools\configurar.py
```

2. O assistente pede SSID, senha Wi-Fi, IP, UID do seu cartão, novo PIN e sequência. Use o UID exibido pelo código de teste anterior; não use o UID fictício do simulador. Ele gera `firmware/include/autenticador_config.h`, ignorado pelo Git. O PIN é armazenado como hash com sal, mas por ser curto ainda é vulnerável a busca offline caso a flash seja extraída.

3. Compile e grave:

```powershell
.\tools\esp32.ps1 build
.\tools\esp32.ps1 upload -Port COM5
.\tools\esp32.ps1 monitor -Port COM5
```

Troque COM5 pela porta real (ou omita `-Port COM5` para detecção automática). O helper usa caminhos curtos do Windows para evitar uma incompatibilidade observada entre o compilador Xtensa e pastas com acentos. Se o volume não oferecer caminhos curtos, ele orienta a mover o projeto para uma pasta ASCII. Em Linux/macOS use `python -m platformio run -d firmware`, acrescentando `-t upload` para gravar.

Pressione EN/RESET com o monitor aberto. Copie SOMENTE o bloco `-----BEGIN PUBLIC KEY-----` até `-----END PUBLIC KEY-----` e salve em `servidor/terminal_pub.pem`. O pacote não inclui uma chave pública pré-cadastrada; se estiver atualizando seu clone, substitua a chave antiga. A chave privada é gerada na primeira inicialização e permanece na NVS do ESP32. O monitor exibe novamente a chave pública após cada reset. Feche o monitor antes de gravar novamente.

4. Inicie o servidor **dentro de `servidor`**, com um único processo:

```powershell
cd servidor
..\.venv\Scripts\python.exe -m uvicorn main:app --host 0.0.0.0 --port 8000 --workers 1 --no-proxy-headers --ws-max-size 4096 --ssl-keyfile key.pem --ssl-certfile cert.pem
```

Permita a porta TCP 8000 na rede privada do Windows se o firewall bloquear. Não use `--reload` na demonstração: reiniciar o servidor invalida pedidos pendentes. Não use múltiplos workers: o estado de conexão é mantido em memória neste protótipo.

5. Abra `https://192.168.1.100:8000` no notebook. O certificado é local e autoassinado; confira sua origem antes de confiar nele no navegador. O ESP32 valida o certificado copiado no cadastro e o IP/nome do servidor, sem desabilitar TLS. Ele precisa sincronizar o relógio por NTP antes de abrir WSS; sem internet/NTP permitido, ficará aguardando horário.

6. Aguarde `Terminal conectado`. Entre com a conta de demonstração original `admin@lab.local` / `admin123`. O servidor cria um pedido válido por 120 segundos. Confira IP e localização no display e pressione `#` para iniciar. Cumpra somente as etapas selecionadas: cartão, PIN (`#` confirma e `*` apaga), e/ou sequência de movimentos com retorno ao neutro. O botão físico nega o pedido a qualquer momento antes do envio da decisão. O verde só acende após confirmação positiva do servidor para o mesmo pedido.

## Seleção de etapas e origem do pedido

Após entrar, marque uma, duas ou três etapas em Configurações. Clique em **Confirmar mudança no ESP32**. O display mostra as novas etapas (C = cartão, P = PIN, G = gesto); pressione `#` e confirme cartão, PIN e gestos. A mudança só vale após a confirmação assinada, dentro do prazo, e enquanto a sessão original permanece válida. Os próximos logins usarão a seleção salva, inclusive após reiniciar o servidor. Essa opção flexibiliza o requisito de três etapas do PDF; selecione as três quando precisar demonstrar esse requisito.

O histórico mostra IP observado pelo servidor, localização aproximada e identificação informada pelo navegador. IPs privados, como `192.168.0.x`, aparecem como rede local: eles não permitem descobrir cidade ou endereço. Para IPs públicos, o servidor consulta `https://ipwho.is` enviando somente o IP, com cache e prazo curto. Uma falha da consulta não impede o login. Defina `$env:GEOIP_ENABLED='0'` antes de iniciar o servidor para desativar a consulta externa. Localização por IP pode representar VPN/provedor, e a identificação do navegador é autodeclarada; nenhum desses dados comprova identidade.

Esta instalação usa conexão direta: inicie Uvicorn com `--no-proxy-headers`. Cabeçalhos que alegam outro IP são rejeitados. Não coloque um proxy reverso na frente sem configurar explicitamente uma relação de confiança no servidor.

## Bloqueio por recusas

A **5ª recusa consecutiva pelo botão**, para o mesmo IP, bloqueia novos pedidos de login daquele endereço por **1 hora**. O intervalo máximo entre duas recusas é **5 minutos**, inclusive o limite exato; o total das cinco pode ocupar até 20 minutos. Um intervalo maior ou um login aprovado reinicia a contagem. Erros de cartão/PIN/gesto não somam recusas por IP: mantêm o bloqueio local de 60 segundos do terminal. Negar uma mudança de configuração também não soma recusas de login.

Contagem e prazo ficam no SQLite e sobrevivem ao reinício do servidor. Após uma hora, novos pedidos voltam a ser aceitos automaticamente. O site informa o horário de liberação e o Histórico lista os bloqueios ativos. Respostas repetidas ou sem assinatura válida não aumentam a contagem. Clientes que compartilham um IP público compartilham o bloqueio; ele é aplicado por IP exato, não por cidade ou faixa de rede. Sessões já abertas não são encerradas por esse bloqueio.

## Orientação e ajuste do ADXL345

Fixe o módulo ao terminal. Em posição neutra, ele deve ficar aproximadamente horizontal, com Z positivo próximo de 9,81 m/s². A convenção inicial é: X negativo = esquerda (L), X positivo = direita (R), Y negativo = frente (F), Y positivo = trás (B). Essa convenção depende da montagem física; use o diagnóstico já existente para confirmar o sinal dos eixos.

A calibração da montagem atual está registrada em `calibracao_adxl345.txt`; preserve também `ADXL_Z_SIGN=-1` se usar essa montagem. Em `autenticador_config.h`, ajuste `SWAP_XY`, `SIGN_X`, `SIGN_Y`, `ZERO_ROLL` e `ZERO_PITCH` se necessário. Os zeros são desvios angulares medidos na posição neutra; não são valores em m/s². Recompile após alterar. A geração de `autenticador_config.h` restaura esses ajustes aos valores iniciais.

O detector amostra a 50 Hz, usa filtro exponencial de 0,2, exige inclinação de 28° e eixo transversal menor que 18°, estabilidade por 300 ms e retorno ao neutro abaixo de 12° por 250 ms. Essas duas faixas criam histerese. Diagonais, sacudidas e posição invertida não contam como movimento. As tolerâncias precisam ser medidas com a montagem real. O display não revela a sequência secreta.

## Integração e mudanças no servidor

O ESP32 abre `wss://IP:8000/ws/terminal`. O servidor envia `desafio`; o terminal assina `terminal|nonce`. Após verificar a chave pública, o servidor confirma `autenticado` e envia o pedido. A resposta usa o formato original do repositório:

```text
pedido_id|nonce|decisao|cartao,pin,gesto
```

A assinatura é ECDSA P-256/SHA-256, codificada em DER e Base64. Conta, prazo e navegador ficam vinculados ao identificador e nonce por um registro imutável do pedido no servidor; não são campos que o cliente possa trocar na resposta. Em negação/bloqueio, só são assinadas as etapas já concluídas. O firmware recusa conta diferente de `ACCOUNT` e políticas vazias, desconhecidas, repetidas ou fora da ordem cartão → PIN → gesto. O login aceita qualquer subconjunto não vazio; alterar a seleção exige as três credenciais.

O servidor usa um token aleatório de navegador, com hash no banco, separado do ID público do pedido. A criação da sessão e o consumo da decisão usam transações SQLite `BEGIN IMMEDIATE`, impedindo consumo duplicado concorrente. Outro pedido durante uma autenticação recebe HTTP 409; não substitui silenciosamente o anterior. Só uma conexão de terminal autenticada é aceita.

Cada falha de etapa envia um evento assinado separado: `event|pedido_id|nonce|etapa|tentativa`; o servidor registra a etapa e o número sem os segredos e ignora duplicatas. Três erros acumulados entre pedidos bloqueiam o dispositivo por 60 s; contagem e prazo sobrevivem a reset na NVS. Sucesso confirmado ou fim do bloqueio libera a contagem. Não é um bloqueio permanente nem uma política distribuída.

## Cadastro, recuperação e limites

O escopo é um terminal e uma conta. Alterar a conta exige coordenar `ACCOUNT` no firmware, a conta no banco e `CONTA_TERMINAL` no ambiente do servidor. Não há cadastro remoto nem recuperação por e-mail. É possível escolher de uma a três etapas no site, após autenticação e confirmação física com todas as três credenciais. Para trocar cartão/PIN/gesto, o responsável usa o assistente local e regrava. Para substituir placa ou apagar NVS, cadastre a nova chave pública no servidor e reinicie-o; a chave antiga deixa de ser aceita. Regravação normal mantém NVS, apagamento integral não.

Comparar UID do RC522 não autentica criptograficamente o cartão; ele pode ser clonado. PIN e gesto são dois segredos do mesmo tipo de fator (conhecimento), além da posse do cartão. Firmware/configuração e NVS não estão protegidos por Flash Encryption/Secure Boot nesta entrega. O gesto permanece na configuração compilada. O relógio NTP não é autenticado; o prazo e uso único continuam sendo impostos pelo servidor. Perda de ACK pode produzir resultado local incerto mesmo se o servidor tiver aceitado antes da queda: o terminal não acende verde sem ACK e não reenvia aprovação automaticamente.

Este é um protótipo acadêmico em rede local; senha inicial conhecida, limites de tentativas de senha web e endurecimento de produção precisam ser tratados antes de exposição pública. A existência de código e testes automatizados não substitui validação na placa e medição dos gestos.

## Diagnóstico de conexão

Se o site abre mas o login retorna 503, confira a conexão do terminal. O firmware registra no Serial a rede, sincronização NTP, início do WSS e confirmação da identidade. O texto esperado no fim é `[AUTH] Terminal autenticado pelo servidor.`

- `Conectando Wi-Fi`: confira a rede de 2,4 GHz e as credenciais.
- `Sincronizando horario`: confira acesso a NTP/internet.
- Timeout de socket (`select returned due to timeout`): confira rota, isolamento da rede e firewall do notebook. O navegador no próprio notebook conseguir abrir o site não comprova acesso pelo ESP32. Uma regra explícita de bloqueio do Python prevalece sobre uma permissão de porta; o ajuste deve considerar o programa e perfil de rede corretos.
- Falha de certificado: o IP precisa estar no certificado, o relógio deve estar correto e o certificado embutido deve corresponder ao servidor. O gerador atualizado inclui o IP tanto como SAN `iPAddress` quanto como `dNSName`, por compatibilidade com Mbed TLS 2.x do Arduino-ESP32 2.0.17; a validação TLS permanece habilitada. Após mudar o certificado, atualize a configuração, regrave e reinicie o Uvicorn.
- Canal WSS conecta mas a identidade é recusada: confira `terminal_pub.pem`, incluindo as linhas BEGIN/END PUBLIC KEY, e a associação com a chave impressa pela placa.

O erro 404 de `favicon.ico` não impede a autenticação.

Referências de implementação: [repositório original](https://github.com/Fariasartuur/autenticador), [API WebSocketsClient](https://github.com/Links2004/arduinoWebSockets/blob/master/src/WebSocketsClient.h), [I²C Arduino-ESP32](https://docs.espressif.com/projects/arduino-esp32/en/latest/api/i2c.html).

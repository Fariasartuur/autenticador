# Validação e roteiro de bancada

Atualizacao de acesso externo: **40 testes passaram**, incluindo isolamento da entrada de proxy, preservacao do IP da borda, rejeicao de IP forjado na entrada direta, protecao de origem do navegador, cookies Secure e limites de admissao por IP/global. Cliente oficial cloudflared 2026.11.2 baixado e SHA256 conferido com o asset da release. O ensaio por dados moveis precisa ser realizado no celular do usuario.

## Testes automatizados do servidor

Na raiz do projeto:

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements-test.txt
.\.venv\Scripts\python.exe -m pytest tests -q
```

Os testes usam banco temporário e chaves efêmeras. Cobrem aprovação, as sete combinações de etapas, confirmação de mudança com as três credenciais, negação, bloqueio, consumo único, concorrência, nonce errado, assinatura adulterada/de outra chave/malformada, etapas incompletas ou fora de ordem, expiração, desconexão, vínculo de conta, vínculo de navegador, eventos assinados e fluxo WebSocket completo. O TestClient não executa drivers ESP32. Um teste adicional inicia Uvicorn real em loopback, valida o certificado TLS e percorre HTTPS + WSS até a liberação da sessão.

Resultado após etapas selecionáveis, origem e bloqueio por IP: **37 testes passaram**, incluindo HTTPS/WSS real e regressão para os nomes alternativos do certificado usados pelo Mbed TLS 2.x. Houve apenas um aviso de descontinuação de API entre Starlette e AnyIO, sem falha de teste. Ambiente: Python 3.12.14, FastAPI 0.115.6, Uvicorn 0.34.0, cryptography 44.0.0, websockets 14.1, httpx 0.28.1 e pytest 8.3.4. Essas versões descrevem a validação, não uma auditoria de segurança de dependências.

## Validação na placa e roteiro de bancada

Compilação do firmware: **sucesso** para `esp32dev`, Arduino-ESP32 2.0.17, usando configuração fictícia completa gerada pelo assistente e certificado de teste (removidos da entrega). Uso estático: 48.936 bytes de RAM (14,9%) e 989.925 bytes de flash (75,5% da partição de aplicação). Isso não mede o pico de heap durante TLS. Também foi compilada a configuração de exemplo sem cadastro, que bloqueia o funcionamento até ser preenchida. Bibliotecas transitivas utilizadas: Adafruit GFX 2.0.0, BusIO 1.17.4 e Unified Sensor 1.1.15.

Na revisão de conexão, a versão com logs de diagnóstico e certificado corrigido foi compilada e gravada pela COM4 na placa ESP32-D0WD-V3. A gravação foi verificada pelo esptool e manteve a região NVS. Uso estático dessa configuração: 48.960 bytes de RAM e 995.905 bytes de flash. As credenciais locais usadas na gravação não estão no ZIP.

| Ensaio | Resultado esperado | Medição a registrar |
|---|---|---|
| Cartão/PIN/gesto corretos | Verde após ACK, sessão do navegador liberada | Tempo total, do histórico |
| Cartão diferente | Falha na etapa cartão; sem avançar | Evento e tentativa |
| PIN incorreto; tecla mantida | Falha; tecla não repete | Teclas e eventos, sem gravar PIN |
| Correção com `*`, envio com `#` | Apaga um dígito; valida só em `#` | Resultado |
| Teclas simultâneas | Não inserir tecla ambígua; soltar antes de tentar | Resultado |
| Gesto errado | Reinicia sequência; conta falha | Eventos |
| Inclinação mantida | Um movimento apenas | Contagem observada |
| Sem retorno ao neutro | Não contar segundo movimento | Resultado |
| Oscilações pequenas/diagonais | Não contar movimento | Resultado |
| Velocidades lenta/média/rápida | Gestos estáveis passam; rápidos demais não contam | Acertos/erros em 10 repetições por condição |
| Três erros, inclusive em pedidos diferentes | Bloqueio por 60 s; persiste após EN/RESET | Tempos e eventos |
| Botão de negar, inclusive mantido | Negado; nenhuma sessão | Histórico |
| Esperar 120 s | Expirado; nenhum acesso | Histórico |
| Desligar Wi-Fi durante cada etapa | Erro/expiração; nenhum verde | Latência até detectar queda |
| Parar servidor antes da resposta | Sem confirmação; nenhum verde | Mensagem OLED |
| Certificado diferente/IP sem SAN | WSS não estabelece | Serial e estado offline |
| Reiniciar ESP32 | Mesma chave pública; novo pedido exige as etapas selecionadas | Comparação das chaves |
| Repetir resposta/alterar decisão | Servidor recusa | Testes automatizados/histórico |
| Pedido de outro navegador | HTTP 403; nenhuma sessão | Teste automatizado |

Registre data, montagem, valores dos limiares, número de repetições, resultado esperado/obtido e tempo. O usuário confirmou o funcionamento dos gestos após calibração e foi observado um login aprovado. As novas combinações ainda precisam de ensaio físico; os testes automatizados não substituem esse ensaio.

## Novos ensaios

- Selecionar cada uma das sete combinações, confirmar a mudança com cartão/PIN/gesto e realizar novo login: só as etapas escolhidas devem aparecer.
- Negar uma mudança, deixar expirar ou sair da sessão antes de confirmar: a seleção anterior deve permanecer.
- Conferir IP no display antes de pressionar `#`; em LAN a localização deve indicar rede local.
- O teste automatizado de IP usa relógio controlado e banco temporário: valida 5 recusas espaçadas por exatamente 5 minutos, liberação após 1 hora, persistência, intervalo maior e aprovação reiniciando a contagem. Não precisa bloquear o próprio computador na demonstração.

Na atualização de 01/12/2026, o firmware compilou e foi gravado na COM4 com hash verificado: 49.048 bytes de RAM e 998.321 bytes de flash. Após reiniciar o servidor, foram confirmados HTTPS 200, nova API, migração do banco e reconexão autenticada do terminal. O teste HTTPS/WSS real foi repetido após incluir a origem no pacote e desabilitar cabeçalhos de proxy, e passou. A sintaxe JavaScript de todas as páginas foi validada.

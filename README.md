# Assistente de Triagem de Phishing

Extensão para Edge e Chrome (Manifest V3) que analisa, **sob demanda**, um link ou um trecho de e-mail selecionado. Um **agente** com LLM investiga o caso, escolhendo quais fontes de reputação consultar, e o código decide o veredito com base nas evidências verificadas.

Projeto da disciplina de Inteligência Artificial (CEUB).

## Como funciona

```
clique direito ──► seleção ──► sinais determinísticos ──► máscara de dados pessoais
                                                                 │
                    ┌──────────────── AGENTE ───────────────────┘
                    │  LLM escolhe ferramenta ─► código executa ─► LLM observa
                    │        ▲                                       │
                    │        └──── decide: investigar mais ou concluir
                    └──────────────────────────► conclusão (JSON validado)
                                                     │
              veredito na tela ◄── motor de regras ◄─┴─ verificador
```

1. **Entrada:** "Analisar link" ou "Analisar seleção" no menu de contexto. Só o trecho selecionado é lido, e só no momento do clique.
2. **Sinais determinísticos** (sem LLM): texto do link diferente do destino, typosquatting, punycode, IP no lugar de domínio, ausência de HTTPS.
3. **Privacidade:** e-mails, telefones, CPF e CNPJ são mascarados, e as URLs perdem os parâmetros antes de sair do navegador.
4. **Agente:** o LLM decide se consulta a reputação da URL ou do domínio no VirusTotal, lê o resultado e decide o próximo passo. Para ao concluir ou ao atingir 6 passos, 45 s ou 4 consultas.
5. **Verificador:** descarta sinais cuja evidência não existe (ID inválido ou trecho que não está no texto).
6. **Motor de regras:** decide o veredito final **em código**. Detecções no VirusTotal elevam o veredito; "nenhum sinal" exige reputação consultada e limpa para todas as URLs.

## Estrutura

```
extension/
  manifest.json        permissões mínimas
  background.js        menu de contexto e orquestração
  core/                lógica pura, testável sem navegador
    analyze.js         análise completa
    agent.js           ciclo de investigação do agente
    tools/virustotal.js  ferramentas de reputação (somente leitura)
    urls.js            defang, domínio registrável, seleção de URLs
    privacy.js         mascaramento de dados pessoais
    typosquat.js       distância de edição contra lista de marcas
    signals.js         sinais determinísticos
    prompt.js          prompt versionado
    schema.js          esquema JSON e validador
    rules.js           verificador e motor de regras
  providers/
    anthropic.js       adaptador do provedor de LLM
  ui/                  telas de resultado e de configuração
tests/core.test.js     testes com LLM simulado
```

## Instalação no Edge

1. Baixe ou clone este repositório.
2. Abra `edge://extensions` e ative o **Modo de desenvolvedor**.
3. Clique em **Carregar descompactada** e escolha a pasta `extension/`.
4. Na tela que abre, leia o aviso, informe sua chave da Anthropic e clique em **Testar chave**.
5. Opcional: informe a chave do VirusTotal (conta gratuita em virustotal.com). Sem ela, o agente trabalha sem consulta de reputação, e links nunca recebem "nenhum sinal de risco".

No Chrome o procedimento é o mesmo, em `chrome://extensions`.

## Testes

Requer Node.js 18 ou superior. Não precisa de internet nem de chave.

```
npm test
```

## Segurança

| Controle | Onde | Referência |
|---|---|---|
| Menor privilégio: sem `tabs`, `webRequest`, `history` nem `<all_urls>`; leitura só via `activeTab` após clique | `manifest.json` | NIST SP 800-53 AC-6 |
| Nada de monitoramento: nenhum listener de navegação nem content script permanente | `background.js` | Requisito RNF17 |
| Conteúdo analisado delimitado e tratado como dado | `core/prompt.js` | OWASP LLM01:2025 (Prompt Injection) |
| Veredito decidido em código, depois do LLM | `core/rules.js` | OWASP LLM01:2025 e LLM09:2025 (Misinformation) |
| Saída do LLM validada por esquema e exibida só com `textContent` | `core/schema.js`, `ui/result.js` | OWASP LLM05:2025 (Improper Output Handling) |
| Agente só com ferramentas de leitura, parâmetros restritos às URLs da seleção e limites de passos, tempo e consultas; a URL analisada nunca é acessada | `core/agent.js`, `core/tools/virustotal.js` | OWASP LLM06:2025 (Excessive Agency); MITRE ATT&CK T1189 |
| Só números e datas do VirusTotal voltam ao LLM; títulos e tags da página (controláveis pelo atacante) são descartados | `core/tools/virustotal.js` | OWASP LLM01:2025 (injeção indireta) |
| Dados pessoais mascarados; URLs sem parâmetros | `core/privacy.js`, `core/urls.js` | LGPD; OWASP LLM02:2025 |
| Teto de tokens, limite de texto e timeout | `providers/anthropic.js`, `core/analyze.js` | OWASP LLM10:2025 (Unbounded Consumption) |
| CSP restritiva nas páginas da extensão | `manifest.json` | — |
| Escopo: triagem (análise de eventos adversos), não resposta a incidentes | — | NIST SP 800-61r3; NIST CSF 2.0 DE.AE |

**Limitações declaradas:**
- A chave fica em `chrome.storage.local`, que não é criptografado. Use uma chave exclusiva com limite de gasto.
- Os modelos Claude 5.5 não aceitam `temperature`; a resposta não é determinística. A variação é medida repetindo os casos (RF28).
- O VirusTotal informa que todo indicador consultado passa a constar na base dele. Por isso só se consultam URLs sem parâmetros.
- A API pública do VirusTotal tem limite de 4 consultas por minuto e 500 por dia e não pode ser usada em produtos comerciais. Atende a um protótipo acadêmico.
- Os limiares de detecção (1 = suspeito, 3 = malicioso) são valores iniciais, a calibrar no experimento.

## Situação da versão 0.2

| Feito | Pendente |
|---|---|
| RF01, RF02, RF03, RF04, RF05 (VirusTotal), RF07, RF10, RF11, RF12, RF13, RF14, RF15, RF16, RF18, RF24, RF25 (parcial), RNF19 | Safe Browsing, RDAP (RF06), Certificate Transparency (RF08), histórico (RF22), bloqueio (RF23), custo em R$ (RF19), avaliação em lote (RF26 a RF28) |

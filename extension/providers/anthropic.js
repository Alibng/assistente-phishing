// Adaptador do provedor Anthropic. Outros provedores implementam a mesma função `conversar` (RNF14).

const URL_API = 'https://api.anthropic.com/v1/messages';
const TIMEOUT_MS = 30_000;

// fetch que traduz falhas de rede em mensagens compreensíveis.
async function enviar(opcoes) {
  try {
    return await fetch(URL_API, opcoes);
  } catch (e) {
    if (e.name === 'TimeoutError') throw new Error('Tempo esgotado ao contatar a Anthropic.');
    throw new Error('Falha de conexão com a Anthropic (rede, proxy ou antivírus bloqueou a requisição).');
  }
}

const cabecalhos = (chave) => ({
  'content-type': 'application/json',
  'x-api-key': chave,
  'anthropic-version': '2023-06-01',
  // Exigido pela API para chamadas feitas do navegador. Aceitável porque a chave é do próprio usuário (BYOK).
  'anthropic-dangerous-direct-browser-access': 'true',
});

// Modelos avaliados (RF20). Outro modelo gera aviso na tela de opções.
export const MODELOS = ['claude-sonnet-5-5', 'claude-haiku-5-5'];

// Um turno da conversa do agente. Recebe o histórico e as ferramentas; devolve os blocos da resposta.
// Sem temperature (os modelos 5.5 rejeitam) e sem tool_choice forçado (o Sonnet 5.5 rejeita):
// o modelo escolhe livremente entre investigar com uma ferramenta ou concluir com registrar_analise.
export async function conversar({ chave, modelo, sistema, mensagens, ferramentas, maxTokens = 2048 }) {
  const resposta = await enviar({
    method: 'POST',
    signal: AbortSignal.timeout(TIMEOUT_MS),
    headers: cabecalhos(chave),
    body: JSON.stringify({
      model: modelo,
      max_tokens: maxTokens, // teto de tokens por chamada (RNF06)
      system: sistema,
      messages: mensagens,
      // strict: a API garante que a entrada da ferramenta segue o esquema.
      tools: ferramentas.map((f) => ({ name: f.nome, description: f.descricao, input_schema: f.esquema, strict: true })),
      tool_choice: { type: 'auto' },
    }),
  });

  if (!resposta.ok) throw new Error(await mensagemDeErro(resposta));
  const dados = await resposta.json();
  return {
    conteudo: dados.content ?? [], // devolvido inteiro ao histórico (inclui blocos de raciocínio, se houver)
    uso: { entrada: dados.usage?.input_tokens ?? 0, saida: dados.usage?.output_tokens ?? 0 },
  };
}

// Chamada mínima para o botão "Testar chave" (RF24).
export async function testarChave(chave, modelo) {
  const r = await enviar({
    method: 'POST',
    signal: AbortSignal.timeout(TIMEOUT_MS),
    headers: cabecalhos(chave),
    body: JSON.stringify({ model: modelo, max_tokens: 1, messages: [{ role: 'user', content: 'ok' }] }),
  });
  if (!r.ok) throw new Error(await mensagemDeErro(r));
}

// Mensagem amigável + o motivo informado pela API (que não contém a chave). Nunca registra a chave (RNF05).
async function mensagemDeErro(r) {
  const status = r.status;
  let motivo = '';
  try { motivo = String((await r.json())?.error?.message ?? '').slice(0, 200); } catch { /* corpo não é JSON */ }

  let base = `Erro do provedor (HTTP ${status}).`;
  if (status === 401 || status === 403) base = 'Chave inválida ou sem permissão.';
  if (status === 404) base = 'Modelo não encontrado para esta chave.';
  if (status === 429) base = 'Limite de uso do provedor atingido. Tente mais tarde.';
  if (status >= 500) base = 'Provedor indisponível no momento.';
  return motivo ? `${base} Detalhe: ${motivo}` : base;
}

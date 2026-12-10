// Ciclo de investigação do agente (RF11, RF12, RF13).
//
//   LLM vê o caso -> escolhe uma ferramenta -> código executa -> LLM vê o resultado -> decide de novo
//   ... até chamar registrar_analise, ou atingir 6 passos / 45 s.
//
// O agente decide O QUE investigar; o código decide O QUE PODE ser feito (ferramentas somente leitura,
// parâmetros restritos, limites) e, depois, o veredito final (rules.js).

import { ESQUEMA, validar } from './schema.js';
import { defangar } from './privacy.js';

export const LIMITES = { passos: 6, ms: 45_000, consultas: 4 }; // 4 = limite por minuto da API pública do VirusTotal

const CONCLUIR = {
  nome: 'registrar_analise',
  descricao: 'Registra a conclusão da triagem. Chame quando a evidência bastar ou não houver mais o que investigar.',
  esquema: ESQUEMA,
};

export async function investigar({ sistema, mensagemInicial, ferramentas, conversar, limites = LIMITES }) {
  const mensagens = [{ role: 'user', content: mensagemInicial }];
  const observacoes = []; // resultados de ferramentas, com IDs F1, F2... citáveis como evidência
  const trajetoria = [];
  const falhas = [];
  const inicio = Date.now();
  let conclusao = null;
  let consultas = 0;

  for (let passo = 1; passo <= limites.passos && !conclusao; passo++) {
    if (Date.now() - inicio > limites.ms) {
      trajetoria.push({ etapa: 'limite', motivo: 'tempo' });
      break;
    }

    // 1. O modelo decide o próximo passo.
    const t0 = Date.now();
    let resposta;
    try {
      resposta = await conversar({ sistema, mensagens, ferramentas: [...ferramentas, CONCLUIR] });
    } catch (e) {
      trajetoria.push({ etapa: 'llm', passo, ms: Date.now() - t0, erro: e.message });
      falhas.push(`LLM (${e.message})`);
      break; // erro de rede ou de chave não melhora repetindo
    }
    const chamadas = resposta.conteudo.filter((b) => b.type === 'tool_use');
    trajetoria.push({ etapa: 'llm', passo, ms: Date.now() - t0, tokens: resposta.uso, escolheu: chamadas.map((c) => c.name) });
    mensagens.push({ role: 'assistant', content: resposta.conteudo });

    if (!chamadas.length) {
      mensagens.push({ role: 'user', content: 'Conclua chamando a ferramenta registrar_analise.' });
      continue;
    }

    // 2. O código executa o que foi pedido, dentro dos limites.
    const resultados = [];
    for (const c of chamadas) {
      if (c.name === CONCLUIR.nome) {
        const erros = validar(c.input);
        if (!erros.length) { conclusao = c.input; continue; }
        resultados.push(erro(c, `Resposta fora do esquema: ${erros.join('; ')}`)); // RNF19: nova chance
        continue;
      }

      const ferramenta = ferramentas.find((f) => f.nome === c.name);
      if (!ferramenta) { resultados.push(erro(c, 'Ferramenta inexistente.')); continue; }
      if (consultas >= limites.consultas) { resultados.push(erro(c, 'Limite de consultas atingido; conclua com o que já sabe.')); continue; }

      consultas++;
      const t1 = Date.now();
      try {
        const id = `F${observacoes.length + 1}`;
        const resultado = await ferramenta.executar(c.input);
        observacoes.push({ id, ferramenta: c.name, ...resultado });
        trajetoria.push({ etapa: 'ferramenta', passo, ferramenta: c.name, entrada: c.input, id, ms: Date.now() - t1 });
        resultados.push({ type: 'tool_result', tool_use_id: c.id, content: defangar(JSON.stringify({ id, ...resultado })) });
      } catch (e) {
        trajetoria.push({ etapa: 'ferramenta', passo, ferramenta: c.name, entrada: c.input, erro: e.message, ms: Date.now() - t1 });
        falhas.push(e.message);
        resultados.push(erro(c, e.message));
      }
    }

    // 3. O modelo recebe as observações no próximo turno.
    if (!conclusao) mensagens.push({ role: 'user', content: resultados });
  }

  if (!conclusao) {
    trajetoria.push({ etapa: 'fim', motivo: 'sem conclusão válida' });
    if (!falhas.length) falhas.push('LLM (não concluiu dentro dos limites)');
  }
  return { conclusao, observacoes, trajetoria, falhas };
}

const erro = (chamada, mensagem) => ({ type: 'tool_result', tool_use_id: chamada.id, is_error: true, content: mensagem });

// Uma análise completa. Não conhece o navegador: recebe o LLM e as ferramentas por parâmetro,
// por isso roda igual na extensão e nos testes/avaliação em lote (RNF14).
//
//   entrada -> URLs -> sinais determinísticos -> máscara -> AGENTE (ciclo com ferramentas)
//           -> verificador -> regras -> resultado

import { selecionarUrls, semParametros, dominioRegistravel } from './urls.js';
import { mascarar, defangar } from './privacy.js';
import { calcularSinais, sinaisDeReputacao } from './signals.js';
import { SISTEMA, PROMPT_VERSAO, montarMensagem } from './prompt.js';
import { investigar } from './agent.js';
import { verificar, decidir } from './rules.js';

export const MAX_TEXTO = 8000; // caracteres; limita custo e superfície de injeção

// opcoes.conversar: um turno do LLM (adaptador do provedor)
// opcoes.ferramentasPara({ urls, dominios }): ferramentas disponíveis para este caso ([] = sem ferramentas)
export async function analisar({ texto = '', links = [] }, { conversar, ferramentasPara = () => [], modelo }) {
  // 1. Determinístico
  const t0 = Date.now();
  const { urls, ignoradas } = selecionarUrls(texto, links);
  const sinaisDet = calcularSinais(urls);
  const textoSeguro = defangar(mascarar(texto.slice(0, MAX_TEXTO))); // dados pessoais mascarados, links desarmados
  const urlsSeguras = urls.map(({ url }) => semParametros(url));
  const dominios = [...new Set(urls.map(({ url }) => dominioRegistravel(url.hostname)))];
  const inicio = [{ etapa: 'deterministico', ms: Date.now() - t0, urls: urlsSeguras.length, sinais: sinaisDet.length }];

  // 2. Agente: investiga com as ferramentas e propõe uma conclusão
  const ferramentas = ferramentasPara({ urls: urlsSeguras, dominios });
  const { conclusao, observacoes, trajetoria, falhas } = await investigar({
    sistema: SISTEMA,
    mensagemInicial: defangar(montarMensagem({ texto: textoSeguro, urls: urlsSeguras, sinais: sinaisDet, temFerramentas: ferramentas.length > 0 })),
    ferramentas,
    conversar,
  });

  // 3. Verificador e regras: o código decide
  const sinaisRep = sinaisDeReputacao(observacoes);
  const idsValidos = new Set([...sinaisDet.map((s) => s.id), ...observacoes.map((o) => o.id)]);
  const { sinais: sinaisLLM, removidos } = conclusao
    ? verificar(conclusao, idsValidos, defangar(`${textoSeguro}\n${urlsSeguras.join('\n')}`)) // o LLM também pode citar as URLs (desarmadas)
    : { sinais: [], removidos: 0 };

  const { veredito, avisos } = decidir({
    sugestaoLLM: conclusao?.veredito,
    sinaisDeterministicos: [...sinaisDet, ...sinaisRep],
    sinaisLLM,
    observacoes,
    urls: urlsSeguras,
    falhas,
  });
  if (ignoradas) avisos.push(`${ignoradas} URL(s) além do limite não foram analisadas.`);
  if (urlsSeguras.length && !ferramentas.length) avisos.push('Sem chave do VirusTotal: a reputação das URLs não foi consultada.');
  const desconhecidas = observacoes.filter((o) => !o.encontrado).map((o) => o.alvo);
  if (desconhecidas.length) avisos.push(`Não constam no VirusTotal (podem ser novas): ${desconhecidas.join(', ')}.`);

  return {
    veredito,
    tecnica: conclusao?.tecnica_mitre ?? 'nenhuma',
    sinais: [
      ...sinaisDet.map((s) => ({ ...s, fonte: `regra local (${s.id})` })),
      ...sinaisRep.map((s) => ({ ...s, fonte: `VirusTotal (${s.id})` })),
      // Sinais do LLM que só citam S# ou F# repetiriam a lista acima: só os baseados no texto são exibidos.
      ...sinaisLLM.filter((s) => s.evidencia.tipo === 'texto').map((s) => ({ ...s, fonte: 'LLM' })),
    ].slice(0, 5), // RF16: até 5 itens, os determinísticos primeiro
    avisos,
    urls: urlsSeguras,
    consultas: observacoes.map(({ id, ferramenta, alvo, encontrado, maliciosos, suspeitos }) => ({ id, ferramenta, alvo, encontrado, maliciosos, suspeitos })),
    evidenciasRemovidas: removidos,
    modelo,
    promptVersao: PROMPT_VERSAO,
    trajetoria: [...inicio, ...trajetoria], // RF13
    data: new Date().toISOString(),
  };
}

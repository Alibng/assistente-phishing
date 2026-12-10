// Verificador de fidelidade (RF15) e motor de regras (RNF03, RF05, RF18).
// O LLM sugere; o código decide. Assim, uma injeção no texto não consegue forçar "nenhum sinal".

import { dominioRegistravel } from './urls.js';

const ORDEM = { nenhum_sinal: 0, indeterminado: 1, suspeito: 2, malicioso: 3 };
const pior = (a, b) => (ORDEM[a] >= ORDEM[b] ? a : b);

// Limiares de detecções no VirusTotal. Valores iniciais (suposição), a calibrar no experimento.
export const LIMIAR = { suspeito: 1, malicioso: 3 };

// Remove sinais cuja evidência não existe: ID desconhecido ou trecho que não está no texto enviado.
export function verificar(respostaLLM, idsValidos, textoEnviado) {
  const aceitos = [];
  let removidos = 0;
  for (const s of respostaLLM.sinais) {
    const { tipo, ref } = s.evidencia;
    // Trechos curtos demais ("a", "o") casariam por acaso; exige-se no mínimo 8 caracteres.
    const ok = tipo === 'texto' ? ref.length >= 8 && textoEnviado.includes(ref) : idsValidos.has(ref);
    ok ? aceitos.push(s) : removidos++;
  }
  return { sinais: aceitos, removidos };
}

// Cada URL analisada tem consulta de reputação bem-sucedida e limpa (da URL ou do seu domínio)?
function coberturaLimpa(urls, observacoes) {
  return urls.every((u) => {
    const dominio = dominioRegistravel(new URL(u).hostname);
    const obs = observacoes.filter((o) => o.encontrado && (o.alvo === u || o.alvo === dominio));
    return obs.length && obs.every((o) => o.maliciosos === 0 && o.suspeitos === 0);
  });
}

// Veredito final a partir das evidências, nunca só da opinião do LLM.
export function decidir({ sugestaoLLM, sinaisDeterministicos, sinaisLLM, observacoes = [], urls = [], falhas }) {
  let veredito = sugestaoLLM ?? 'indeterminado'; // LLM falhou -> indeterminado (RNF19)
  const avisos = [];

  // Reputação: detecções reais elevam o piso do veredito, diga o LLM o que disser.
  const maxMaliciosos = Math.max(0, ...observacoes.map((o) => o.maliciosos ?? 0));
  const maxAlertas = Math.max(0, ...observacoes.map((o) => (o.maliciosos ?? 0) + (o.suspeitos ?? 0)));
  if (maxMaliciosos >= LIMIAR.malicioso) veredito = pior(veredito, 'malicioso');
  else if (maxAlertas >= LIMIAR.suspeito) veredito = pior(veredito, 'suspeito');

  // Sinal determinístico de severidade alta: no mínimo "suspeito".
  if (sinaisDeterministicos.some((s) => s.severidade === 'alta')) veredito = pior(veredito, 'suspeito');

  // "Nenhum sinal" não se sustenta se houver sinal verificado de severidade média ou alta.
  const relevantes = [...sinaisDeterministicos, ...sinaisLLM].filter((s) => s.severidade !== 'baixa');
  if (veredito === 'nenhum_sinal' && relevantes.length) veredito = 'suspeito';

  // Risco sem nenhuma evidência verificada não se sustenta: a tela não teria o que mostrar (RF16).
  const temEvidencia = sinaisDeterministicos.length || sinaisLLM.length || maxAlertas > 0;
  if (['suspeito', 'malicioso'].includes(veredito) && !temEvidencia) {
    veredito = 'indeterminado';
    avisos.push('O LLM sugeriu risco, mas nenhuma evidência citada pôde ser verificada.');
  }

  // Com links, "nenhum sinal" exige que toda URL tenha reputação consultada e limpa (RF05, RN02).
  // Uma URL desconhecida pode ser só nova demais para constar nas bases.
  if (veredito === 'nenhum_sinal' && urls.length && !coberturaLimpa(urls, observacoes)) {
    veredito = 'indeterminado';
    avisos.push('Nem toda URL teve reputação consultada com resultado limpo; ausência de risco não pode ser afirmada.');
  }
  // Falha de fonte: não se afirma ausência de risco (RF18).
  if (veredito === 'nenhum_sinal' && falhas.length) veredito = 'indeterminado';
  if (falhas.length) avisos.push(`Falharam: ${falhas.join(', ')}.`);

  return { veredito, avisos };
}

// Ferramentas do agente: consulta (lookup) de reputação no VirusTotal, API v3.
// Somente leitura (RNF04). Nada é submetido para análise; só se consulta o que já existe.
//
// Segurança:
// - O agente só pode consultar as URLs/domínios extraídos da seleção (enum no esquema + checagem em código).
// - Ao LLM voltam apenas números e datas. Campos de texto do VirusTotal (title, tags, categories)
//   são controláveis por quem criou a página e poderiam carregar prompt injection, então ficam de fora.
// - O VirusTotal informa que o que é consultado entra na base dele: por isso só vão URLs sem parâmetros (RNF08).

import { defangar } from '../privacy.js';
import { refang } from '../urls.js';

const BASE = 'https://www.virustotal.com/api/v3';
const TIMEOUT_MS = 10_000; // RNF10

// Identificador de URL aceito pela API: base64 "url-safe" sem o preenchimento "=".
export function idDaUrl(url) {
  return btoa(url).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function criarFerramentasVT({ chave, urls, dominios, fetchFn = (...a) => fetch(...a) }) {
  async function consultar(caminho) {
    let r;
    try {
      r = await fetchFn(`${BASE}${caminho}`, { headers: { 'x-apikey': chave }, signal: AbortSignal.timeout(TIMEOUT_MS) });
    } catch (e) {
      throw new Error(e.name === 'TimeoutError' ? 'VirusTotal: tempo esgotado'
        : 'VirusTotal: falha de conexão (rede, proxy ou antivírus bloqueou a requisição)');
    }
    if (r.status === 404) return { encontrado: false };
    if (r.status === 401 || r.status === 403) throw new Error('VirusTotal: chave inválida ou sem permissão');
    if (r.status === 429) throw new Error('VirusTotal: limite de consultas atingido (API pública: 4/min, 500/dia)');
    if (!r.ok) throw new Error(`VirusTotal: HTTP ${r.status}`);

    const a = (await r.json())?.data?.attributes ?? {};
    const s = a.last_analysis_stats ?? {};
    const num = (v) => (Number.isFinite(v) ? v : 0);
    return {
      encontrado: true,
      maliciosos: num(s.malicious),
      suspeitos: num(s.suspicious),
      inofensivos: num(s.harmless),
      sem_opiniao: num(s.undetected),
      reputacao_comunidade: num(a.reputation),
      ultima_analise: a.last_analysis_date ? new Date(a.last_analysis_date * 1000).toISOString().slice(0, 10) : null,
    };
  }

  const ferramentas = [];
  if (urls.length) {
    ferramentas.push({
      nome: 'virustotal_url',
      descricao: 'Consulta a reputação de uma URL no VirusTotal: quantos mecanismos antivírus a classificam como maliciosa ou suspeita. Se a URL nunca foi vista, retorna encontrado=false.',
      esquema: {
        type: 'object', additionalProperties: false, required: ['url'],
        properties: { url: { type: 'string', enum: urls.map(defangar) } }, // o LLM só vê a forma desarmada
      },
      executar: async (entrada) => {
        const url = refang(entrada.url);
        if (!urls.includes(url)) throw new Error('URL fora da lista analisada'); // defesa além do enum
        return { alvo: url, tipo: 'url', ...(await consultar(`/urls/${idDaUrl(url)}`)) };
      },
    });
  }
  if (dominios.length) {
    ferramentas.push({
      nome: 'virustotal_dominio',
      descricao: 'Consulta a reputação de um domínio no VirusTotal. Útil quando a URL exata nunca foi vista.',
      esquema: {
        type: 'object', additionalProperties: false, required: ['dominio'],
        properties: { dominio: { type: 'string', enum: dominios.map(defangar) } },
      },
      executar: async (entrada) => {
        const dominio = refang(entrada.dominio);
        if (!dominios.includes(dominio)) throw new Error('Domínio fora da lista analisada');
        return { alvo: dominio, tipo: 'dominio', ...(await consultar(`/domains/${encodeURIComponent(dominio)}`)) };
      },
    });
  }
  return ferramentas;
}

// Chamada mínima para o botão "Testar chave" (RF24). Consulta um domínio público conhecido.
export async function testarChaveVT(chave, fetchFn = (...a) => fetch(...a)) {
  const [f] = criarFerramentasVT({ chave, urls: [], dominios: ['example.com'], fetchFn });
  await f.executar({ dominio: 'example.com' });
}

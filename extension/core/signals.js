// Sinais determinísticos: calculados em código, sem LLM (RNF03).
// Cada sinal recebe um ID (S1, S2...) que o LLM deve citar como evidência (RF14).

import { checarTyposquatting } from './typosquat.js';
import { ehIP, plataformaDe } from './urls.js';

export function calcularSinais(urls) {
  const sinais = [];
  const add = (severidade, descricao, url) =>
    sinais.push({ id: `S${sinais.length + 1}`, severidade, descricao, url });

  for (const { url, diverge, exibido } of urls) {
    const host = url.hostname;
    const alvo = `${url.protocol}//${host}`;

    if (diverge) add('alta', `O texto do link mostra ${exibido}, mas o destino real é ${host}.`, alvo);

    const typo = checarTyposquatting(host);
    if (typo?.tipo === 'dominio_parecido') add('alta', `${typo.dominio} imita a marca "${typo.marca}".`, alvo);
    if (typo?.tipo === 'marca_em_dominio_nao_oficial') add('media', `${typo.dominio} usa a marca "${typo.marca}" fora dos domínios oficiais.`, alvo);

    if (host.split('.').some((p) => p.startsWith('xn--'))) add('media', `${host} usa caracteres internacionais (punycode), comuns em imitações visuais.`, alvo);
    if (ehIP(host)) add('media', `O link aponta para um endereço IP (${host}), não para um domínio.`, alvo);
    if (url.protocol === 'http:') add('baixa', `${host} não usa HTTPS.`, alvo);
    const plataforma = plataformaDe(host);
    if (plataforma) add('baixa', `${host} está hospedado na plataforma compartilhada ${plataforma}, que qualquer pessoa pode usar de graça.`, alvo);
  }
  return sinais;
}

// Sinais gerados pelo código a partir dos resultados das ferramentas (F1, F2...).
// A descrição é montada aqui, com os números reais, e não pelo LLM: não há como ele distorcê-los.
export function sinaisDeReputacao(observacoes) {
  const sinais = [];
  for (const o of observacoes) {
    if (!o.encontrado) continue;
    const total = o.maliciosos + o.suspeitos + o.inofensivos + o.sem_opiniao;
    const alvo = o.tipo === 'url' ? 'a URL' : `o domínio ${o.alvo}`;
    if (o.maliciosos > 0) {
      sinais.push({ id: o.id, severidade: o.maliciosos >= 3 ? 'alta' : 'media',
        descricao: `VirusTotal: ${o.maliciosos} de ${total} mecanismos classificam ${alvo} como maliciosa(o).` });
    } else if (o.suspeitos > 0) {
      sinais.push({ id: o.id, severidade: 'media',
        descricao: `VirusTotal: ${o.suspeitos} de ${total} mecanismos classificam ${alvo} como suspeita(o).` });
    }
  }
  return sinais;
}

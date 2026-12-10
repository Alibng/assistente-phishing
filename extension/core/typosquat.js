// Detecção de typosquatting e uso indevido de marca no domínio (RF07).
// Determinístico: o resultado não passa pelo LLM e não pode ser alterado por injeção (RNF03).

import { dominioRegistravel } from './urls.js';

// Marca -> domínios oficiais. Lista mantida no repositório; amplie conforme o público.
export const MARCAS = {
  correios: ['correios.com.br'],
  nubank: ['nubank.com.br'],
  itau: ['itau.com.br'],
  bradesco: ['bradesco.com.br'],
  santander: ['santander.com.br'],
  caixa: ['caixa.gov.br'],
  bancodobrasil: ['bb.com.br'],
  serasa: ['serasa.com.br'],
  mercadolivre: ['mercadolivre.com.br'],
  receita: ['gov.br'],
  detran: ['gov.br'],
  microsoft: ['microsoft.com', 'live.com', 'office.com'],
  google: ['google.com', 'google.com.br'],
  apple: ['apple.com'],
  amazon: ['amazon.com', 'amazon.com.br'],
  paypal: ['paypal.com'],
  netflix: ['netflix.com'],
  whatsapp: ['whatsapp.com'],
  instagram: ['instagram.com'],
};

// Troca de caracteres parecidos usada pelos golpistas (c0rreios, itaú -> itau).
function normalizar(s) {
  return s.normalize('NFD').replace(/[\u0300-\u036f]/g, '')
    .replace(/0/g, 'o').replace(/1/g, 'l').replace(/3/g, 'e')
    .replace(/4/g, 'a').replace(/5/g, 's').replace(/rn/g, 'm');
}

// Distância de Levenshtein: número mínimo de inserções, remoções ou trocas.
export function levenshtein(a, b) {
  let anterior = Array.from({ length: b.length + 1 }, (_, j) => j);
  for (let i = 1; i <= a.length; i++) {
    const atual = [i];
    for (let j = 1; j <= b.length; j++) {
      atual[j] = Math.min(anterior[j] + 1, atual[j - 1] + 1, anterior[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
    }
    anterior = atual;
  }
  return anterior[b.length];
}

// Retorna o sinal encontrado ou null.
export function checarTyposquatting(host) {
  const registravel = dominioRegistravel(host);
  const nome = registravel.split('.')[0];
  const brutos = [nome, ...nome.split('-')].map((t) => t.normalize('NFD').replace(/[\u0300-\u036f]/g, ''));

  for (const [marca, oficiais] of Object.entries(MARCAS)) {
    // Domínio oficial (ou subdomínio dele, como fazenda.gov.br) não é sinal.
    if (oficiais.some((o) => registravel === o || registravel.endsWith(`.${o}`))) return null;
    for (const bruto of brutos) {
      const token = normalizar(bruto);
      // Tolerância: 1 edição para marcas curtas, 2 para longas; marcas muito curtas exigem igualdade.
      const limite = marca.length < 5 ? 0 : marca.length < 9 ? 1 : 2;
      const dist = levenshtein(token, marca);
      if (dist <= limite) {
        // Igual à marca só depois de trocar 0->o, 1->l etc.? Então é imitação visual, não uso direto da marca.
        const imitacao = dist > 0 || bruto !== token;
        return { marca, dominio: registravel, tipo: imitacao ? 'dominio_parecido' : 'marca_em_dominio_nao_oficial' };
      }
    }
  }
  return null;
}

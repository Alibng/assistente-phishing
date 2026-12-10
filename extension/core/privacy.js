// Mascaramento de dados pessoais antes do envio ao LLM (RF10, LGPD).
// A ordem importa: CNPJ e CPF antes de telefone, para um não "engolir" o outro.

const REGRAS = [
  ['[EMAIL]', /[\w.+-]+@[\w-]+(?:\.[\w-]+)+/g],
  ['[CNPJ]', /\b\d{2}\.?\d{3}\.?\d{3}\/?\d{4}-?\d{2}\b/g],
  ['[CPF]', /\b\d{3}\.?\d{3}\.?\d{3}-?\d{2}\b/g],
  ['[TELEFONE]', /(?:\+?55\s?)?\(?\b\d{2}\)?\s?9?\d{4}[-\s]?\d{4}\b/g],
];

export function mascarar(texto) {
  return REGRAS.reduce((acc, [rotulo, regex]) => acc.replace(regex, rotulo), texto);
}

// "Desarma" URLs e domínios antes de enviá-los a terceiros: https://a.com -> hxxps://a[.]com.
// É a prática padrão para circular indicadores de ataque: o link deixa de ser clicável, e
// antivírus com inspeção HTTPS (ex.: Norton) não bloqueiam a requisição por conter uma URL maliciosa.
export function defangar(texto) {
  return texto
    .replace(/\bhttp(s?):\/\//gi, 'hxxp$1://')
    .replace(/\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b/gi, (dominio) => dominio.replace(/\./g, '[.]'));
}

// Exibe o resultado (RF16). Todo conteúdo vindo do LLM ou da página é inserido com
// textContent, nunca innerHTML: um texto malicioso não vira HTML/script na tela da extensão.

const ROTULOS = {
  nenhum_sinal: 'Nenhum sinal de risco encontrado', // nunca "seguro" (RNF16)
  indeterminado: 'Indeterminado',
  suspeito: 'Suspeito',
  malicioso: 'Malicioso',
};

const id = new URLSearchParams(location.search).get('id');
const raiz = document.getElementById('conteudo');

function el(tag, texto, classe) {
  const e = document.createElement(tag);
  if (texto) e.textContent = texto;
  if (classe) e.className = classe;
  return e;
}

function render(estado) {
  if (!estado || estado.status === 'analisando') return;
  raiz.replaceChildren();
  if (estado.status === 'erro') return raiz.append(el('p', estado.mensagem, 'aviso'));

  const r = estado.resultado;
  raiz.append(el('div', ROTULOS[r.veredito], `veredito ${r.veredito}`));
  r.avisos.forEach((a) => raiz.append(el('div', a, 'aviso')));

  raiz.append(el('h2', 'Sinais'));
  const lista = el('ul');
  if (!r.sinais.length) lista.append(el('li', 'Nenhum sinal identificado.'));
  r.sinais.forEach((s) => lista.append(el('li', `[${s.severidade}] ${s.descricao} — fonte: ${s.fonte}`)));
  raiz.append(lista);

  if (r.urls.length) {
    raiz.append(el('h2', 'URLs analisadas'));
    const ul = el('ul');
    r.urls.forEach((u) => ul.append(el('li', u))); // texto puro, não clicável (RNF01)
    raiz.append(ul);
  }

  // Trajetória do agente (RF13): o que ele decidiu investigar, em ordem.
  raiz.append(el('h2', 'Passos do agente'));
  const passos = el('ol');
  for (const p of r.trajetoria) {
    if (p.etapa === 'ferramenta') {
      const alvo = p.entrada?.url || p.entrada?.dominio || '';
      passos.append(el('li', p.erro ? `${p.ferramenta}: ${alvo} — falhou (${p.erro})` : `${p.ferramenta}: ${alvo} → ${p.id}`));
    } else if (p.etapa === 'llm' && p.erro) {
      passos.append(el('li', `LLM: falhou (${p.erro})`));
    } else if (p.etapa === 'llm' && p.escolheu?.includes('registrar_analise')) {
      passos.append(el('li', 'Concluiu a análise.'));
    } else if (p.etapa === 'limite' || p.etapa === 'fim') {
      passos.append(el('li', `Encerrado: ${p.motivo}.`));
    }
  }
  if (!passos.children.length) passos.append(el('li', 'Nenhum passo registrado.'));
  raiz.append(passos);

  const tokens = r.trajetoria.reduce((t, p) => t + (p.tokens ? p.tokens.entrada + p.tokens.saida : 0), 0);
  raiz.append(el('p', `MITRE ATT&CK: ${r.tecnica} · Modelo: ${r.modelo} · Prompt v${r.promptVersao} · ${tokens} tokens · Evidências removidas pelo verificador: ${r.evidenciasRemovidas}`, 'meta'));
}

chrome.storage.session.get(id).then((d) => render(d[id]));
chrome.storage.onChanged.addListener((mud, area) => {
  if (area === 'session' && mud[id]) render(mud[id].newValue);
});

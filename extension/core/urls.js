// Normalização e extração de URLs (RF03, RF04, RNF08).
// Módulo puro: não acessa rede nem APIs do navegador.

export const MAX_URLS = 5;

// Sufixos tratados como "públicos". Simplificação declarada: a Public Suffix List completa fica para
// uma versão futura. Inclui as plataformas de hospedagem compartilhada mais usadas em golpes: nelas,
// cada subdomínio é um site de um dono diferente (golpe.vercel.app nada tem a ver com vercel.app).
const SUFIXOS_PUBLICOS = new Set([
  'com.br', 'gov.br', 'org.br', 'net.br', 'edu.br', 'jus.br', 'leg.br', 'mil.br',
  'co.uk', 'org.uk', 'gov.uk', 'ac.uk', 'com.au', 'co.jp', 'com.ar', 'com.mx', 'co.in',
]);
export const PLATAFORMAS_COMPARTILHADAS = new Set([
  'vercel.app', 'netlify.app', 'github.io', 'pages.dev', 'workers.dev', 'web.app', 'firebaseapp.com',
  'herokuapp.com', 'onrender.com', 'appspot.com', 'azurewebsites.net', 'blogspot.com', 'wixsite.com',
  'weebly.com', 'glitch.me',
]);

// Desfaz a notação "defanged": hxxps://exemplo[.]com -> https://exemplo.com
export function refang(texto) {
  return texto
    .replace(/\bhxxp(s?):\/\//gi, 'http$1://')
    .replace(/\[\.\]|\(\.\)|\[dot\]/gi, '.')
    .replace(/\[:\]/g, ':');
}

// Converte texto em URL válida http(s); outros esquemas (javascript:, data:) são descartados.
export function parseUrl(bruto) {
  try {
    const url = new URL(refang(bruto.trim()));
    return ['http:', 'https:'].includes(url.protocol) ? url : null;
  } catch {
    return null;
  }
}

// Domínio registrável: a.exemplo.co.uk -> exemplo.co.uk; x.golpe.vercel.app -> golpe.vercel.app
export function dominioRegistravel(host) {
  const partes = host.toLowerCase().replace(/\.$/, '').split('.');
  if (partes.length <= 2 || ehIP(host)) return partes.join('.');
  const ultimosDois = partes.slice(-2).join('.');
  const sufixo = SUFIXOS_PUBLICOS.has(ultimosDois) || PLATAFORMAS_COMPARTILHADAS.has(ultimosDois);
  return partes.slice(sufixo ? -3 : -2).join('.');
}

// Plataforma compartilhada em que o host está hospedado, ou null.
export function plataformaDe(host) {
  const ultimosDois = host.toLowerCase().split('.').slice(-2).join('.');
  return PLATAFORMAS_COMPARTILHADAS.has(ultimosDois) && host.split('.').length > 2 ? ultimosDois : null;
}

export function ehIP(host) {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.startsWith('[');
}

// Versão segura para enviar a terceiros: sem query string nem fragmento (RNF08),
// porque parâmetros costumam carregar tokens e e-mails.
export function semParametros(url) {
  return `${url.protocol}//${url.host}${url.pathname}`;
}

// Encontra URLs (inclusive defanged) num texto livre.
export function extrairDoTexto(texto) {
  const padrao = /\b(?:https?:\/\/|www\.)[^\s<>"'()[\]]+/gi;
  return (refang(texto).match(padrao) || [])
    .map((u) => u.replace(/[.,;:!?]+$/, '')) // pontuação final da frase não faz parte da URL
    .map((u) => (u.startsWith('www.') ? `https://${u}` : u));
}

// Monta a lista final de URLs analisadas, priorizando links cujo texto
// exibido aponta para um domínio diferente do destino real (RF04).
export function selecionarUrls(texto, links = []) {
  const candidatos = new Map();

  for (const { texto: rotulo, href } of links) {
    const url = parseUrl(href);
    if (!url) continue;
    const exibida = parseUrl(extrairDoTexto(rotulo)[0] || '');
    const diverge = !!exibida && dominioRegistravel(exibida.hostname) !== dominioRegistravel(url.hostname);
    const chave = semParametros(url);
    if (!candidatos.has(chave) || diverge) {
      candidatos.set(chave, { url, diverge, exibido: diverge ? exibida.hostname : null });
    }
  }
  for (const bruto of extrairDoTexto(texto)) {
    const url = parseUrl(bruto);
    if (url && !candidatos.has(semParametros(url))) {
      candidatos.set(semParametros(url), { url, diverge: false, exibido: null });
    }
  }

  const ordenados = [...candidatos.values()].sort((a, b) => b.diverge - a.diverge);
  return { urls: ordenados.slice(0, MAX_URLS), ignoradas: Math.max(0, ordenados.length - MAX_URLS) };
}

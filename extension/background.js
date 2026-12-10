// Service worker: liga o menu de contexto ao pipeline de análise.
// Nada roda sem clique do usuário (RNF17): não há listeners de navegação nem content scripts permanentes.

import { analisar } from './core/analyze.js';
import { conversar, MODELOS } from './providers/anthropic.js';
import { criarFerramentasVT } from './core/tools/virustotal.js';

chrome.runtime.onInstalled.addListener(({ reason }) => {
  chrome.contextMenus.create({ id: 'link', title: 'Analisar link', contexts: ['link'] });
  chrome.contextMenus.create({ id: 'selecao', title: 'Analisar seleção', contexts: ['selection'] });
  if (reason === 'install') chrome.runtime.openOptionsPage(); // tela de boas-vindas (RF25)
});

chrome.action.onClicked.addListener(() => chrome.runtime.openOptionsPage());

chrome.contextMenus.onClicked.addListener(async (info, tab) => {
  const id = crypto.randomUUID();
  const salvar = (estado) => chrome.storage.session.set({ [id]: estado });

  await salvar({ status: 'analisando' });
  chrome.windows.create({ url: `ui/result.html?id=${id}`, type: 'popup', width: 480, height: 640 });

  try {
    const cfg = await chrome.storage.local.get(['chaveAnthropic', 'chaveVirusTotal', 'modelo', 'consentimento']);
    if (!cfg.consentimento || !cfg.chaveAnthropic) {
      throw new Error('Configure a chave e confirme a leitura do aviso nas opções da extensão.');
    }

    const entrada = info.menuItemId === 'link'
      ? { texto: '', links: [{ texto: '', href: info.linkUrl }] }
      : await lerSelecao(tab.id, info);

    const modelo = cfg.modelo || MODELOS[0];
    const resultado = await analisar(entrada, {
      modelo,
      conversar: (args) => conversar({ ...args, chave: cfg.chaveAnthropic, modelo }),
      // Sem chave do VirusTotal, o agente trabalha sem ferramentas de reputação (chave opcional).
      ferramentasPara: ({ urls, dominios }) =>
        cfg.chaveVirusTotal ? criarFerramentasVT({ chave: cfg.chaveVirusTotal, urls, dominios }) : [],
    });
    await salvar({ status: 'pronto', resultado });
  } catch (e) {
    await salvar({ status: 'erro', mensagem: e.message });
  }
});

// Lê só a seleção, só agora, só no frame clicado (activeTab). Se o frame não permitir
// (iframe de outra origem), usa o texto que o próprio menu fornece, sem os links.
async function lerSelecao(tabId, info) {
  try {
    const [{ result }] = await chrome.scripting.executeScript({
      target: { tabId, frameIds: [info.frameId ?? 0] },
      func: extrairSelecaoNaPagina,
    });
    if (result) return result;
  } catch { /* cai no fallback abaixo */ }
  return { texto: info.selectionText || '', links: [] };
}

// Executada DENTRO da página: precisa ser autocontida (sem imports nem variáveis externas).
function extrairSelecaoNaPagina() {
  const sel = window.getSelection();
  if (!sel || sel.isCollapsed) return null;

  const links = [];
  for (let i = 0; i < sel.rangeCount; i++) {
    const range = sel.getRangeAt(i);
    const no = range.commonAncestorContainer;
    const raiz = no.nodeType === Node.ELEMENT_NODE ? no : no.parentElement;
    const anchors = [raiz.closest('a[href]'), ...raiz.querySelectorAll('a[href]')].filter(Boolean);
    for (const a of anchors) {
      if (range.intersectsNode(a)) links.push({ texto: a.textContent.trim().slice(0, 200), href: a.href });
    }
  }
  return { texto: sel.toString().slice(0, 8000), links: links.slice(0, 50) };
}

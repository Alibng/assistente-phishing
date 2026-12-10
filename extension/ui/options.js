// Tela de configurações e boas-vindas (RF24, RF25).
// As chaves nunca são exibidas por inteiro nem registradas em log (RNF05).

import { MODELOS, testarChave } from '../providers/anthropic.js';
import { testarChaveVT } from '../core/tools/virustotal.js';

const $ = (id) => document.getElementById(id);
const status = (msg) => { $('status').textContent = msg; };
const mascarada = (k) => (k ? `(salva: ${k.slice(0, 7)}…${k.slice(-4)})` : '(nenhuma salva)');

MODELOS.forEach((m) => $('modelo').append(new Option(m, m)));

async function carregar() {
  const cfg = await chrome.storage.local.get(['chaveAnthropic', 'chaveVirusTotal', 'modelo', 'consentimento']);
  $('consentimento').checked = !!cfg.consentimento;
  $('modelo').value = cfg.modelo || MODELOS[0];
  $('chaveAtual').textContent = mascarada(cfg.chaveAnthropic);
  $('chaveVTAtual').textContent = mascarada(cfg.chaveVirusTotal);
}

$('salvar').onclick = async () => {
  const chave = $('chave').value.trim();
  const chaveVT = $('chaveVT').value.trim();
  if (chave && !chave.startsWith('sk-ant-')) return status('Formato da chave da Anthropic não reconhecido.');
  if (chaveVT && !/^[A-Za-z0-9]{32,128}$/.test(chaveVT)) return status('Formato da chave do VirusTotal não reconhecido.');

  const dados = { modelo: $('modelo').value, consentimento: $('consentimento').checked };
  if (chave) dados.chaveAnthropic = chave; // storage.local, nunca storage.sync (RNF05)
  if (chaveVT) dados.chaveVirusTotal = chaveVT;
  await chrome.storage.local.set(dados);
  $('chave').value = '';
  $('chaveVT').value = '';
  status('Salvo.');
  carregar();
};

// Botões "Testar" e "Remover" das duas chaves.
function ligarBotoes({ campo, testar, remover, nome, funcaoTeste }) {
  $(testar).onclick = async () => {
    const { [campo]: chave } = await chrome.storage.local.get(campo);
    if (!chave) return status(`Salve a chave ${nome} antes de testar.`);
    status(`Testando ${nome}…`);
    try {
      await funcaoTeste(chave);
      status(`Chave ${nome} válida.`);
    } catch (e) {
      status(e.message);
    }
  };
  $(remover).onclick = async () => {
    await chrome.storage.local.remove(campo);
    status(`Chave ${nome} removida.`);
    carregar();
  };
}

ligarBotoes({ campo: 'chaveAnthropic', testar: 'testar', remover: 'remover', nome: 'da Anthropic',
  funcaoTeste: (k) => testarChave(k, $('modelo').value) });
ligarBotoes({ campo: 'chaveVirusTotal', testar: 'testarVT', remover: 'removerVT', nome: 'do VirusTotal',
  funcaoTeste: (k) => testarChaveVT(k) });

carregar();

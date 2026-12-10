// Esquema da resposta do LLM (RF14) e validador (RNF19).
// O validador é escrito à mão para não depender de bibliotecas: menos código de terceiros na extensão.

export const VEREDITOS = ['nenhum_sinal', 'suspeito', 'malicioso', 'indeterminado'];
export const SEVERIDADES = ['baixa', 'media', 'alta'];
export const TIPOS_EVIDENCIA = ['sinal', 'ferramenta', 'texto'];
export const TECNICAS = ['T1566.001', 'T1566.002', 'T1566.003', 'T1566.004', 'nenhuma'];

// Esquema enviado ao provedor (structured outputs). A API não aceita limites como maxLength,
// por isso eles ficam no validador abaixo, que roda em código depois da resposta.
export const ESQUEMA = {
  type: 'object',
  additionalProperties: false,
  required: ['veredito', 'sinais', 'tecnica_mitre'],
  properties: {
    veredito: { type: 'string', enum: VEREDITOS },
    tecnica_mitre: { type: 'string', enum: TECNICAS },
    sinais: {
      type: 'array',
      items: {
        type: 'object',
        additionalProperties: false,
        required: ['descricao', 'severidade', 'evidencia'],
        properties: {
          descricao: { type: 'string' },
          severidade: { type: 'string', enum: SEVERIDADES },
          evidencia: {
            type: 'object',
            additionalProperties: false,
            required: ['tipo', 'ref'],
            properties: {
              tipo: { type: 'string', enum: TIPOS_EVIDENCIA },
              // "sinal": ID de sinal determinístico (S1). "ferramenta": ID de resultado de ferramenta (F1).
              // "texto": trecho copiado literalmente do conteúdo.
              ref: { type: 'string' },
            },
          },
        },
      },
    },
  },
};

const ehTexto = (v, max) => typeof v === 'string' && v.length > 0 && v.length <= max;

// Retorna a lista de erros; lista vazia = resposta válida.
export function validar(r) {
  const erros = [];
  if (!r || typeof r !== 'object') return ['resposta não é um objeto'];
  if (!VEREDITOS.includes(r.veredito)) erros.push('veredito inválido');
  if (!TECNICAS.includes(r.tecnica_mitre)) erros.push('tecnica_mitre inválida');
  if (!Array.isArray(r.sinais) || r.sinais.length > 5) return [...erros, 'sinais inválidos'];

  r.sinais.forEach((s, i) => {
    if (!ehTexto(s?.descricao, 300)) erros.push(`sinais[${i}].descricao inválida`);
    if (!SEVERIDADES.includes(s?.severidade)) erros.push(`sinais[${i}].severidade inválida`);
    if (!TIPOS_EVIDENCIA.includes(s?.evidencia?.tipo) || !ehTexto(s?.evidencia?.ref, 300)) {
      erros.push(`sinais[${i}].evidencia inválida`);
    }
  });
  return erros;
}

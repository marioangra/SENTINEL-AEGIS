import { useEffect, useRef, useState } from 'react';
import { Send, Trash2 } from 'lucide-react';
import type { ChatMessage } from '../types';

interface ChatTabProps {
  messages: ChatMessage[];
  hasAiService: boolean;
  onSend: (message: string) => Promise<void>;
  onClear: () => Promise<void>;
  sending: boolean;
}

const QUICK_PROMPTS = [
  'aprender: Quero respostas curtas e diretas',
  'bloquear site anuncios-exemplo.com',
  'Como proteger meu computador contra conexões suspeitas?',
  'Explique como funciona o arquivo HOSTS no Windows',
];

export function ChatTab({ messages, hasAiService, onSend, onClear, sending }: ChatTabProps) {
  const [input, setInput] = useState('');
  const endRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    endRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [messages.length, sending]);

  const handleSubmit = async (e?: React.FormEvent) => {
    e?.preventDefault();
    const text = input.trim();
    if (!text || sending) return;
    setInput('');
    await onSend(text);
  };

  return (
    <div className="bg-[#111827] border border-slate-800/80 rounded-xl flex flex-col h-[calc(100vh-11rem)] min-h-[520px] max-h-[780px] overflow-hidden">
      {/* Header */}
      <div className="px-6 py-4 border-b border-slate-800/80 flex items-center justify-between gap-4">
        <div className="min-w-0">
          <h2 className="text-lg font-semibold text-slate-100">Assistente SENTINEL-AEGIS</h2>
          <p className="text-[13px] text-slate-400 mt-0.5 truncate">
            {hasAiService ? 'IA conectada no servidor' : 'Modo offline (comandos rápidos ativos)'}
            {' · '}
            Comandos: <span className="font-mono text-slate-300">aprender: regra</span>
            {' · '}
            <span className="font-mono text-slate-300">bloquear site dominio.com</span>
          </p>
        </div>
        <button
          type="button"
          onClick={() => void onClear()}
          className="h-9 px-3.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs font-medium text-slate-300 hover:text-white inline-flex items-center gap-1.5 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
        >
          <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
          Limpar conversa
        </button>
      </div>

      {/* Messages area */}
      <div className="flex-1 overflow-y-auto px-6 py-5 space-y-4 bg-[#0B1120]/50">
        {messages.map((msg) => {
          const isUser = msg.role === 'user';
          return (
            <div key={msg.id} className={`flex flex-col ${isUser ? 'items-end' : 'items-start'}`}>
              <div className="text-[11px] text-slate-500 mb-1 flex items-center gap-1.5 font-mono tabular-nums">
                <span>{isUser ? 'Você' : 'Assistente'}</span>
                <span aria-hidden="true">·</span>
                <span>{msg.time}</span>
              </div>
              <div
                className={`max-w-[85%] rounded-xl px-4 py-3 text-[14px] leading-relaxed whitespace-pre-wrap break-words ${
                  isUser
                    ? 'bg-[#38BDF8]/15 text-slate-100 border border-[#38BDF8]/30'
                    : 'bg-[#111827] text-slate-200 border border-slate-800'
                }`}
              >
                {msg.text}
              </div>
            </div>
          );
        })}
        {sending && (
          <div className="flex flex-col items-start">
            <div className="text-[11px] text-slate-500 mb-1">Assistente</div>
            <div className="bg-[#111827] border border-slate-800 rounded-xl px-4 py-3 text-sm text-slate-400">
              Processando resposta...
            </div>
          </div>
        )}
        <div ref={endRef} />
      </div>

      {/* Quick prompts bar */}
      <div className="px-6 pt-3 pb-2 border-t border-slate-800/80 bg-[#111827] flex items-center gap-2 overflow-x-auto">
        <span className="text-xs text-slate-500 shrink-0">Atalhos:</span>
        {QUICK_PROMPTS.map((prompt) => (
          <button
            key={prompt}
            type="button"
            onClick={() => setInput(prompt)}
            className="text-xs text-slate-300 hover:text-white bg-slate-800/70 hover:bg-slate-800 border border-slate-700/70 px-3 py-1.5 rounded-lg whitespace-nowrap shrink-0 transition-colors cursor-pointer"
          >
            {prompt}
          </button>
        ))}
      </div>

      {/* Composer */}
      <form onSubmit={(e) => void handleSubmit(e)} className="px-6 pb-5 pt-2 bg-[#111827] flex gap-2.5">
        <input
          type="text"
          maxLength={2000}
          value={input}
          onChange={(e) => setInput(e.target.value)}
          placeholder="Escreva sua pergunta ou comando rápido..."
          className="flex-1 h-11 rounded-lg bg-[#0B1120] border border-slate-700/80 px-4 text-sm text-slate-100 placeholder:text-slate-500 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#38BDF8]"
        />
        <button
          type="submit"
          disabled={sending || !input.trim()}
          className="h-11 px-5 rounded-lg bg-[#38BDF8] hover:bg-[#7DD3FC] disabled:opacity-50 text-sm font-semibold text-[#082F49] transition-colors inline-flex items-center gap-2 whitespace-nowrap shrink-0 cursor-pointer"
        >
          <Send className="w-4 h-4" aria-hidden="true" />
          Enviar
        </button>
      </form>
    </div>
  );
}

import { useEffect, useState } from 'react';
import { Download, FileCode, Plus, Search, Trash2, Upload } from 'lucide-react';
import type { DesktopFileInfo, LearnedNote } from '../types';

interface RulesBackupTabProps {
  notes: LearnedNote[];
  onAddNote: (note: string) => Promise<void>;
  onDeleteNote: (id: string) => Promise<void>;
  onClearNotes: () => Promise<void>;
  onImportBackup: (data: unknown) => Promise<void>;
}

export function RulesBackupTab({
  notes,
  onAddNote,
  onDeleteNote,
  onClearNotes,
  onImportBackup,
}: RulesBackupTabProps) {
  const [noteInput, setNoteInput] = useState('');
  const [search, setSearch] = useState('');
  const [desktopFiles, setDesktopFiles] = useState<DesktopFileInfo[]>([]);

  useEffect(() => {
    let active = true;
    fetch('/api/desktop_files')
      .then((r) => r.json())
      .then((d: { files?: DesktopFileInfo[] }) => {
        if (active && Array.isArray(d.files)) setDesktopFiles(d.files);
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, []);

  const filteredNotes = notes.filter((n) =>
    search.trim() ? n.note.toLowerCase().includes(search.trim().toLowerCase()) : true
  );

  const handleAdd = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!noteInput.trim()) return;
    await onAddNote(noteInput.trim());
    setNoteInput('');
  };

  const handleFileImport = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    if (file.size > 512 * 1024) {
      await onImportBackup({ __oversized: true });
      e.target.value = '';
      return;
    }
    try {
      const text = await file.text();
      const parsed: unknown = JSON.parse(text);
      await onImportBackup(parsed);
    } catch {
      await onImportBackup(null);
    }
    e.target.value = '';
  };

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Learned Rules */}
        <section className="lg:col-span-7 bg-[#111827] border border-slate-800/80 rounded-xl p-6 space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-3 pb-4 border-b border-slate-800/80">
            <div>
              <h2 className="text-lg font-semibold text-slate-100">Regras aprendidas</h2>
              <p className="text-[13px] text-slate-400 mt-0.5 font-mono tabular-nums">
                {notes.length} {notes.length === 1 ? 'regra salva' : 'regras salvas'} na memória
                contínua
              </p>
            </div>
            {notes.length > 0 && (
              <button
                type="button"
                onClick={() => void onClearNotes()}
                className="h-9 px-3.5 rounded-lg bg-[#DC2626]/15 hover:bg-[#DC2626]/25 border border-[#DC2626]/40 text-xs font-medium text-[#FCA5A5] transition-colors inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 cursor-pointer"
              >
                <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                Limpar tudo
              </button>
            )}
          </div>

          <form onSubmit={(e) => void handleAdd(e)} className="flex gap-2">
            <input
              type="text"
              value={noteInput}
              onChange={(e) => setNoteInput(e.target.value)}
              placeholder="Ex.: Quero respostas curtas e diretas"
              className="flex-1 min-w-0 h-11 rounded-lg bg-[#0B1120] border border-slate-700/80 px-3.5 text-sm text-slate-100 placeholder:text-slate-500 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#38BDF8]"
            />
            <button
              type="submit"
              disabled={!noteInput.trim()}
              className="h-11 px-4 rounded-lg bg-[#38BDF8] hover:bg-[#7DD3FC] disabled:opacity-50 text-sm font-semibold text-[#082F49] transition-colors inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Plus className="w-4 h-4" aria-hidden="true" />
              Salvar Regra
            </button>
          </form>

          {notes.length > 3 && (
            <div className="relative">
              <Search
                className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2"
                aria-hidden="true"
              />
              <input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Buscar regra salva..."
                className="w-full h-9 pl-9 pr-3 rounded-lg bg-[#0B1120] border border-slate-800 text-sm text-slate-100 placeholder:text-slate-500 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#38BDF8]"
              />
            </div>
          )}

          {filteredNotes.length === 0 ? (
            <div className="py-10 text-center border border-dashed border-slate-800 rounded-lg">
              <p className="text-sm text-slate-400">
                {notes.length === 0
                  ? 'Você ainda não adicionou nenhuma regra personalizada.'
                  : 'Nenhuma regra corresponde à busca.'}
              </p>
            </div>
          ) : (
            <ul className="divide-y divide-slate-800/80 border-t border-b border-slate-800/80 max-h-[380px] overflow-y-auto">
              {filteredNotes.map((n) => (
                <li key={n.id} className="py-3.5 flex items-start justify-between gap-4">
                  <div className="min-w-0 flex-1">
                    <div className="text-[11px] text-slate-500 font-mono tabular-nums mb-1">
                      {n.category}
                      {' · '}
                      {n.time}
                    </div>
                    <div className="text-sm text-slate-200 break-words leading-relaxed">
                      {n.note}
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => void onDeleteNote(n.id)}
                    className="h-8 px-2.5 rounded-md text-xs font-medium text-slate-400 hover:text-[#FCA5A5] hover:bg-[#DC2626]/10 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                  >
                    Apagar
                  </button>
                </li>
              ))}
            </ul>
          )}
        </section>

        {/* Backup & Desktop Scripts */}
        <div className="lg:col-span-5 space-y-6">
          <section className="bg-[#111827] border border-slate-800/80 rounded-xl p-6 space-y-4">
            <div className="pb-4 border-b border-slate-800/80">
              <h2 className="text-lg font-semibold text-slate-100">Backup JSON</h2>
              <p className="text-[13px] text-slate-400 mt-1">
                Exporte e importe configurações, domínios e regras em formato compatível com o
                SENTINEL-AEGIS v7.0 desktop.
              </p>
            </div>
            <div className="flex flex-col sm:flex-row gap-2.5">
              <a
                href="/api/export_backup"
                className="flex-1 h-11 px-4 rounded-lg bg-[#38BDF8] hover:bg-[#7DD3FC] text-sm font-semibold text-[#082F49] transition-colors inline-flex items-center justify-center gap-2 whitespace-nowrap"
              >
                <Download className="w-4 h-4" aria-hidden="true" />
                Exportar Backup
              </a>
              <label className="flex-1 h-11 px-4 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-sm font-medium text-slate-100 transition-colors inline-flex items-center justify-center gap-2 cursor-pointer whitespace-nowrap">
                <Upload className="w-4 h-4 text-[#38BDF8]" aria-hidden="true" />
                Importar Backup
                <input
                  type="file"
                  accept=".json,application/json"
                  className="hidden"
                  onChange={(e) => void handleFileImport(e)}
                />
              </label>
            </div>
          </section>

          <section className="bg-[#111827] border border-slate-800/80 rounded-xl p-6 space-y-4">
            <div className="pb-4 border-b border-slate-800/80">
              <h2 className="text-lg font-semibold text-slate-100">Pacote Desktop Windows</h2>
              <p className="text-[13px] text-slate-400 mt-1">
                O painel web funciona no <strong className="text-slate-200">PC e Android</strong>. Os
                arquivos abaixo são <strong className="text-slate-200">exclusivos para Windows</strong>{' '}
                (incluindo a versão Python endurecida e o instalador atualizado).
              </p>
            </div>
            <ul className="divide-y divide-slate-800/80">
              {desktopFiles.map((file) => (
                <li key={file.id} className="py-3 flex items-center justify-between gap-3">
                  <div className="min-w-0 flex-1 flex items-start gap-2.5">
                    <FileCode
                      className="w-4 h-4 text-[#38BDF8] mt-0.5 shrink-0"
                      aria-hidden="true"
                    />
                    <div className="min-w-0">
                      <div className="text-sm font-mono text-slate-200 truncate">{file.label}</div>
                      <div className="text-xs text-slate-400 mt-0.5">{file.description}</div>
                    </div>
                  </div>
                  <a
                    href={`/api/download_desktop/${encodeURIComponent(file.id)}`}
                    className="h-8 px-3 rounded-md bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs font-medium text-slate-200 inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 transition-colors"
                  >
                    <Download className="w-3.5 h-3.5" aria-hidden="true" />
                    Baixar
                  </a>
                </li>
              ))}
            </ul>
          </section>
        </div>
      </div>
    </div>
  );
}

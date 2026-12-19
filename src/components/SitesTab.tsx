import { useEffect, useRef, useState } from 'react';
import {
  Download,
  FolderOpen,
  RefreshCw,
  RotateCcw,
  Search,
  ShieldBan,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import type { BlockedDomainItem, SentinelEvent } from '../types';

interface SitesTabProps {
  domainsBlocked: number;
  builtinCount: number;
  onlineCount: number;
  customCount: number;
  trustedDomains: string[];
  trustedDirs: string[];
  events: SentinelEvent[];
  onBlockDomain: (domain: string) => Promise<void>;
  onUnblockDomain: (domain: string) => Promise<void>;
  onAddTrustedDomain: (domain: string) => Promise<void>;
  onRemoveTrustedDomain: (domain: string) => Promise<void>;
  onAddTrustedDir: (folder: string) => Promise<void>;
  onRemoveTrustedDir: (folder: string) => Promise<void>;
  onUpdateBlocklist: () => Promise<void>;
  onRestoreHosts: () => Promise<void>;
  updatingList: boolean;
  refreshToken: number;
}

export function SitesTab({
  domainsBlocked,
  builtinCount,
  onlineCount,
  customCount,
  trustedDomains,
  trustedDirs,
  events,
  onBlockDomain,
  onUnblockDomain,
  onAddTrustedDomain,
  onRemoveTrustedDomain,
  onAddTrustedDir,
  onRemoveTrustedDir,
  onUpdateBlocklist,
  onRestoreHosts,
  updatingList,
  refreshToken,
}: SitesTabProps) {
  const [blockInput, setBlockInput] = useState('');
  const [trustInput, setTrustInput] = useState('');
  const [dirInput, setDirInput] = useState('');
  const [searchQuery, setSearchQuery] = useState('');
  const [sourceFilter, setSourceFilter] = useState<'all' | 'manual' | 'padrao' | 'online'>('all');
  const [domainItems, setDomainItems] = useState<BlockedDomainItem[]>([]);
  const [domainTotal, setDomainTotal] = useState(0);
  const [loadingDomains, setLoadingDomains] = useState(false);
  const folderInputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    let active = true;
    const loadDomains = async () => {
      setLoadingDomains(true);
      try {
        const params = new URLSearchParams({
          q: searchQuery.trim(),
          source: sourceFilter,
        });
        const resp = await fetch(`/api/domains?${params.toString()}`);
        if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
        const data = (await resp.json()) as { total: number; items: BlockedDomainItem[] };
        if (active) {
          setDomainItems(Array.isArray(data.items) ? data.items : []);
          setDomainTotal(typeof data.total === 'number' ? data.total : 0);
        }
      } catch {
        if (active) {
          setDomainItems([]);
          setDomainTotal(0);
        }
      } finally {
        if (active) setLoadingDomains(false);
      }
    };
    const timer = setTimeout(() => void loadDomains(), 150);
    return () => {
      active = false;
      clearTimeout(timer);
    };
  }, [searchQuery, sourceFilter, refreshToken, domainsBlocked]);

  const handlePickFolder = async () => {
    const win = window as Window & {
      showDirectoryPicker?: () => Promise<{ name: string }>;
    };
    if (typeof win.showDirectoryPicker === 'function') {
      try {
        const handle = await win.showDirectoryPicker();
        if (handle?.name) {
          await onAddTrustedDir(handle.name);
        }
        return;
      } catch {
        // User canceled picker or iframe blocked showDirectoryPicker -> fallback below
      }
    }
    folderInputRef.current?.click();
  };

  const handleFallbackFolder = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const files = e.target.files;
    if (!files || files.length === 0) return;
    const relPath = (files[0] as File & { webkitRelativePath?: string }).webkitRelativePath || '';
    const folderName = relPath.split('/')[0];
    if (folderName) {
      await onAddTrustedDir(folderName);
    }
    e.target.value = '';
  };

  const handleBlock = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!blockInput.trim()) return;
    await onBlockDomain(blockInput.trim());
    setBlockInput('');
  };

  const handleTrust = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!trustInput.trim()) return;
    await onAddTrustedDomain(trustInput.trim());
    setTrustInput('');
  };

  const handleDir = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!dirInput.trim()) return;
    await onAddTrustedDir(dirInput.trim());
    setDirInput('');
  };

  const sourceLabel = (src: BlockedDomainItem['source']) => {
    if (src === 'manual') return 'Manual';
    if (src === 'online') return 'Lista online';
    return 'Padrão';
  };

  const severityClass = (sev: SentinelEvent['severity']) => {
    if (sev === 'CRITICO') return 'text-[#F87171]';
    if (sev === 'ALTO') return 'text-[#FBBF24]';
    return 'text-slate-400';
  };

  return (
    <div className="space-y-6">
      {/* Summary & Primary Blocklist Actions */}
      <section className="bg-[#111827] border border-slate-800/80 rounded-xl p-6">
        <div className="flex flex-wrap items-start justify-between gap-4 pb-5 border-b border-slate-800/80">
          <div>
            <h2 className="text-lg font-semibold text-slate-100">Bloqueador DNS & Anúncios</h2>
            <p className="text-[13px] text-slate-400 mt-1 font-mono tabular-nums">
              {domainsBlocked.toLocaleString('pt-BR')} ativos
              {' · '}
              {builtinCount} padrão
              {' · '}
              {onlineCount.toLocaleString('pt-BR')} online
              {' · '}
              {customCount} manuais
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              disabled={updatingList}
              onClick={() => void onUpdateBlocklist()}
              className="h-10 px-4 rounded-lg bg-[#38BDF8] hover:bg-[#7DD3FC] disabled:opacity-60 text-sm font-semibold text-[#082F49] transition-colors inline-flex items-center gap-2 whitespace-nowrap shrink-0 cursor-pointer"
            >
              <RefreshCw
                className={`w-4 h-4 ${updatingList ? 'animate-spin' : ''}`}
                aria-hidden="true"
              />
              {updatingList ? 'Atualizando...' : 'Atualizar Lista Online'}
            </button>
            <a
              href="/api/export_hosts"
              className="h-10 px-4 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-sm font-medium text-slate-100 transition-colors inline-flex items-center gap-2 whitespace-nowrap shrink-0"
            >
              <Download className="w-4 h-4 text-[#38BDF8]" aria-hidden="true" />
              Baixar HOSTS
            </a>
            <button
              type="button"
              onClick={() => void onRestoreHosts()}
              className="h-10 px-4 rounded-lg bg-[#DC2626]/15 hover:bg-[#DC2626]/25 border border-[#DC2626]/40 text-sm font-medium text-[#FCA5A5] transition-colors inline-flex items-center gap-2 whitespace-nowrap shrink-0 cursor-pointer"
            >
              <RotateCcw className="w-4 h-4" aria-hidden="true" />
              Restaurar Padrão
            </button>
          </div>
        </div>

        {/* Inputs Grid */}
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-5 pt-5">
          <form onSubmit={(e) => void handleBlock(e)} className="space-y-2">
            <label htmlFor="block-dom" className="block text-sm font-medium text-slate-200">
              Bloquear site
            </label>
            <div className="flex gap-2">
              <input
                id="block-dom"
                type="text"
                maxLength={253}
                value={blockInput}
                onChange={(e) => setBlockInput(e.target.value)}
                placeholder="ex.: anuncios.com"
                className="flex-1 min-w-0 h-10 rounded-lg bg-[#0B1120] border border-slate-700/80 px-3 text-sm font-mono text-slate-100 placeholder:text-slate-500 placeholder:font-sans focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#38BDF8]"
              />
              <button
                type="submit"
                className="h-10 px-4 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-sm font-medium text-slate-100 inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 cursor-pointer"
              >
                <ShieldBan className="w-4 h-4 text-[#F87171]" aria-hidden="true" />
                Bloquear
              </button>
            </div>
          </form>

          <form onSubmit={(e) => void handleTrust(e)} className="space-y-2">
            <label htmlFor="trust-dom" className="block text-sm font-medium text-slate-200">
              Liberar site confiável
            </label>
            <div className="flex gap-2">
              <input
                id="trust-dom"
                type="text"
                maxLength={253}
                value={trustInput}
                onChange={(e) => setTrustInput(e.target.value)}
                placeholder="ex.: meusite.com"
                className="flex-1 min-w-0 h-10 rounded-lg bg-[#0B1120] border border-slate-700/80 px-3 text-sm font-mono text-slate-100 placeholder:text-slate-500 placeholder:font-sans focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#38BDF8]"
              />
              <button
                type="submit"
                className="h-10 px-4 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-sm font-medium text-slate-100 inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 cursor-pointer"
              >
                <ShieldCheck className="w-4 h-4 text-[#4ADE80]" aria-hidden="true" />
                Liberar
              </button>
            </div>
          </form>

          <form onSubmit={(e) => void handleDir(e)} className="space-y-2">
            <label htmlFor="trust-dir" className="block text-sm font-medium text-slate-200">
              Liberar pasta de projeto
            </label>
            <div className="flex gap-2">
              <input
                id="trust-dir"
                type="text"
                maxLength={260}
                value={dirInput}
                onChange={(e) => setDirInput(e.target.value)}
                placeholder="ex.: C:\MeusProjetos"
                className="flex-1 min-w-0 h-10 rounded-lg bg-[#0B1120] border border-slate-700/80 px-3 text-sm font-mono text-slate-100 placeholder:text-slate-500 placeholder:font-sans focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#38BDF8]"
              />
              <button
                type="submit"
                className="h-10 px-3.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-sm font-medium text-slate-100 whitespace-nowrap shrink-0 cursor-pointer"
              >
                Liberar
              </button>
              <button
                type="button"
                onClick={() => void handlePickFolder()}
                title="Escolher Pasta"
                aria-label="Escolher Pasta"
                className="h-10 px-3 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-100 inline-flex items-center justify-center shrink-0 cursor-pointer"
              >
                <FolderOpen className="w-4 h-4 text-[#38BDF8]" aria-hidden="true" />
              </button>
              <input
                ref={folderInputRef}
                type="file"
                className="hidden"
                webkitdirectory=""
                onChange={(e) => void handleFallbackFolder(e)}
              />
            </div>
          </form>
        </div>

        {/* Trusted Lists */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 pt-6 mt-6 border-t border-slate-800/80">
          <div>
            <h3 className="text-sm font-semibold text-slate-200 mb-2">
              Sites liberados ({trustedDomains.length})
            </h3>
            {trustedDomains.length === 0 ? (
              <p className="text-xs text-slate-500">Nenhum site liberado ainda.</p>
            ) : (
              <ul className="divide-y divide-slate-800/80 border-t border-b border-slate-800/80 max-h-40 overflow-y-auto">
                {trustedDomains.map((dom) => (
                  <li key={dom} className="flex items-center justify-between gap-2 py-2 text-sm">
                    <span className="font-mono text-slate-200 truncate">{dom}</span>
                    <button
                      type="button"
                      onClick={() => void onRemoveTrustedDomain(dom)}
                      aria-label={`Remover ${dom}`}
                      className="text-xs text-slate-400 hover:text-[#FCA5A5] p-1 cursor-pointer"
                    >
                      <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </div>

          <div>
            <h3 className="text-sm font-semibold text-slate-200 mb-2">
              Pastas confiáveis ({trustedDirs.length})
            </h3>
            {trustedDirs.length === 0 ? (
              <p className="text-xs text-slate-500">Nenhuma pasta liberada ainda.</p>
            ) : (
              <ul className="divide-y divide-slate-800/80 border-t border-b border-slate-800/80 max-h-40 overflow-y-auto">
                {trustedDirs.map((dir) => (
                  <li key={dir} className="flex items-center justify-between gap-2 py-2 text-sm">
                    <span className="font-mono text-slate-200 truncate">{dir}</span>
                    <button
                      type="button"
                      onClick={() => void onRemoveTrustedDir(dir)}
                      aria-label={`Remover ${dir}`}
                      className="text-xs text-slate-400 hover:text-[#FCA5A5] p-1 cursor-pointer"
                    >
                      <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>
      </section>

      {/* Searchable Blocked Domains Table + Activity Log */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        <section className="xl:col-span-7 bg-[#111827] border border-slate-800/80 rounded-xl overflow-hidden">
          <div className="p-5 border-b border-slate-800/80 flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-base font-semibold text-slate-100">Domínios bloqueados</h2>
              <p className="text-xs text-slate-400 mt-0.5 font-mono tabular-nums">
                Exibindo {domainItems.length} de {domainTotal.toLocaleString('pt-BR')} resultados
              </p>
            </div>
            <div className="flex items-center gap-1 bg-[#0B1120] p-1 rounded-lg border border-slate-800">
              {(
                [
                  { id: 'all', label: 'Todos' },
                  { id: 'manual', label: 'Manuais' },
                  { id: 'padrao', label: 'Padrão' },
                  { id: 'online', label: 'Online' },
                ] as const
              ).map((item) => (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setSourceFilter(item.id)}
                  className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    sourceFilter === item.id
                      ? 'bg-[#38BDF8] text-[#082F49]'
                      : 'text-slate-400 hover:text-slate-100'
                  }`}
                >
                  {item.label}
                </button>
              ))}
            </div>
          </div>

          <div className="px-5 py-3 border-b border-slate-800/80 bg-[#0B1120]/40">
            <div className="relative">
              <Search
                className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2"
                aria-hidden="true"
              />
              <input
                type="text"
                maxLength={100}
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Filtrar por domínio..."
                className="w-full h-9 pl-9 pr-3 rounded-lg bg-[#0B1120] border border-slate-800 text-sm text-slate-100 placeholder:text-slate-500 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#38BDF8]"
              />
            </div>
          </div>

          <div className="max-h-[380px] overflow-y-auto">
            {loadingDomains && domainItems.length === 0 ? (
              <div className="p-6 text-sm text-slate-400">Carregando lista de domínios...</div>
            ) : domainItems.length === 0 ? (
              <div className="p-6 text-sm text-slate-400">
                Nenhum domínio encontrado com esse filtro.
              </div>
            ) : (
              <table className="w-full text-left border-collapse">
                <thead className="sticky top-0 bg-[#111827] border-b border-slate-800 text-xs text-slate-400">
                  <tr>
                    <th className="py-2.5 px-5 font-medium">Domínio</th>
                    <th className="py-2.5 px-3 font-medium">Origem</th>
                    <th className="py-2.5 px-5 font-medium text-right">Ação</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70 text-sm">
                  {domainItems.map((item) => (
                    <tr key={item.domain} className="hover:bg-slate-800/35 transition-colors">
                      <td className="py-2.5 px-5 font-mono text-slate-200">{item.domain}</td>
                      <td className="py-2.5 px-3 text-xs text-slate-400">
                        {sourceLabel(item.source)}
                      </td>
                      <td className="py-2.5 px-5 text-right">
                        {item.source === 'manual' ? (
                          <button
                            type="button"
                            onClick={() => void onUnblockDomain(item.domain)}
                            className="text-xs font-medium text-[#FCA5A5] hover:text-red-300 cursor-pointer"
                          >
                            Remover
                          </button>
                        ) : (
                          <button
                            type="button"
                            onClick={() => void onAddTrustedDomain(item.domain)}
                            className="text-xs font-medium text-slate-400 hover:text-[#4ADE80] cursor-pointer"
                          >
                            Liberar
                          </button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </section>

        <section className="xl:col-span-5 bg-[#111827] border border-slate-800/80 rounded-xl overflow-hidden">
          <div className="p-5 border-b border-slate-800/80">
            <h2 className="text-base font-semibold text-slate-100">Últimas atividades</h2>
            <p className="text-xs text-slate-400 mt-0.5">
              Registro com assinatura criptográfica rotativa (AES-256-GCM + ChaCha20).
            </p>
          </div>

          <div className="max-h-[430px] overflow-y-auto divide-y divide-slate-800/70">
            {events.length === 0 ? (
              <div className="p-6 text-sm text-slate-400">Nenhuma atividade registrada ainda.</div>
            ) : (
              events.map((ev) => (
                <div key={ev.id} className="px-5 py-3.5 hover:bg-slate-800/25 transition-colors">
                  <div className="flex items-center justify-between gap-2 text-xs font-mono tabular-nums">
                    <span className="text-slate-400">
                      {ev.time}
                      {' · '}
                      <span className={severityClass(ev.severity)}>{ev.category}</span>
                    </span>
                    <span className="text-slate-600" title="Assinatura criptográfica">
                      {ev.sig}
                    </span>
                  </div>
                  <div className="text-sm font-medium text-slate-100 mt-1">{ev.title}</div>
                  <div className="text-xs text-slate-400 mt-0.5 break-words">{ev.detail}</div>
                </div>
              ))
            )}
          </div>
        </section>
      </div>
    </div>
  );
}

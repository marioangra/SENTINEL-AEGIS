import { useCallback, useEffect, useRef, useState } from 'react';
import {
  BookOpen,
  FileBarChart2,
  Globe,
  Menu,
  MessageSquare,
  Settings,
  Shield,
  ShieldBan,
  X,
} from 'lucide-react';
import type {
  ActionResponse,
  IpCheckResponse,
  SentinelConfig,
  SentinelStatusResponse,
  TabId,
} from './types';
import { ChatTab } from './components/ChatTab';
import { ConfigTab } from './components/ConfigTab';
import { DailyReportTab } from './components/DailyReportTab';
import { RulesBackupTab } from './components/RulesBackupTab';
import { SitesTab } from './components/SitesTab';

interface ToastState {
  message: string;
  isError: boolean;
}

const NAV_ITEMS: Array<{ id: TabId; label: string; heading: string; icon: typeof Settings }> = [
  {
    id: 'config',
    label: 'Configurar',
    heading: 'Configurações Gerais',
    icon: Settings,
  },
  {
    id: 'chat',
    label: 'Chat IA',
    heading: 'Chat com o Assistente',
    icon: MessageSquare,
  },
  {
    id: 'sites',
    label: 'Sites & Anúncios',
    heading: 'Sites, Pastas e Lista DNS',
    icon: ShieldBan,
  },
  {
    id: 'report',
    label: 'Relatório Diário',
    heading: 'Relatório Diário de Segurança',
    icon: FileBarChart2,
  },
  {
    id: 'rules',
    label: 'Regras & Backup',
    heading: 'Regras Aprendidas e Backup',
    icon: BookOpen,
  },
];

export default function App() {
  const [activeTab, setActiveTab] = useState<TabId>('config');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [status, setStatus] = useState<SentinelStatusResponse | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [publicIp, setPublicIp] = useState<string>('Não verificado');
  const [ipViaProxy, setIpViaProxy] = useState(false);
  const [toast, setToast] = useState<ToastState | null>(null);
  const toastTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const [saving, setSaving] = useState(false);
  const [testingProxy, setTestingProxy] = useState(false);
  const [checkingIp, setCheckingIp] = useState(false);
  const [sendingChat, setSendingChat] = useState(false);
  const [updatingList, setUpdatingList] = useState(false);
  const [refreshToken, setRefreshToken] = useState(0);

  const notify = useCallback((message: string, isError = false) => {
    setToast({ message, isError });
    if (toastTimerRef.current) clearTimeout(toastTimerRef.current);
    toastTimerRef.current = setTimeout(() => setToast(null), 3600);
  }, []);

  const loadStatus = useCallback(async () => {
    try {
      const resp = await fetch('/api/status');
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const data = (await resp.json()) as SentinelStatusResponse;
      setStatus(data);
      setLoadError(null);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Falha de conexão com o servidor';
      setLoadError(msg);
    }
  }, []);

  const checkIp = useCallback(async () => {
    setCheckingIp(true);
    try {
      const resp = await fetch('/api/check_ip');
      const data = (await resp.json()) as IpCheckResponse;
      setPublicIp(data.ip);
      setIpViaProxy(Boolean(data.via_proxy));
      if (data.error) {
        notify(`Falha ao consultar IP: ${data.error}`, true);
      } else {
        notify(`IP público detectado: ${data.ip}`);
      }
      await loadStatus();
    } catch {
      notify('Não foi possível consultar o IP agora.', true);
    } finally {
      setCheckingIp(false);
    }
  }, [loadStatus, notify]);

  useEffect(() => {
    void loadStatus();
    const interval = setInterval(() => void loadStatus(), 6000);
    return () => {
      clearInterval(interval);
      if (toastTimerRef.current) clearTimeout(toastTimerRef.current);
    };
  }, [loadStatus]);

  useEffect(() => {
    // Perform initial IP check once after mount
    let active = true;
    fetch('/api/check_ip')
      .then((r) => r.json())
      .then((d: IpCheckResponse) => {
        if (active) {
          setPublicIp(d.ip);
          setIpViaProxy(Boolean(d.via_proxy));
        }
      })
      .catch(() => {
        if (active) setPublicIp('Indisponível');
      });
    return () => {
      active = false;
    };
  }, []);

  const postJson = async (url: string, body?: unknown): Promise<ActionResponse> => {
    const resp = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const parsed = (await resp.json().catch(() => null)) as ActionResponse | null;
    if (!parsed || typeof parsed !== 'object') {
      return { ok: false, message: `Resposta inesperada do servidor (HTTP ${resp.status}).` };
    }
    return parsed;
  };

  const handleSaveSettings = async (next: Partial<SentinelConfig>) => {
    setSaving(true);
    try {
      const res = await postJson('/api/save_settings', next);
      notify(res.message, !res.ok);
      await loadStatus();
    } catch {
      notify('Erro ao salvar configurações.', true);
    } finally {
      setSaving(false);
    }
  };

  const handleTestProxy = async (url: string) => {
    setTestingProxy(true);
    try {
      const res = await postJson('/api/test_proxy', { proxy_url: url });
      notify(res.message, !res.ok);
      await loadStatus();
    } catch {
      notify('Erro ao testar o proxy.', true);
    } finally {
      setTestingProxy(false);
    }
  };

  const handleSendChat = async (message: string) => {
    setSendingChat(true);
    try {
      const resp = await fetch('/api/chat', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ message }),
      });
      const data = (await resp.json().catch(() => null)) as
        | { ok?: boolean; message?: string; reply?: string }
        | null;
      if (!resp.ok && data?.message) {
        notify(data.message, true);
      } else if (!resp.ok && !data?.reply) {
        notify(`Erro ao consultar o assistente (HTTP ${resp.status}).`, true);
      }
      await loadStatus();
      setRefreshToken((t) => t + 1);
    } catch {
      notify('Falha ao enviar mensagem ao assistente.', true);
    } finally {
      setSendingChat(false);
    }
  };

  const handleClearChat = async () => {
    try {
      const res = await postJson('/api/clear_chat');
      notify(res.message, !res.ok);
      await loadStatus();
    } catch {
      notify('Não foi possível limpar o histórico.', true);
    }
  };

  const handleBlockDomain = async (domain: string) => {
    try {
      const res = await postJson('/api/block_domain', { domain });
      notify(res.message, !res.ok);
      await loadStatus();
      setRefreshToken((t) => t + 1);
    } catch {
      notify('Erro ao bloquear site.', true);
    }
  };

  const handleUnblockDomain = async (domain: string) => {
    try {
      const res = await postJson('/api/unblock_domain', { domain });
      notify(res.message, !res.ok);
      await loadStatus();
      setRefreshToken((t) => t + 1);
    } catch {
      notify('Erro ao remover bloqueio.', true);
    }
  };

  const handleAddTrustedDomain = async (domain: string) => {
    try {
      const res = await postJson('/api/add_trusted_domain', { domain });
      notify(res.message, !res.ok);
      await loadStatus();
      setRefreshToken((t) => t + 1);
    } catch {
      notify('Erro ao liberar site.', true);
    }
  };

  const handleRemoveTrustedDomain = async (domain: string) => {
    try {
      const res = await postJson('/api/remove_trusted_domain', { domain });
      notify(res.message, !res.ok);
      await loadStatus();
      setRefreshToken((t) => t + 1);
    } catch {
      notify('Erro ao remover site liberado.', true);
    }
  };

  const handleAddTrustedDir = async (folder: string) => {
    try {
      const res = await postJson('/api/add_trusted_dir', { folder });
      notify(res.message, !res.ok);
      await loadStatus();
    } catch {
      notify('Erro ao liberar pasta.', true);
    }
  };

  const handleRemoveTrustedDir = async (folder: string) => {
    try {
      const res = await postJson('/api/remove_trusted_dir', { folder });
      notify(res.message, !res.ok);
      await loadStatus();
    } catch {
      notify('Erro ao remover pasta.', true);
    }
  };

  const handleUpdateBlocklist = async () => {
    setUpdatingList(true);
    notify('Baixando lista de anúncios atualizada...');
    try {
      const res = await postJson('/api/update_blocklist');
      notify(res.message, !res.ok);
      await loadStatus();
      setRefreshToken((t) => t + 1);
    } catch {
      notify('Erro ao atualizar a lista online.', true);
    } finally {
      setUpdatingList(false);
    }
  };

  const handleRestoreHosts = async () => {
    try {
      const res = await postJson('/api/restore_hosts');
      notify(res.message, !res.ok);
      await loadStatus();
    } catch {
      notify('Erro ao restaurar perfil HOSTS.', true);
    }
  };

  const handleAddNote = async (note: string) => {
    try {
      const res = await postJson('/api/add_learning', { note });
      notify(res.message, !res.ok);
      await loadStatus();
    } catch {
      notify('Erro ao salvar regra.', true);
    }
  };

  const handleDeleteNote = async (id: string) => {
    try {
      const res = await postJson('/api/delete_learning', { id });
      notify(res.message, !res.ok);
      await loadStatus();
    } catch {
      notify('Erro ao apagar regra.', true);
    }
  };

  const handleClearNotes = async () => {
    try {
      const res = await postJson('/api/clear_learning');
      notify(res.message, !res.ok);
      await loadStatus();
    } catch {
      notify('Erro ao limpar regras.', true);
    }
  };

  const handleImportBackup = async (data: unknown) => {
    if (!data || typeof data !== 'object') {
      notify('Arquivo JSON inválido.', true);
      return;
    }
    if ('__oversized' in data && (data as { __oversized?: boolean }).__oversized) {
      notify('O arquivo de backup excede o limite máximo de 512 KB.', true);
      return;
    }
    try {
      const res = await postJson('/api/import_backup', data);
      notify(res.message, !res.ok);
      await loadStatus();
      setRefreshToken((t) => t + 1);
    } catch {
      notify('Erro ao importar backup.', true);
    }
  };

  const currentNav = NAV_ITEMS.find((item) => item.id === activeTab) ?? NAV_ITEMS[0];

  const selectTab = (tab: TabId) => {
    setActiveTab(tab);
    setMobileMenuOpen(false);
  };

  return (
    <div className="min-h-screen bg-[#0B1120] text-[#F1F5F9] flex">
      {/* Mobile Sidebar Backdrop */}
      {mobileMenuOpen && (
        <div
          className="fixed inset-0 bg-black/60 z-30 lg:hidden"
          onClick={() => setMobileMenuOpen(false)}
          aria-hidden="true"
        />
      )}

      {/* Left Sidebar Navigation */}
      <aside
        className={`fixed lg:sticky top-0 left-0 z-40 h-screen w-64 bg-[#0F172A] border-r border-slate-800/80 flex flex-col transition-transform duration-200 lg:translate-x-0 ${
          mobileMenuOpen ? 'translate-x-0' : '-translate-x-full'
        }`}
      >
        <div className="h-16 px-5 border-b border-slate-800/80 flex items-center justify-between gap-2 shrink-0">
          <div className="flex items-center gap-2.5 min-w-0">
            <Shield className="w-5 h-5 text-[#38BDF8] shrink-0" aria-hidden="true" />
            <span className="font-display text-[15px] font-bold tracking-tight text-slate-100 whitespace-nowrap shrink-0">
              SENTINEL-AEGIS
            </span>
          </div>
          <button
            type="button"
            onClick={() => setMobileMenuOpen(false)}
            className="lg:hidden p-1.5 text-slate-400 hover:text-white rounded-md cursor-pointer"
            aria-label="Fechar menu"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <nav className="flex-1 px-3 py-5 space-y-1 overflow-y-auto" aria-label="Navegação principal">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => selectTab(item.id)}
                className={`w-full h-11 px-3.5 rounded-lg flex items-center gap-3 text-sm font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  active
                    ? 'bg-[#38BDF8]/12 text-[#38BDF8]'
                    : 'text-slate-400 hover:text-slate-100 hover:bg-slate-800/50'
                }`}
              >
                <Icon className="w-4 h-4 shrink-0" aria-hidden="true" />
                <span className="truncate">{item.label}</span>
              </button>
            );
          })}
        </nav>

        <div className="px-5 py-4 border-t border-slate-800/80 text-xs text-slate-400 space-y-1.5">
          <div className="text-slate-300 font-medium">Edição Aberta v7.0</div>
          <div className="text-slate-500">Sem login · Sem cadastro</div>
          {status && (
            <div className="pt-2 border-t border-slate-800/70 font-mono tabular-nums text-[11px] text-slate-400 space-y-1">
              <div className="flex justify-between">
                <span>Bloqueios</span>
                <span className="text-slate-200">
                  {status.domains_blocked.toLocaleString('pt-BR')}
                </span>
              </div>
              <div className="flex justify-between">
                <span>Regras</span>
                <span className="text-slate-200">{status.learned_notes.length}</span>
              </div>
            </div>
          )}
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex-1 min-w-0 flex flex-col min-h-screen">
        {/* Top Bar (Clean, single-row, non-wrapping) */}
        <header className="sticky top-0 z-20 h-16 px-4 sm:px-8 bg-[#0B1120]/90 backdrop-blur-sm border-b border-slate-800/80 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              className="lg:hidden h-10 w-10 -ml-2 inline-flex items-center justify-center rounded-lg text-slate-300 hover:bg-slate-800 cursor-pointer shrink-0"
              aria-label="Abrir menu"
            >
              <Menu className="w-5 h-5" />
            </button>
            <div className="flex items-center gap-2 text-sm min-w-0 truncate">
              <span className="text-slate-500 hidden sm:inline whitespace-nowrap">
                SENTINEL-AEGIS
              </span>
              <span className="text-slate-600 hidden sm:inline" aria-hidden="true">
                /
              </span>
              <h1 className="text-[15px] font-semibold text-slate-100 truncate">
                {currentNav.heading}
              </h1>
            </div>
          </div>

          <div className="flex items-center gap-4 shrink-0">
            <div className="hidden md:flex items-center gap-2 text-xs text-slate-400 font-mono tabular-nums whitespace-nowrap">
              <span>IP:</span>
              <span className="text-slate-200">
                {publicIp}
                {ipViaProxy ? ' (Proxy)' : ''}
              </span>
            </div>
            <button
              type="button"
              disabled={checkingIp}
              onClick={() => void checkIp()}
              className="h-9 px-3.5 rounded-lg bg-slate-800 hover:bg-slate-700 disabled:opacity-60 border border-slate-700 text-xs font-medium text-slate-100 inline-flex items-center gap-1.5 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Globe className="w-3.5 h-3.5 text-[#38BDF8]" aria-hidden="true" />
              {checkingIp ? 'Consultando...' : 'Testar IP'}
            </button>
          </div>
        </header>

        {/* Page Body */}
        <main className="flex-1 w-full max-w-[1280px] mx-auto px-4 sm:px-8 py-6 sm:py-8">
          {loadError && (
            <div className="mb-6 rounded-xl bg-[#DC2626]/12 border border-[#DC2626]/35 px-4 py-3 text-sm text-[#FCA5A5]">
              Não foi possível sincronizar com o servidor ({loadError}). Tentando novamente...
            </div>
          )}

          {!status && !loadError ? (
            <div className="space-y-6">
              <div className="grid grid-cols-2 lg:grid-cols-4 gap-px bg-slate-800/80 border border-slate-800/80 rounded-xl overflow-hidden">
                {[0, 1, 2, 3].map((i) => (
                  <div key={i} className="bg-[#111827] px-5 py-4 h-24 animate-pulse" />
                ))}
              </div>
              <div className="bg-[#111827] border border-slate-800/80 rounded-xl h-96 animate-pulse" />
            </div>
          ) : status ? (
            <>
              {activeTab === 'config' && (
                <ConfigTab
                  config={status.config}
                  cpu={status.cpu}
                  ram={status.ram}
                  c2Ports={status.c2_ports}
                  hasAiService={status.has_ai_service}
                  domainsBlocked={status.domains_blocked}
                  blockedToday={status.blocked_today}
                  onSave={handleSaveSettings}
                  onTestProxy={handleTestProxy}
                  onCheckIp={checkIp}
                  saving={saving}
                  testingProxy={testingProxy}
                  checkingIp={checkingIp}
                />
              )}

              {activeTab === 'chat' && (
                <ChatTab
                  messages={status.chat_history}
                  hasAiService={status.has_ai_service}
                  onSend={handleSendChat}
                  onClear={handleClearChat}
                  sending={sendingChat}
                />
              )}

              {activeTab === 'sites' && (
                <SitesTab
                  domainsBlocked={status.domains_blocked}
                  builtinCount={status.builtin_count}
                  onlineCount={status.online_count}
                  customCount={status.custom_count}
                  trustedDomains={status.config.trusted_domains}
                  trustedDirs={status.config.trusted_project_dirs}
                  events={status.events}
                  onBlockDomain={handleBlockDomain}
                  onUnblockDomain={handleUnblockDomain}
                  onAddTrustedDomain={handleAddTrustedDomain}
                  onRemoveTrustedDomain={handleRemoveTrustedDomain}
                  onAddTrustedDir={handleAddTrustedDir}
                  onRemoveTrustedDir={handleRemoveTrustedDir}
                  onUpdateBlocklist={handleUpdateBlocklist}
                  onRestoreHosts={handleRestoreHosts}
                  updatingList={updatingList}
                  refreshToken={refreshToken}
                />
              )}

              {activeTab === 'report' && (
                <DailyReportTab refreshToken={refreshToken} onNotify={notify} />
              )}

              {activeTab === 'rules' && (
                <RulesBackupTab
                  notes={status.learned_notes}
                  onAddNote={handleAddNote}
                  onDeleteNote={handleDeleteNote}
                  onClearNotes={handleClearNotes}
                  onImportBackup={handleImportBackup}
                />
              )}
            </>
          ) : null}
        </main>
      </div>

      {/* Accessible Toast Notification */}
      {toast && (
        <div
          role="status"
          aria-live="polite"
          className={`fixed bottom-5 right-5 z-50 max-w-sm rounded-lg px-4 py-3 text-sm font-medium border shadow-lg transition-opacity duration-200 ${
            toast.isError
              ? 'bg-[#450A0A] border-[#DC2626]/60 text-[#FEE2E2]'
              : 'bg-[#052E16] border-[#16A34A]/60 text-[#DCFCE7]'
          }`}
        >
          {toast.message}
        </div>
      )}
    </div>
  );
}

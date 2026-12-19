import { useState } from 'react';
import { Globe, Save, Server, ShieldCheck } from 'lucide-react';
import type { IpMode, SentinelConfig } from '../types';
import { ToggleRow } from './ToggleRow';

interface ConfigTabProps {
  config: SentinelConfig;
  cpu: number;
  ram: number;
  c2Ports: number[];
  hasAiService: boolean;
  domainsBlocked: number;
  blockedToday: number;
  onSave: (next: Partial<SentinelConfig>) => Promise<void>;
  onTestProxy: (url: string) => Promise<void>;
  onCheckIp: () => Promise<void>;
  saving: boolean;
  testingProxy: boolean;
  checkingIp: boolean;
}

export function ConfigTab({
  config,
  cpu,
  ram,
  c2Ports,
  hasAiService,
  domainsBlocked,
  blockedToday,
  onSave,
  onTestProxy,
  onCheckIp,
  saving,
  testingProxy,
  checkingIp,
}: ConfigTabProps) {
  const [draft, setDraft] = useState<SentinelConfig>(config);
  const [dirty, setDirty] = useState(false);

  const updateField = <K extends keyof SentinelConfig>(key: K, value: SentinelConfig[K]) => {
    setDraft((prev) => ({ ...prev, [key]: value }));
    setDirty(true);
  };

  const handleSave = async () => {
    await onSave({
      skill_security: draft.skill_security,
      skill_software_engineer: draft.skill_software_engineer,
      continuous_learning: draft.continuous_learning,
      ad_malware_dns_shield: draft.ad_malware_dns_shield,
      active_kill_switch: draft.active_kill_switch,
      ip_mode: draft.ip_mode,
      vpn_proxy_url: draft.vpn_proxy_url,
    });
    setDirty(false);
  };

  return (
    <div className="space-y-8">
      {/* Real metrics strip — unboxed tabular figures */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-px bg-slate-800/80 border border-slate-800/80 rounded-xl overflow-hidden">
        <div className="bg-[#111827] px-5 py-4">
          <div className="text-xs text-slate-400">Domínios bloqueados</div>
          <div className="mt-1.5 text-2xl font-semibold text-slate-100 font-mono tabular-nums">
            {domainsBlocked.toLocaleString('pt-BR')}
          </div>
          <div className="mt-1 text-xs text-slate-500">
            {draft.ad_malware_dns_shield ? 'Proteção DNS ativa' : 'Proteção pausada'}
          </div>
        </div>
        <div className="bg-[#111827] px-5 py-4">
          <div className="text-xs text-slate-400">Alertas registrados hoje</div>
          <div className="mt-1.5 text-2xl font-semibold text-slate-100 font-mono tabular-nums">
            {blockedToday}
          </div>
          <div className="mt-1 text-xs text-slate-500">Eventos altos e críticos</div>
        </div>
        <div className="bg-[#111827] px-5 py-4">
          <div className="text-xs text-slate-400">Uso de CPU do servidor</div>
          <div className="mt-1.5 text-2xl font-semibold text-slate-100 font-mono tabular-nums">
            {cpu.toFixed(1)}%
          </div>
          <div className="mt-1 text-xs text-slate-500">Memória RAM em {ram.toFixed(1)}%</div>
        </div>
        <div className="bg-[#111827] px-5 py-4">
          <div className="text-xs text-slate-400">Assistente IA</div>
          <div className="mt-1.5 text-2xl font-semibold text-slate-100">
            {hasAiService ? 'Pronto' : 'Offline'}
          </div>
          <div className="mt-1 text-xs text-slate-500">
            {hasAiService ? 'Integrado no servidor' : 'Apenas comandos rápidos'}
          </div>
        </div>
      </div>

      {/* Main 2-column balanced workspace */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        <section className="lg:col-span-7 bg-[#111827] border border-slate-800/80 rounded-xl p-6">
          <div className="flex items-center justify-between gap-4 pb-4 border-b border-slate-800/80">
            <div>
              <h2 className="text-lg font-semibold text-slate-100">Funções do aplicativo</h2>
              <p className="text-[13px] text-slate-400 mt-1">
                Ative ou desative módulos de proteção e o comportamento do assistente.
              </p>
            </div>
            <ShieldCheck className="w-5 h-5 text-[#38BDF8] shrink-0" aria-hidden="true" />
          </div>

          <div className="mt-1">
            <ToggleRow
              id="toggle-security"
              label="Segurança Digital"
              description="Orienta sobre proteção do sistema, firewall, portas suspeitas e privacidade."
              checked={draft.skill_security}
              onChange={(v) => updateField('skill_security', v)}
            />
            <ToggleRow
              id="toggle-engineer"
              label="Engenheiro de Software"
              description="Ajuda com código, depuração, arquitetura e automações em scripts."
              checked={draft.skill_software_engineer}
              onChange={(v) => updateField('skill_software_engineer', v)}
            />
            <ToggleRow
              id="toggle-learning"
              label="Aprendizado Contínuo"
              description="Aplica automaticamente suas regras personalizadas nas respostas do chat."
              checked={draft.continuous_learning}
              onChange={(v) => updateField('continuous_learning', v)}
            />
            <ToggleRow
              id="toggle-ads"
              label="Bloquear Anúncios (DNS HOSTS)"
              description="Mantém a lista de domínios de anúncios, rastreadores e mineradores bloqueada."
              checked={draft.ad_malware_dns_shield}
              onChange={(v) => updateField('ad_malware_dns_shield', v)}
            />
            <ToggleRow
              id="toggle-kill"
              label="Proteção Contra Conexões Suspeitas"
              description={`Monitora regras de kill-switch nas portas C2 padrão (${c2Ports.join(', ')}).`}
              checked={draft.active_kill_switch}
              onChange={(v) => updateField('active_kill_switch', v)}
            />
          </div>
        </section>

        <section className="lg:col-span-5 bg-[#111827] border border-slate-800/80 rounded-xl p-6 space-y-5">
          <div className="flex items-center justify-between gap-4 pb-4 border-b border-slate-800/80">
            <div>
              <h2 className="text-lg font-semibold text-slate-100">Internet & Proxy / VPN</h2>
              <p className="text-[13px] text-slate-400 mt-1">
                Configure o modo de roteamento e teste servidores HTTP ou SOCKS5.
              </p>
            </div>
            <Server className="w-5 h-5 text-[#38BDF8] shrink-0" aria-hidden="true" />
          </div>

          <div className="space-y-4">
            <div>
              <label htmlFor="ip-mode" className="block text-sm font-medium text-slate-200 mb-2">
                Modo de conexão
              </label>
              <select
                id="ip-mode"
                value={draft.ip_mode}
                onChange={(e) => updateField('ip_mode', e.target.value as IpMode)}
                className="w-full h-11 rounded-lg bg-[#0B1120] border border-slate-700/80 px-3.5 text-sm text-slate-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#38BDF8]"
              >
                <option value="fixed_ip">IP Fixo (Recomendado — mais estável)</option>
                <option value="split_tunnel">Separar Programas (Split-Tunnel)</option>
                <option value="vpn_proxy">Usar Proxy / VPN (HTTP ou SOCKS5)</option>
              </select>
            </div>

            <div>
              <label htmlFor="proxy-url" className="block text-sm font-medium text-slate-200 mb-2">
                Endereço do proxy / VPN
              </label>
              <input
                id="proxy-url"
                type="text"
                maxLength={300}
                autoComplete="off"
                value={draft.vpn_proxy_url}
                onChange={(e) => updateField('vpn_proxy_url', e.target.value)}
                placeholder="Ex.: http://proxy.exemplo.com:8080 ou socks5://host:1080"
                className="w-full h-11 rounded-lg bg-[#0B1120] border border-slate-700/80 px-3.5 text-sm font-mono text-slate-100 placeholder:text-slate-500 placeholder:font-sans focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#38BDF8]"
              />
              <p className="mt-2 text-xs text-slate-400 leading-relaxed">
                Na edição web são validados servidores públicos. Endereços locais (ex.:{' '}
                <span className="font-mono text-slate-300">127.0.0.1</span>) podem ser usados no
                aplicativo desktop Windows.
              </p>
            </div>

            <div className="flex flex-wrap gap-2.5 pt-1">
              <button
                type="button"
                disabled={testingProxy}
                onClick={() => void onTestProxy(draft.vpn_proxy_url)}
                className="flex-1 min-w-[140px] h-10 px-4 rounded-lg bg-slate-800 hover:bg-slate-700 disabled:opacity-60 text-sm font-medium text-slate-100 border border-slate-700 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                {testingProxy ? 'Testando...' : 'Testar Proxy'}
              </button>
              <button
                type="button"
                disabled={checkingIp}
                onClick={() => void onCheckIp()}
                className="flex-1 min-w-[140px] h-10 px-4 rounded-lg bg-slate-800 hover:bg-slate-700 disabled:opacity-60 text-sm font-medium text-slate-100 border border-slate-700 transition-colors inline-flex items-center justify-center gap-2 whitespace-nowrap shrink-0 cursor-pointer"
              >
                <Globe className="w-4 h-4 text-[#38BDF8]" aria-hidden="true" />
                {checkingIp ? 'Consultando...' : 'Testar meu IP'}
              </button>
            </div>
          </div>

          <div className="pt-4 border-t border-slate-800/80 flex items-center justify-between gap-3">
            <span className="text-xs text-slate-400">
              {dirty ? 'Alterações não salvas' : 'Tudo salvo localmente'}
            </span>
            <button
              type="button"
              disabled={saving}
              onClick={() => void handleSave()}
              className="h-10 px-5 rounded-lg bg-[#38BDF8] hover:bg-[#7DD3FC] disabled:opacity-60 text-sm font-semibold text-[#082F49] transition-colors inline-flex items-center gap-2 whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Save className="w-4 h-4" aria-hidden="true" />
              {saving ? 'Salvando...' : 'Salvar Configurações'}
            </button>
          </div>
        </section>
      </div>
    </div>
  );
}

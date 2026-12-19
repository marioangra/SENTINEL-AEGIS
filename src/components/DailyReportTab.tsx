import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Calendar,
  CheckCircle2,
  Download,
  Printer,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from 'lucide-react';
import type { DailyReportResponse, EventSeverity } from '../types';

interface DailyReportTabProps {
  refreshToken: number;
  onNotify: (message: string, isError?: boolean) => void;
}

type SeverityFilter = 'ALL' | EventSeverity;

function formatDatePtBr(isoDate: string): string {
  const parts = isoDate.split('-');
  if (parts.length !== 3) return isoDate;
  return `${parts[2]}/${parts[1]}/${parts[0]}`;
}

function ipModeLabel(mode: 'fixed_ip' | 'split_tunnel' | 'vpn_proxy'): string {
  if (mode === 'vpn_proxy') return 'VPN / Proxy';
  if (mode === 'split_tunnel') return 'Dividido (Split Tunnel)';
  return 'IP Fixo';
}

export function DailyReportTab({ refreshToken, onNotify }: DailyReportTabProps) {
  const [selectedDate, setSelectedDate] = useState<string>('');
  const [report, setReport] = useState<DailyReportResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [severityFilter, setSeverityFilter] = useState<SeverityFilter>('ALL');

  const fetchReport = useCallback(
    async (dateParam?: string) => {
      setLoading(true);
      try {
        const query = dateParam ? `?date=${encodeURIComponent(dateParam)}` : '';
        const resp = await fetch(`/api/daily_report${query}`);
        if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
        const data = (await resp.json()) as DailyReportResponse;
        setReport(data);
        if (!dateParam) {
          setSelectedDate(data.date);
        }
      } catch {
        onNotify('Não foi possível carregar o relatório diário.', true);
      } finally {
        setLoading(false);
      }
    },
    [onNotify]
  );

  useEffect(() => {
    void fetchReport(selectedDate || undefined);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [refreshToken]);

  const handleDateChange = (nextDate: string) => {
    setSelectedDate(nextDate);
    void fetchReport(nextDate);
  };

  const handleExport = (format: 'txt' | 'csv' | 'json') => {
    const target = selectedDate || report?.date;
    if (!target) return;
    const url = `/api/export_report?date=${encodeURIComponent(target)}&format=${format}`;
    const a = document.createElement('a');
    a.href = url;
    a.download = `sentinel_relatorio_${target}.${format}`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    onNotify(`Relatório ${format.toUpperCase()} gerado para ${formatDatePtBr(target)}.`);
  };

  const filteredEvents = useMemo(() => {
    if (!report) return [];
    if (severityFilter === 'ALL') return report.events;
    return report.events.filter((ev) => ev.severity === severityFilter);
  }, [report, severityFilter]);

  const maxChartValue = useMemo(() => {
    if (!report) return 1;
    return Math.max(1, ...report.last_7_days.map((d) => d.total_events));
  }, [report]);

  const maxCategoryValue = useMemo(() => {
    if (!report || report.by_category.length === 0) return 1;
    return Math.max(1, ...report.by_category.map((c) => c.count));
  }, [report]);

  if (loading && !report) {
    return (
      <div className="space-y-6">
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-px bg-slate-800/80 border border-slate-800/80 rounded-xl overflow-hidden">
          {[0, 1, 2, 3].map((i) => (
            <div key={i} className="bg-[#111827] h-24 animate-pulse" />
          ))}
        </div>
        <div className="bg-[#111827] border border-slate-800/80 rounded-xl h-72 animate-pulse" />
      </div>
    );
  }

  if (!report) {
    return (
      <div className="bg-[#111827] border border-slate-800/80 rounded-xl p-8 text-center">
        <p className="text-sm text-slate-300 mb-4">Não foi possível exibir o relatório agora.</p>
        <button
          type="button"
          onClick={() => void fetchReport()}
          className="h-9 px-4 rounded-lg bg-[#38BDF8] text-[#081221] text-xs font-semibold cursor-pointer"
        >
          Tentar novamente
        </button>
      </div>
    );
  }

  const { summary } = report;
  const scoreColor =
    summary.security_score >= 80
      ? 'text-[#34D399]'
      : summary.security_score >= 55
        ? 'text-[#FBBF24]'
        : 'text-[#F87171]';
  const scoreBar =
    summary.security_score >= 80
      ? 'bg-[#10B981]'
      : summary.security_score >= 55
        ? 'bg-[#F59E0B]'
        : 'bg-[#EF4444]';

  const postureItems = [
    {
      label: 'Bloqueador DNS de Anúncios e Ameaças',
      active: summary.dns_shield_active,
      detail: `${summary.domains_blocked_total.toLocaleString('pt-BR')} domínios protegidos`,
    },
    {
      label: 'Kill-Switch Ativo',
      active: summary.kill_switch_active,
      detail: summary.kill_switch_active ? 'Encerra conexões suspeitas' : 'Desativado',
    },
    {
      label: 'Especialista em Segurança (IA)',
      active: summary.skill_security_active,
      detail: summary.skill_security_active ? 'Diretrizes de defesa ativas' : 'Desativado',
    },
    {
      label: 'Aprendizado Contínuo',
      active: summary.continuous_learning_active,
      detail: `${summary.learned_rules_count} regra(s) salva(s)`,
    },
    {
      label: 'Modo de Rede / Proxy',
      active: summary.ip_mode === 'vpn_proxy' ? summary.proxy_configured : true,
      detail:
        summary.ip_mode === 'vpn_proxy'
          ? summary.proxy_configured
            ? 'VPN / Proxy configurado'
            : 'Proxy selecionado, mas sem endereço'
          : ipModeLabel(summary.ip_mode),
    },
  ];

  return (
    <div className="space-y-6">
      {/* Toolbar: Date Selector + Export Actions */}
      <div className="bg-[#111827] border border-slate-800/80 rounded-xl p-4 sm:p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="flex flex-wrap items-center gap-3">
          <div className="flex items-center gap-2 text-sm text-slate-300 font-medium">
            <Calendar className="w-4 h-4 text-[#38BDF8]" aria-hidden="true" />
            <span>Data:</span>
          </div>
          <select
            aria-label="Selecionar data do relatório"
            value={selectedDate || report.date}
            onChange={(e) => handleDateChange(e.target.value)}
            className="h-9 px-3 rounded-lg bg-[#0B1120] border border-slate-700 text-xs font-mono text-slate-100 focus:outline-none focus:border-[#38BDF8]"
          >
            {report.available_dates.map((iso) => (
              <option key={iso} value={iso}>
                {formatDatePtBr(iso)}
              </option>
            ))}
          </select>
          <button
            type="button"
            disabled={loading}
            onClick={() => void fetchReport(selectedDate || report.date)}
            className="h-9 px-3 rounded-lg bg-slate-800 hover:bg-slate-700 disabled:opacity-60 border border-slate-700 text-xs font-medium text-slate-100 inline-flex items-center gap-1.5 cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
            Atualizar
          </button>
          <span className="text-[11px] text-slate-500 font-mono">
            Atualizado {new Date(report.generated_at).toLocaleTimeString('pt-BR', { hour12: false })}
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => handleExport('txt')}
            className="h-9 px-3 rounded-lg bg-[#38BDF8] hover:bg-[#0EA5E9] text-[#081221] text-xs font-semibold inline-flex items-center gap-1.5 cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" aria-hidden="true" />
            Exportar TXT
          </button>
          <button
            type="button"
            onClick={() => handleExport('csv')}
            className="h-9 px-3 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs font-medium text-slate-100 inline-flex items-center gap-1.5 cursor-pointer"
          >
            <Download className="w-3.5 h-3.5 text-[#38BDF8]" aria-hidden="true" />
            CSV
          </button>
          <button
            type="button"
            onClick={() => handleExport('json')}
            className="h-9 px-3 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs font-medium text-slate-100 inline-flex items-center gap-1.5 cursor-pointer"
          >
            <Download className="w-3.5 h-3.5 text-[#38BDF8]" aria-hidden="true" />
            JSON
          </button>
          <button
            type="button"
            onClick={() => window.print()}
            className="h-9 px-3 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs font-medium text-slate-100 inline-flex items-center gap-1.5 cursor-pointer"
          >
            <Printer className="w-3.5 h-3.5 text-slate-300" aria-hidden="true" />
            Imprimir
          </button>
        </div>
      </div>

      {/* 4-Column Executive KPI Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-px bg-slate-800/80 border border-slate-800/80 rounded-xl overflow-hidden">
        <div className="bg-[#111827] px-5 py-4">
          <div className="text-[11px] uppercase tracking-wider text-slate-400 font-medium">
            Índice de Proteção
          </div>
          <div className={`mt-1.5 text-2xl font-display font-bold tabular-nums ${scoreColor}`}>
            {summary.security_score}
            <span className="text-sm font-medium text-slate-500">/100</span>
          </div>
          <div className="mt-2 h-1.5 w-full rounded-full bg-slate-800 overflow-hidden">
            <div
              className={`h-full rounded-full transition-all duration-300 ${scoreBar}`}
              style={{ width: `${summary.security_score}%` }}
            />
          </div>
        </div>

        <div className="bg-[#111827] px-5 py-4">
          <div className="text-[11px] uppercase tracking-wider text-slate-400 font-medium">
            Eventos no Dia
          </div>
          <div className="mt-1.5 text-2xl font-display font-bold tabular-nums text-slate-100">
            {summary.total_events.toLocaleString('pt-BR')}
          </div>
          <div className="mt-1 text-xs text-slate-400">
            {summary.info_count} info · {summary.high_count + summary.critical_count} alerta(s)
          </div>
        </div>

        <div className="bg-[#111827] px-5 py-4">
          <div className="text-[11px] uppercase tracking-wider text-slate-400 font-medium">
            Alertas Críticos / Altos
          </div>
          <div
            className={`mt-1.5 text-2xl font-display font-bold tabular-nums ${
              summary.alerts_recorded > 0 ? 'text-[#FBBF24]' : 'text-[#34D399]'
            }`}
          >
            {summary.alerts_recorded.toLocaleString('pt-BR')}
          </div>
          <div className="mt-1 text-xs text-slate-400">
            {summary.critical_count} crítico(s) · {summary.high_count} alto(s)
          </div>
        </div>

        <div className="bg-[#111827] px-5 py-4">
          <div className="text-[11px] uppercase tracking-wider text-slate-400 font-medium">
            Bloqueios DNS Ativos
          </div>
          <div className="mt-1.5 text-2xl font-display font-bold tabular-nums text-[#38BDF8]">
            {summary.domains_blocked_total.toLocaleString('pt-BR')}
          </div>
          <div className="mt-1 text-xs text-slate-400">
            {summary.custom_count} manual · {summary.online_count} online
          </div>
        </div>
      </div>

      {/* 7-Day Activity & Category Breakdown */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <section className="lg:col-span-7 bg-[#111827] border border-slate-800/80 rounded-xl p-5">
          <div className="flex items-center justify-between gap-2 mb-5">
            <div>
              <h2 className="text-sm font-semibold text-slate-100">Atividade dos Últimos 7 Dias</h2>
              <p className="text-xs text-slate-400 mt-0.5">
                Eventos registrados e alertas de segurança até {formatDatePtBr(report.date)}
              </p>
            </div>
            <div className="flex items-center gap-3 text-[11px] text-slate-400 shrink-0">
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-sm bg-[#38BDF8]" />
                Eventos
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-sm bg-[#F59E0B]" />
                Alertas
              </span>
            </div>
          </div>

          <div className="grid grid-cols-7 gap-2 items-end h-44 pt-4 border-b border-slate-800/80">
            {report.last_7_days.map((day) => {
              const totalPct = day.total_events > 0 ? Math.max(8, (day.total_events / maxChartValue) * 100) : 2;
              const alertPct = day.alerts > 0 ? Math.max(8, (day.alerts / maxChartValue) * 100) : 0;
              const isSelected = day.date === report.date;
              return (
                <button
                  key={day.date}
                  type="button"
                  onClick={() => handleDateChange(day.date)}
                  title={`${formatDatePtBr(day.date)}: ${day.total_events} evento(s), ${day.alerts} alerta(s)`}
                  className="group flex flex-col items-center justify-end h-full gap-1.5 cursor-pointer"
                >
                  <div className="text-[10px] font-mono tabular-nums text-slate-400 group-hover:text-slate-100">
                    {day.total_events > 0 ? day.total_events : ''}
                  </div>
                  <div className="w-full flex items-end justify-center gap-1 h-28">
                    <div
                      className={`w-3 sm:w-4 rounded-t transition-colors ${
                        isSelected
                          ? 'bg-[#38BDF8]'
                          : 'bg-[#38BDF8]/55 group-hover:bg-[#38BDF8]/85'
                      }`}
                      style={{ height: `${totalPct}%` }}
                    />
                    {alertPct > 0 && (
                      <div
                        className="w-2.5 sm:w-3 rounded-t bg-[#F59E0B]/90"
                        style={{ height: `${alertPct}%` }}
                      />
                    )}
                  </div>
                </button>
              );
            })}
          </div>
          <div className="grid grid-cols-7 gap-2 mt-2">
            {report.last_7_days.map((day) => {
              const isSelected = day.date === report.date;
              return (
                <div
                  key={day.date}
                  className={`text-center text-[11px] font-mono tabular-nums ${
                    isSelected ? 'text-[#38BDF8] font-semibold' : 'text-slate-500'
                  }`}
                >
                  {day.label}
                </div>
              );
            })}
          </div>
        </section>

        <section className="lg:col-span-5 bg-[#111827] border border-slate-800/80 rounded-xl p-5 flex flex-col">
          <h2 className="text-sm font-semibold text-slate-100">Eventos por Categoria</h2>
          <p className="text-xs text-slate-400 mt-0.5 mb-4">
            Distribuição registrada em {formatDatePtBr(report.date)}
          </p>

          {report.by_category.length === 0 ? (
            <div className="flex-1 flex items-center justify-center text-xs text-slate-500 border border-dashed border-slate-800 rounded-lg p-6">
              Nenhum evento registrado nesta data.
            </div>
          ) : (
            <div className="space-y-3">
              {report.by_category.map((cat) => {
                const pct = Math.max(4, (cat.count / maxCategoryValue) * 100);
                return (
                  <div key={cat.category} className="space-y-1">
                    <div className="flex items-center justify-between text-xs">
                      <span className="font-mono text-slate-300">{cat.category}</span>
                      <span className="font-mono tabular-nums text-slate-400">{cat.count}</span>
                    </div>
                    <div className="h-2 rounded-full bg-slate-800 overflow-hidden">
                      <div
                        className="h-full rounded-full bg-[#38BDF8]"
                        style={{ width: `${pct}%` }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </section>
      </div>

      {/* Security Posture Checklist */}
      <section className="bg-[#111827] border border-slate-800/80 rounded-xl p-5">
        <div className="flex items-center gap-2 mb-4">
          <ShieldCheck className="w-4 h-4 text-[#38BDF8]" aria-hidden="true" />
          <h2 className="text-sm font-semibold text-slate-100">Resumo da Postura de Segurança</h2>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
          {postureItems.map((item) => (
            <div
              key={item.label}
              className="rounded-lg bg-[#0B1120] border border-slate-800/90 px-4 py-3 flex items-start gap-3"
            >
              {item.active ? (
                <CheckCircle2 className="w-4 h-4 text-[#34D399] shrink-0 mt-0.5" aria-hidden="true" />
              ) : (
                <XCircle className="w-4 h-4 text-[#F87171] shrink-0 mt-0.5" aria-hidden="true" />
              )}
              <div className="min-w-0">
                <div className="text-xs font-medium text-slate-100">{item.label}</div>
                <div className="text-[11px] text-slate-400 mt-0.5">{item.detail}</div>
              </div>
            </div>
          ))}
          <div className="rounded-lg bg-[#0B1120] border border-slate-800/90 px-4 py-3 flex items-start gap-3">
            <ShieldAlert className="w-4 h-4 text-[#38BDF8] shrink-0 mt-0.5" aria-hidden="true" />
            <div className="min-w-0">
              <div className="text-xs font-medium text-slate-100">Exceções & Pastas Liberadas</div>
              <div className="text-[11px] text-slate-400 mt-0.5">
                {summary.trusted_domains_count} site(s) · {summary.trusted_dirs_count} pasta(s)
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* Daily Event Log */}
      <section className="bg-[#111827] border border-slate-800/80 rounded-xl overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-800/80 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-slate-100">
              Linha do Tempo — {formatDatePtBr(report.date)}
            </h2>
            <p className="text-xs text-slate-400 mt-0.5">
              {filteredEvents.length} registro(s) exibido(s)
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-1.5">
            {(
              [
                ['ALL', 'Todos'],
                ['CRITICO', 'Crítico'],
                ['ALTO', 'Alto'],
                ['INFO', 'Info'],
              ] as Array<[SeverityFilter, string]>
            ).map(([val, label]) => (
              <button
                key={val}
                type="button"
                onClick={() => setSeverityFilter(val)}
                className={`h-8 px-3 rounded-md text-xs font-medium transition-colors cursor-pointer ${
                  severityFilter === val
                    ? 'bg-[#38BDF8]/15 text-[#38BDF8] border border-[#38BDF8]/40'
                    : 'bg-[#0B1120] text-slate-400 border border-slate-800 hover:text-slate-200'
                }`}
              >
                {label}
              </button>
            ))}
          </div>
        </div>

        {filteredEvents.length === 0 ? (
          <div className="px-5 py-10 text-center text-xs text-slate-500">
            Nenhum evento encontrado com o filtro selecionado nesta data.
          </div>
        ) : (
          <div className="divide-y divide-slate-800/70 max-h-[420px] overflow-y-auto">
            {filteredEvents.map((ev) => {
              const sevColor =
                ev.severity === 'CRITICO'
                  ? 'text-[#F87171]'
                  : ev.severity === 'ALTO'
                    ? 'text-[#FBBF24]'
                    : 'text-[#38BDF8]';
              return (
                <div
                  key={ev.id}
                  className="px-5 py-3 flex flex-col sm:flex-row sm:items-center gap-2 sm:gap-4 text-xs hover:bg-slate-800/25"
                >
                  <div className="flex items-center gap-3 shrink-0 font-mono tabular-nums">
                    <span className="text-slate-500">{ev.time}</span>
                    <span className={`font-semibold w-16 ${sevColor}`}>{ev.severity}</span>
                    <span className="text-slate-400 w-24 truncate">{ev.category}</span>
                  </div>
                  <div className="flex-1 min-w-0">
                    <span className="font-medium text-slate-100">{ev.title}</span>
                    <span className="text-slate-500 mx-1.5">—</span>
                    <span className="text-slate-400">{ev.detail}</span>
                  </div>
                  <span className="text-[10px] font-mono text-slate-600 shrink-0">
                    #{ev.sig.slice(0, 8)}
                  </span>
                </div>
              );
            })}
          </div>
        )}
      </section>
    </div>
  );
}

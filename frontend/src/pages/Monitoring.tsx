import { useState } from "react";
import { api, query } from "../api";
import {
  monitoringGroups,
  tokenSourceLabels,
  tokenSources,
  type MonitoringGroup,
  type MonitoringTokens,
  type TokenSource,
} from "../types";
import {
  Empty,
  ErrorBox,
  Panel,
  Resource,
  number,
  useResource,
  useTask,
} from "../ui";
import { TokenChart } from "../components/TokenChart";
import { BreakdownTable, csvFor } from "../components/BreakdownTable";

function period(days: number) {
  const to = new Date();
  const from = new Date(to.getTime() - days * 86400000);
  return { from: from.toISOString(), to: to.toISOString() };
}

export function Monitoring() {
  const range = period(7);
  const [group, setGroup] = useState<MonitoringGroup>("day");
  const exportTask = useTask();
  const resource = useResource(
    () =>
      api<MonitoringTokens>(
        "/monitoring/tokens" + query({ from: range.from, to: range.to, group_by: group }),
      ),
    [range.from, range.to, group],
  );
  const data = resource.data;
  const exportCsv = () =>
    exportTask.run(async () => {
      if (!data) return;
      const blob = new Blob([csvFor(data.series)], { type: "text/csv;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      try {
        const link = document.createElement("a");
        link.href = url;
        link.download = `monitoring-${group}.csv`;
        document.body.appendChild(link);
        link.click();
        link.remove();
      } finally {
        URL.revokeObjectURL(url);
      }
    });
  return (
    <>
      <Panel>
        <div className="filter-grid">
          <div className="field">
            <label htmlFor="monitoring-group">Группировка</label>
            <div>
              <select
                id="monitoring-group"
                value={group}
                onChange={(e) => setGroup(e.target.value as MonitoringGroup)}
              >
                {monitoringGroups.map((option) => (
                  <option key={option.id} value={option.id}>
                    {option.label}
                  </option>
                ))}
              </select>
            </div>
          </div>
        </div>
      </Panel>
      <Resource resource={resource}>
        {data && (
          <>
            <div className="metrics">
              <Metric label="Всего токенов" value={number(data.totals.total_tokens)} />
              <Metric label="Prompt" value={number(data.totals.prompt_tokens)} />
              <Metric label="Completion" value={number(data.totals.completion_tokens)} />
              <Metric label="Запросов" value={number(data.totals.requests)} />
            </div>
            <Panel title="Динамика расхода токенов">
              {data.series.length ? (
                <TokenChart points={data.series} />
              ) : (
                <Empty>За выбранный период запросов с токенами нет.</Empty>
              )}
            </Panel>
            <Panel
              title="Разбивка расхода"
              actions={
                <button
                  type="button"
                  className="secondary"
                  disabled={exportTask.busy || !data.series.length}
                  onClick={exportCsv}
                >
                  Экспорт CSV
                </button>
              }
            >
              <ErrorBox error={exportTask.error} />
              {data.series.length ? (
                <BreakdownTable points={data.series} caption="Расход токенов по группам" />
              ) : (
                <Empty>Разбивка за этот период пуста.</Empty>
              )}
            </Panel>
            <Panel title="Источник данных о токенах">
              <SourceBreakdown breakdown={data.token_source_breakdown} />
            </Panel>
          </>
        )}
      </Resource>
    </>
  );
}

export function Metric({ label, value }: { label: string; value: string }) {
  return (
    <section className="metric">
      <span>{label}</span>
      <strong>{value}</strong>
    </section>
  );
}

export function SourceBreakdown({
  breakdown,
}: {
  breakdown: Partial<Record<TokenSource, number>>;
}) {
  const present = tokenSources.filter((source) => breakdown[source]);
  if (!present.length) return <Empty>Данных о токенах за этот период нет.</Empty>;
  return (
    <div className="state-bars">
      {present.map((source) => (
        <div key={source}>
          <div>
            <span>{tokenSourceLabels[source]}</span>
            <strong>{number(breakdown[source] ?? 0)}</strong>
          </div>
        </div>
      ))}
    </div>
  );
}

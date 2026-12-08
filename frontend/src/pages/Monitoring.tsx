import { useState, type FormEvent } from "react";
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
  Field,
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

const emptyFilters = { from: "", to: "", group: "day" as MonitoringGroup, days: "7" };

export function Monitoring() {
  const [filters, setFilters] = useState(emptyFilters);
  const [applied, setApplied] = useState(emptyFilters);
  const [validation, setValidation] = useState("");
  const exportTask = useTask();
  const range = {
    from: applied.from ? new Date(applied.from).toISOString() : "",
    to: applied.to ? new Date(applied.to).toISOString() : "",
  };
  const group = applied.group;
  const resource = useResource(
    () =>
      api<MonitoringTokens>(
        "/monitoring/tokens" + query({ from: range.from, to: range.to, group_by: group }),
      ),
    [range.from, range.to, group],
  );
  const data = resource.data;
  const apply = (event: FormEvent) => {
    event.preventDefault();
    if (filters.from && filters.to && filters.from >= filters.to) {
      setValidation("Начало периода должно быть раньше окончания.");
      return;
    }
    setValidation("");
    setApplied(filters);
  };
  const reset = () => {
    setFilters(emptyFilters);
    setApplied(emptyFilters);
    setValidation("");
  };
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
        <form method="get" className="filter-grid" onSubmit={apply}>
          <Field label="Период">
            <select
              value={filters.days}
              onChange={(e) => {
                const value = e.target.value;
                setFilters({ ...filters, days: value, from: "", to: "" });
                if (value) {
                  const bounds = period(Number(value));
                  setApplied({
                    ...filters,
                    days: value,
                    from: bounds.from.slice(0, 16),
                    to: bounds.to.slice(0, 16),
                  });
                  setValidation("");
                }
              }}
            >
              <option value="7">Последние 7 дней</option>
              <option value="30">Последние 30 дней</option>
              <option value="90">Последние 90 дней</option>
              <option value="">Произвольный период</option>
            </select>
          </Field>
          <Field label="С даты">
            <input
              type="datetime-local"
              value={filters.from}
              onChange={(e) => setFilters({ ...filters, from: e.target.value, days: "" })}
            />
          </Field>
          <Field label="По дату">
            <input
              type="datetime-local"
              value={filters.to}
              onChange={(e) => setFilters({ ...filters, to: e.target.value, days: "" })}
            />
          </Field>
          <Field label="Группировка">
            <select
              value={filters.group}
              onChange={(e) =>
                setFilters({ ...filters, group: e.target.value as MonitoringGroup })
              }
            >
              {monitoringGroups.map((option) => (
                <option key={option.id} value={option.id}>
                  {option.label}
                </option>
              ))}
            </select>
          </Field>
          <div className="actions filter-actions">
            <button className="primary">Применить</button>
            <button type="button" className="secondary" onClick={reset}>
              Сбросить
            </button>
          </div>
        </form>
        {validation && (
          <p role="alert" className="error">
            {validation}
          </p>
        )}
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

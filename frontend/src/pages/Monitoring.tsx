import { api, query } from "../api";
import {
  tokenSourceLabels,
  tokenSources,
  type MonitoringGroup,
  type MonitoringTokens,
  type TokenSource,
} from "../types";
import { Empty, Panel, Resource, number, useResource } from "../ui";
import { TokenChart } from "../components/TokenChart";

function period(days: number) {
  const to = new Date();
  const from = new Date(to.getTime() - days * 86400000);
  return { from: from.toISOString(), to: to.toISOString() };
}

export function Monitoring() {
  const range = period(7);
  const group: MonitoringGroup = "day";
  const resource = useResource(
    () =>
      api<MonitoringTokens>(
        "/monitoring/tokens" + query({ from: range.from, to: range.to, group_by: group }),
      ),
    [range.from, range.to, group],
  );
  const data = resource.data;
  return (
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
          <Panel title="Источник данных о токенах">
            <SourceBreakdown breakdown={data.token_source_breakdown} />
          </Panel>
        </>
      )}
    </Resource>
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

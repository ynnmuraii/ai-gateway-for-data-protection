import { useState, type FormEvent } from "react";
import { api, downloadText, query } from "../api";
import { Icon } from "../Icons";
import {
  actionLabels,
  categories,
  categoryLabels,
  stateLabels,
  states,
  tokenSourceLabels,
  type Action,
  type ActivePolicy,
  type AuditEvent,
  type Message,
  type Page,
  type PolicySummary,
  type Preview,
  type PreviewSpan,
  type Statistics,
} from "../types";
import {
  Badge,
  date,
  Empty,
  ErrorBox,
  Field,
  Findings,
  Modal,
  number,
  Pagination,
  Panel,
  Resource,
  short,
  useResource,
  useTask,
} from "../ui";

function period(days: number) {
  const to = new Date();
  const from = new Date(to.getTime() - days * 86400000);
  return { from: from.toISOString(), to: to.toISOString() };
}
export function Dashboard() {
  const [days, setDays] = useState(7);
  const [range, setRange] = useState(() => period(7));
  const resource = useResource(async () => {
    const [stats, active, health] = await Promise.all([
      api<Statistics>("/statistics" + query(range)),
      api<ActivePolicy>("/active-policy"),
      api<{ status: string }>("/health/ready").catch(() => ({
        status: "unavailable",
      })),
    ]);
    return { stats, active, health };
  }, [range]);
  const data = resource.data;
  return (
    <>
      <div className="toolbar">
        <span />
        <div className="actions">
          <select
            aria-label="Период статистики"
            value={days}
            onChange={(e) => {
              const value = Number(e.target.value);
              setDays(value);
              setRange(period(value));
            }}
          >
            <option value={1}>Последние 24 часа</option>
            <option value={7}>Последние 7 дней</option>
            <option value={30}>Последние 30 дней</option>
          </select>
          <button className="secondary" onClick={() => setRange(period(days))}>
            Обновить
          </button>
        </div>
      </div>
      <Resource resource={resource}>
        {data && (
          <>
            <section className="protection-strip">
              <div>
                <span
                  className={`status-dot ${data.health.status === "ok" ? "" : "offline"}`}
                />
                <strong>
                  {data.health.status === "ok"
                    ? "Защита готова"
                    : "Шлюз не готов"}
                </strong>
              </div>
              <a href="#policies">Политика v{data.active.policy_version}<Icon name="arrow" size={16} /></a>
            </section>
            <div className="metrics">
              <Metric
                label="Всего запросов"
                value={number(data.stats.total_requests)}
              />
              <Metric
                label="Замаскировано"
                value={number(data.stats.decisions.MASK ?? 0)}
                tone="green"
              />
              <Metric
                label="Заблокировано"
                value={number(data.stats.decisions.BLOCK ?? 0)}
              />
              <Metric
                label="Задержка p95"
                value={
                  data.stats.latency.p95_ms === null
                    ? "—"
                    : number(data.stats.latency.p95_ms) + " мс"
                }
              />
            </div>
            <div className="grid-two">
              <Panel title="Обнаруженные категории">
                <Findings findings={data.stats.findings} />
              </Panel>
              <Panel title="Состояния запросов">
                {Object.entries(data.stats.states).length ? (
                  <div className="state-bars">
                    {Object.entries(data.stats.states).map(([state, count]) => (
                      <div key={state}>
                        <div>
                          <span>{stateLabels[state] ?? state}</span>
                          <strong>{number(count)}</strong>
                        </div>
                        <progress
                          value={count}
                          max={Math.max(data.stats.total_requests, 1)}
                          aria-label={stateLabels[state] ?? state}
                        />
                      </div>
                    ))}
                  </div>
                ) : (
                  <Empty>Запросов за этот период ещё нет.</Empty>
                )}
              </Panel>
            </div>
          </>
        )}
      </Resource>
    </>
  );
}
function Metric({
  label,
  value,
  tone = "",
}: {
  label: string;
  value: string;
  tone?: string;
}) {
  return (
    <section className={`metric ${tone}`}>
      <span>{label}</span>
      <strong>{value}</strong>
    </section>
  );
}

const emptyFilters = { from: "", to: "", state: "", decision: "", category: "", user_id: "" };
export function Audit() {
  const [filters, setFilters] = useState(emptyFilters);
  const [applied, setApplied] = useState<Record<string, string>>(emptyFilters);
  const [cursors, setCursors] = useState<string[]>([]);
  const [selected, setSelected] = useState<AuditEvent>();
  const [validation, setValidation] = useState("");
  const exportTask = useTask();
  const cursor = cursors[cursors.length - 1];
  const exportAudit = (format: "csv" | "jsonl") =>
    exportTask.run(async () => {
      const content = await downloadText(
        "/audit/export" + query({ ...applied, format }),
      );
      const blob = new Blob([content], {
        type: format === "csv" ? "text/csv;charset=utf-8" : "application/x-ndjson;charset=utf-8",
      });
      const url = URL.createObjectURL(blob);
      try {
        const link = document.createElement("a");
        link.href = url;
        link.download = `audit-export.${format}`;
        document.body.appendChild(link);
        link.click();
        link.remove();
      } finally {
        URL.revokeObjectURL(url);
      }
    });
  const resource = useResource(
    () =>
      api<Page<AuditEvent>>(
        "/audit" + query({ ...applied, limit: 25, cursor }),
      ),
    [applied, cursor],
  );
  const apply = (event: FormEvent) => {
    event.preventDefault();
    if (filters.from && filters.to && filters.from >= filters.to) {
      setValidation("Начало периода должно быть раньше окончания.");
      return;
    }
    setValidation("");
    setCursors([]);
    setApplied({
      ...filters,
      from: filters.from ? new Date(filters.from).toISOString() : "",
      to: filters.to ? new Date(filters.to).toISOString() : "",
    });
  };
  return (
    <>
      <Panel>
        <form method="get" className="filter-grid" onSubmit={apply}>
          <Field label="С даты">
            <input
              type="datetime-local"
              value={filters.from}
              onChange={(e) => setFilters({ ...filters, from: e.target.value })}
            />
          </Field>
          <Field label="По дату">
            <input
              type="datetime-local"
              value={filters.to}
              onChange={(e) => setFilters({ ...filters, to: e.target.value })}
            />
          </Field>
          <Field label="Решение">
            <select
              value={filters.decision}
              onChange={(e) =>
                setFilters({ ...filters, decision: e.target.value })
              }
            >
              <option value="">Все решения</option>
              {(["ALLOW", "MASK", "BLOCK"] as Action[]).map((action) => (
                <option key={action} value={action}>
                  {actionLabels[action]}
                </option>
              ))}
            </select>
          </Field>
          <Field label="Категория">
            <select value={filters.category} onChange={(e) => setFilters({...filters, category: e.target.value})}>
              <option value="">Все категории</option>
              {categories.map((category) => <option key={category} value={category}>{categoryLabels[category]}</option>)}
            </select>
          </Field>
          <Field label="Состояние">
            <select
              value={filters.state}
              onChange={(e) =>
                setFilters({ ...filters, state: e.target.value })
              }
            >
              <option value="">Все состояния</option>
              {states.map((state) => (
                <option key={state} value={state}>
                  {stateLabels[state]}
                </option>
              ))}
            </select>
          </Field>
          <Field label="ID пользователя">
            <input
              value={filters.user_id}
              placeholder="UUID"
              pattern="[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
              onChange={(e) =>
                setFilters({ ...filters, user_id: e.target.value })
              }
            />
          </Field>
          <div className="actions filter-actions">
            <button className="primary">Применить</button>
            <button
              type="button"
              className="secondary"
              onClick={() => {
                setFilters(emptyFilters);
                setApplied(emptyFilters);
                setCursors([]);
                setValidation("");
              }}
            >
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
      <Panel
        title="События"
        actions={
          <div className="actions">
            <button
              type="button"
              className="secondary"
              disabled={exportTask.busy}
              onClick={() => exportAudit("csv")}
            >
              Экспорт CSV
            </button>
            <button
              type="button"
              className="secondary"
              disabled={exportTask.busy}
              onClick={() => exportAudit("jsonl")}
            >
              Экспорт JSONL
            </button>
            <button className="secondary" onClick={resource.reload}>
              Обновить
            </button>
          </div>
        }
      >
        <ErrorBox error={exportTask.error} />
        {!!resource.data?.items.length && (
          <p className="token-summary">
            Токены на странице:{" "}
            <strong className="numeric">
              {number(
                resource.data.items.reduce(
                  (sum, event) => sum + (event.total_tokens ?? 0),
                  0,
                ),
              )}
            </strong>{" "}
            · оценено:{" "}
            <strong className="numeric">
              {number(
                resource.data.items.filter(
                  (event) => event.token_source === "estimated",
                ).length,
              )}
            </strong>
          </p>
        )}
        <Resource resource={resource}>
          {resource.data?.items.length ? (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Время / запрос</th>
                    <th>Решение</th>
                    <th>Состояние</th>
                    <th>Обнаружено</th>
                    <th>Токены</th>
                    <th>Провайдер / время</th>
                    <th>
                      <span className="sr-only">Действия</span>
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {resource.data.items.map((event) => (
                    <tr key={event.id}>
                      <td>
                        {date(event.occurred_at)}
                        <small className="mono">
                          {short(event.request_id)}
                        </small>
                      </td>
                      <td>
                        <Badge value={event.decision} />
                      </td>
                      <td>{stateLabels[event.state] ?? event.state}</td>
                      <td>
                        {event.findings.reduce((sum, f) => sum + f.count, 0)}
                      </td>
                      <td className="numeric">
                        {event.total_tokens == null
                          ? "—"
                          : number(event.total_tokens)}
                        <small>{tokenSourceLabels[event.token_source ?? "none"]}</small>
                      </td>
                      <td>
                        {event.provider_label}
                        <small>
                          {event.duration_ms == null
                            ? "—"
                            : number(event.duration_ms) + " мс"}
                        </small>
                      </td>
                      <td>
                        <button
                          className="text-button"
                          onClick={() => setSelected(event)}
                        >
                          Подробнее
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <Empty>
              Событий по этим фильтрам нет. Измените период или решение.
            </Empty>
          )}
          <Pagination
            next={resource.data?.next_cursor}
            back={!!cursors.length}
            onBack={() => setCursors((v) => v.slice(0, -1))}
            onNext={() => {
              if (resource.data?.next_cursor)
                setCursors((v) => [...v, resource.data!.next_cursor!]);
            }}
          />
        </Resource>
      </Panel>
      {selected && (
        <Modal title="Событие запроса" onClose={() => setSelected(undefined)}>
          <div className="detail-hero">
            <Badge value={selected.decision} />
            <strong>{stateLabels[selected.state] ?? selected.state}</strong>
            <span>{date(selected.occurred_at)}</span>
          </div>
          <dl className="details">
            <Detail label="ID запроса" value={selected.request_id} />
            <Detail label="ID пользователя" value={selected.user_id} />
            <Detail label="ID интеграции" value={selected.integration_id} />
            <Detail label="ID политики" value={selected.policy_version_id} />
            <Detail
              label="Провайдер"
              value={`${selected.provider_label} · ревизия ${selected.provider_config_revision}`}
            />
            <Detail label="Модель" value={selected.model ?? "—"} />
            <Detail
              label="Длительность"
              value={
                selected.duration_ms == null
                  ? "—"
                  : selected.duration_ms + " мс"
              }
            />
            <Detail
              label="Первый байт"
              value={
                selected.first_byte_ms == null
                  ? "—"
                  : selected.first_byte_ms + " мс"
              }
            />
            <Detail
              label="HTTP провайдера"
              value={selected.provider_http_status ?? "—"}
            />
            <Detail
              label="Сообщения / размер"
              value={`${selected.message_count ?? "—"} / ${selected.request_bytes ?? "—"} байт`}
            />
            <Detail
              label="Поток / фрагменты"
              value={`${selected.stream ? "Да" : "Нет"} / ${selected.output_chunks_forwarded}`}
            />
            <Detail
              label="Код ошибки"
              value={selected.safe_error_code ?? "—"}
            />
            <Detail
              label="Токены prompt / completion"
              value={
                selected.total_tokens == null
                  ? "—"
                  : `${number(selected.prompt_tokens ?? 0)} / ${number(selected.completion_tokens ?? 0)}`
              }
            />
            <Detail
              label="Всего токенов"
              value={selected.total_tokens == null ? "—" : number(selected.total_tokens)}
            />
            <Detail
              label="Источник токенов"
              value={tokenSourceLabels[selected.token_source ?? "none"]}
            />
            {selected.outcome_deadline_at && (
              <Detail
                label="Срок ожидания исхода"
                value={date(selected.outcome_deadline_at)}
              />
            )}
          </dl>
          <h3>Обнаруженные категории</h3>
          <Findings findings={selected.findings} />
          <h3>История состояний</h3>
          <ol className="timeline">
            {selected.states.map((state) => (
              <li key={state.sequence}>
                <strong>{stateLabels[state.state] ?? state.state}</strong>
                <span>{date(state.occurred_at)}</span>
                {state.safe_error_code && (
                  <small>{state.safe_error_code}</small>
                )}
              </li>
            ))}
          </ol>
        </Modal>
      )}
    </>
  );
}
function Detail({ label, value }: { label: string; value: string | number }) {
  return (
    <>
      <dt>{label}</dt>
      <dd>{value}</dd>
    </>
  );
}

const actionPriority: Record<Action, number> = { BLOCK: 3, MASK: 2, ALLOW: 1 };
function HighlightedMessage({
  content,
  spans,
}: {
  content: string;
  spans: PreviewSpan[];
}) {
  const chars = Array.from(content);
  const sorted = [...spans].sort(
    (a, b) =>
      a.start - b.start ||
      actionPriority[b.action] - actionPriority[a.action] ||
      b.end - a.end,
  );
  const parts: (string | { span: PreviewSpan; text: string })[] = [];
  let cursor = 0;
  for (const span of sorted) {
    if (span.start < cursor || span.end <= span.start || span.end > chars.length)
      continue;
    if (span.start > cursor) parts.push(chars.slice(cursor, span.start).join(""));
    parts.push({ span, text: chars.slice(span.start, span.end).join("") });
    cursor = span.end;
  }
  if (cursor < chars.length) parts.push(chars.slice(cursor).join(""));
  return (
    <div className="span-preview mono">
      {parts.map((part, index) =>
        typeof part === "string" ? (
          part
        ) : (
          <mark
            key={index}
            className={`span-highlight ${part.span.action.toLowerCase()}`}
            data-category={part.span.category}
            title={`${categoryLabels[part.span.category]} · ${actionLabels[part.span.action]}`}
          >
            {part.text}
          </mark>
        ),
      )}
    </div>
  );
}

export function PreviewPage() {
  const [messages, setMessages] = useState<Message[]>([
    { role: "user", content: "" },
  ]);
  const [policy, setPolicy] = useState("");
  const [result, setResult] = useState<Preview>();
  const task = useTask();
  const policies = useResource(() => api<PolicySummary[]>("/policy-versions"));
  const update = (index: number, part: Partial<Message>) => {
    setMessages((v) => v.map((m, i) => (i === index ? { ...m, ...part } : m)));
    setResult(undefined);
  };
  const submit = (event: FormEvent) => {
    event.preventDefault();
    setResult(undefined);
    task.run(async () =>
      setResult(
        await api<Preview>("/preview", "POST", {
          messages,
          ...(policy ? { policy_version_id: policy } : {}),
        }),
      ),
    );
  };
  return (
    <>
      <div className="privacy-caption"><Icon name="shield" size={16} />Локальная проверка · без отправки в LLM</div>
      <form method="post" onSubmit={submit}>
        <div className="preview-layout">
          <Panel
            title="Входящий текст"
            actions={
              <button
                className="text-button"
                aria-label="Очистить"
                type="button"
                disabled={task.busy}
                onClick={() => {
                  setMessages([{ role: "user", content: "" }]);
                  setResult(undefined);
                  task.clear();
                }}
              >
                <Icon name="trash" size={18} />
              </button>
            }
          >
            <Field label="Политика проверки">
              <select
                value={policy}
                disabled={task.busy}
                onChange={(e) => {
                  setPolicy(e.target.value);
                  setResult(undefined);
                }}
              >
                <option value="">Активная политика</option>
                {policies.data?.map((v) => (
                  <option value={v.id} key={v.id}>
                    Версия {v.version} ·{" "}
                    {v.status === "draft" ? "черновик" : "опубликована"}
                  </option>
                ))}
              </select>
            </Field>
            <ErrorBox error={policies.error} />
            {messages.map((message, index) => (
              <div className="message-input" key={index}>
                <div className="message-toolbar">
                  <label>
                    Сообщение {index + 1}
                    <select
                      aria-label={`Роль сообщения ${index + 1}`}
                      value={message.role}
                      disabled={task.busy}
                      onChange={(e) =>
                        update(index, {
                          role: e.target.value as Message["role"],
                        })
                      }
                    >
                      <option value="user">Пользователь</option>
                      <option value="system">Система</option>
                      <option value="assistant">Ассистент</option>
                    </select>
                  </label>
                  {messages.length > 1 && (
                    <button
                      className="text-button"
                      type="button"
                      disabled={task.busy}
                      onClick={() => {
                        setMessages((v) => v.filter((_, i) => i !== index));
                        setResult(undefined);
                      }}
                    >
                      Удалить
                    </button>
                  )}
                </div>
                <textarea
                  aria-label={`Текст сообщения ${index + 1}`}
                  rows={7}
                  value={message.content}
                  required
                  disabled={task.busy}
                  maxLength={262144}
                  placeholder="Например: отправьте отчёт на analyst@example.com"
                  onChange={(e) => update(index, { content: e.target.value })}
                />
              </div>
            ))}
            <div className="actions spread">
              <button
                type="button"
                className="secondary"
                disabled={task.busy || messages.length >= 100}
                onClick={() => {
                  setMessages((v) => [...v, { role: "user", content: "" }]);
                  setResult(undefined);
                }}
              >
                + Сообщение
              </button>
              <button className="primary" disabled={task.busy}>
                {task.busy ? "Проверка…" : <>Проверить текст<Icon name="arrow" size={16} /></>}
              </button>
            </div>
            <ErrorBox error={task.error} />
          </Panel>
          <Panel title="Результат проверки">
            {result ? (
              <>
                <div
                  className={`preview-decision ${result.decision.toLowerCase()}`}
                >
                  <Badge value={result.decision} />
                  <p>
                    {result.decision === "BLOCK"
                      ? "Передача остановлена. Провайдер не получит сообщения."
                      : result.decision === "MASK"
                        ? "Чувствительные значения заменены."
                        : "Текст разрешён политикой."}
                  </p>
                  <small>
                    {number(result.duration_ms)} мс · политика{" "}
                    <span className="mono">
                      {short(result.policy_version_id)}
                    </span>
                  </small>
                </div>
                {result.findings.length > 0 && (
                  <div className="preview-counts">
                    {categories
                      .filter((category) =>
                        result.findings.some((f) => f.category === category),
                      )
                      .map((category) => (
                        <div key={category}>
                          <span>{categoryLabels[category]}</span>
                          <strong>
                            {result.findings
                              .filter((f) => f.category === category)
                              .reduce((n, f) => n + f.count, 0)}
                          </strong>
                        </div>
                      ))}
                  </div>
                )}
                {result.spans && result.spans.length > 0 && (
                  <>
                    <h3>Найденные фрагменты</h3>
                    {messages.map((message, index) => {
                      const messageSpans = result.spans!.filter(
                        (span) => span.message_index === index,
                      );
                      if (!messageSpans.length) return null;
                      return (
                        <div className="output-message" key={`span-${index}`}>
                          <small>{message.role}</small>
                          <HighlightedMessage
                            content={message.content}
                            spans={messageSpans}
                          />
                        </div>
                      );
                    })}
                  </>
                )}
                {result.decision !== "BLOCK" && (
                  <>
                    <h3>Сообщения после проверки</h3>
                    {result.messages.map((message, index) => (
                      <div className="output-message" key={index}>
                        <small>{message.role}</small>
                        <pre>{message.content}</pre>
                      </div>
                    ))}
                  </>
                )}
              </>
            ) : (
              <div className="preview-empty">
                <Icon name="shield" size={32} />
                <p>Результат появится здесь</p>
              </div>
            )}
          </Panel>
        </div>
      </form>
    </>
  );
}

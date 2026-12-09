import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import App from "./App";
import { setSession } from "./api";
import type { MonitoringTokens, Session } from "./types";

const session: Session = {
  user: {
    id: "admin-id",
    username: "admin",
    display_name: "Администратор",
    role: "admin",
  },
  csrf_token: "memory-csrf",
  expires_at: "2030-01-01T00:00:00Z",
};

const populated: MonitoringTokens = {
  from: null,
  to: null,
  group_by: "model",
  series: [
    {
      key: "m-a",
      requests: 2,
      prompt_tokens: 11,
      completion_tokens: 6,
      total_tokens: 17,
    },
    {
      key: "m-b",
      requests: 1,
      prompt_tokens: 20,
      completion_tokens: 4,
      total_tokens: 24,
    },
  ],
  totals: {
    requests: 3,
    prompt_tokens: 31,
    completion_tokens: 10,
    total_tokens: 41,
  },
  token_source_breakdown: { provider: 2, estimated: 1 },
  estimated_share: 0.333,
};

const empty: MonitoringTokens = {
  ...populated,
  series: [],
  totals: { requests: 0, prompt_tokens: 0, completion_tokens: 0, total_tokens: 0 },
  token_source_breakdown: {},
  estimated_share: 0,
};

function mockApi(handler: (path: string) => unknown) {
  const fetcher = vi.fn(async (url: string) => {
    const path = url.replace("/admin/api", "");
    const body = path === "/auth/me" ? session : handler(path);
    return new Response(JSON.stringify(body ?? {}), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });
  });
  vi.stubGlobal("fetch", fetcher);
  return fetcher;
}

describe("monitoring page", () => {
  beforeEach(() => {
    setSession(null);
    vi.unstubAllGlobals();
    location.hash = "#monitoring";
  });

  it("renders token KPI cards and the source breakdown", async () => {
    mockApi(() => populated);
    render(<App />);
    await screen.findByText("Всего токенов");
    const metrics = document.querySelector(".metrics")!;
    expect(within(metrics as HTMLElement).getByText("41")).toBeTruthy();
    expect(within(metrics as HTMLElement).getByText("31")).toBeTruthy();
    expect(within(metrics as HTMLElement).getByText("10")).toBeTruthy();
    expect(within(metrics as HTMLElement).getByText("Запросов")).toBeTruthy();
    await screen.findByText("От провайдера");
    await screen.findByText("Оценка");
  });

  it("shows an empty state instead of a chart when there is no data", async () => {
    mockApi(() => empty);
    render(<App />);
    await screen.findByText("За выбранный период запросов с токенами нет.");
    expect(document.querySelector(".token-chart")).toBeNull();
    expect(screen.getByText("Разбивка за этот период пуста.")).toBeTruthy();
  });

  it("draws the stacked chart with an accessible title", async () => {
    mockApi(() => populated);
    render(<App />);
    await screen.findByText("Динамика расхода токенов");
    const chart = document.querySelector(".token-chart svg");
    expect(chart).not.toBeNull();
    expect(chart?.querySelector("title")?.textContent).toContain("токенов");
    expect(document.querySelectorAll(".token-chart-prompt").length).toBe(2);
    expect(document.querySelectorAll(".token-chart-completion").length).toBe(2);
  });

  it("sorts the breakdown table and exports it as CSV", async () => {
    const createUrl = vi.fn(() => "blob:monitoring");
    const revokeUrl = vi.fn();
    vi.stubGlobal(
      "URL",
      Object.assign(URL, { createObjectURL: createUrl, revokeObjectURL: revokeUrl }),
    );
    mockApi(() => populated);
    render(<App />);
    await screen.findByText("Разбивка расхода");
    const table = screen.getByRole("table");
    const before = within(table)
      .getAllByRole("row")
      .slice(1)
      .map((row) => row.querySelector("td")?.textContent);
    expect(before).toEqual(["m-b", "m-a"]);
    await userEvent.click(within(table).getByRole("button", { name: /Всего/ }));
    const after = within(table)
      .getAllByRole("row")
      .slice(1)
      .map((row) => row.querySelector("td")?.textContent);
    expect(after).toEqual(["m-a", "m-b"]);
    await userEvent.click(screen.getByRole("button", { name: "Экспорт CSV" }));
    await waitFor(() => expect(createUrl).toHaveBeenCalled());
    expect(revokeUrl).toHaveBeenCalledWith("blob:monitoring");
  });

  it("applies period and grouping filters and resets them", async () => {
    const fetcher = mockApi(() => populated);
    render(<App />);
    await screen.findByText("Всего токенов");
    await userEvent.selectOptions(screen.getByLabelText("Группировка"), "model");
    await userEvent.click(screen.getByRole("button", { name: "Применить" }));
    await waitFor(() =>
      expect(
        fetcher.mock.calls.some(([url]) => String(url).includes("group_by=model")),
      ).toBe(true),
    );
    await userEvent.click(screen.getByRole("button", { name: "Сбросить" }));
    await waitFor(() =>
      expect(
        fetcher.mock.calls.some(([url]) => String(url).includes("group_by=day")),
      ).toBe(true),
    );
  });

  it("rejects an inverted custom period without requesting data", async () => {
    const fetcher = mockApi(() => populated);
    render(<App />);
    await screen.findByText("Всего токенов");
    const before = fetcher.mock.calls.length;
    const from = screen.getByLabelText("С даты");
    const to = screen.getByLabelText("По дату");
    await userEvent.clear(from);
    await userEvent.type(from, "2026-12-10T10:00");
    await userEvent.clear(to);
    await userEvent.type(to, "2026-12-01T10:00");
    await userEvent.click(screen.getByRole("button", { name: "Применить" }));
    await screen.findByText("Начало периода должно быть раньше окончания.");
    expect(fetcher.mock.calls.length).toBe(before);
  });

  it("shows token columns in the audit table and event dialog", async () => {
    location.hash = "#audit";
    const event = {
      id: "event-1",
      request_id: "request-1",
      occurred_at: "2026-12-01T10:00:00Z",
      state: "completed",
      integration_id: "integration-1",
      user_id: "user-1",
      policy_version_id: "policy-1",
      provider_config_revision: 1,
      provider_label: "Local simulator",
      decision: "ALLOW",
      stream: false,
      output_chunks_forwarded: 0,
      model: "demo-model",
      request_bytes: 100,
      message_count: 1,
      duration_ms: 12,
      first_byte_ms: 5,
      provider_http_status: 200,
      safe_error_code: null,
      prompt_tokens: 8,
      completion_tokens: 2,
      total_tokens: 10,
      token_source: "provider",
      findings: [],
      states: [],
    };
    mockApi((path) =>
      path.startsWith("/audit") ? { items: [event], next_cursor: null } : {},
    );
    render(<App />);
    await screen.findByText(/Токены на странице:/);
    const table = screen.getByRole("table");
    expect(within(table).getByText("10")).toBeTruthy();
    await userEvent.click(screen.getByRole("button", { name: "Подробнее" }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText("Всего токенов")).toBeTruthy();
    expect(within(dialog).getByText("Источник токенов")).toBeTruthy();
    expect(within(dialog).getByText("От провайдера")).toBeTruthy();
  });
});

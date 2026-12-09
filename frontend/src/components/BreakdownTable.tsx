import { useMemo, useState } from "react";
import { number } from "../ui";
import type { TokenSeriesPoint } from "../types";

type SortKey = "key" | "requests" | "prompt_tokens" | "completion_tokens" | "total_tokens";

const columns: { id: SortKey; label: string; numeric: boolean }[] = [
  { id: "key", label: "Значение", numeric: false },
  { id: "requests", label: "Запросов", numeric: true },
  { id: "prompt_tokens", label: "Prompt", numeric: true },
  { id: "completion_tokens", label: "Completion", numeric: true },
  { id: "total_tokens", label: "Всего", numeric: true },
];

export function csvFor(points: TokenSeriesPoint[]) {
  const header = "key,requests,prompt_tokens,completion_tokens,total_tokens";
  const body = points.map(
    (p) =>
      [p.key, p.requests, p.prompt_tokens, p.completion_tokens, p.total_tokens].join(","),
  );
  return [header, ...body].join("\n") + "\n";
}

export function BreakdownTable({
  points,
  caption,
}: {
  points: TokenSeriesPoint[];
  caption: string;
}) {
  const [sort, setSort] = useState<SortKey>("total_tokens");
  const [ascending, setAscending] = useState(false);
  const sorted = useMemo(() => {
    const copy = [...points];
    copy.sort((a, b) => {
      const left = a[sort];
      const right = b[sort];
      const order =
        typeof left === "number" && typeof right === "number"
          ? left - right
          : String(left).localeCompare(String(right));
      return ascending ? order : -order;
    });
    return copy;
  }, [points, sort, ascending]);
  const toggle = (key: SortKey) => {
    if (sort === key) setAscending((value) => !value);
    else {
      setSort(key);
      setAscending(key === "key");
    }
  };
  return (
    <div className="table-wrap" tabIndex={0} role="group" aria-label={caption}>
      <table>
        <caption className="sr-only">{caption}</caption>
        <thead>
          <tr>
            {columns.map((column) => (
              <th
                key={column.id}
                scope="col"
                aria-sort={
                  sort === column.id ? (ascending ? "ascending" : "descending") : "none"
                }
              >
                <button
                  type="button"
                  className="sort-button"
                  onClick={() => toggle(column.id)}
                >
                  {column.label}
                  <span aria-hidden="true">
                    {sort === column.id ? (ascending ? "↑" : "↓") : "↕"}
                  </span>
                </button>
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {sorted.map((point) => (
            <tr key={point.key}>
              <td>{point.key}</td>
              <td className="numeric">{number(point.requests)}</td>
              <td className="numeric">{number(point.prompt_tokens)}</td>
              <td className="numeric">{number(point.completion_tokens)}</td>
              <td className="numeric">{number(point.total_tokens)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

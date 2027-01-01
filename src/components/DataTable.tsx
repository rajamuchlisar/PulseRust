/**
 * Reusable DataTable with sort, search, filter, column visibility, row selection,
 * pagination, copy/export selected CSV, reset view, and local horizontal scroll (UI10-002, UI10-003).
 */

import { useMemo, useState } from "react";

export interface ColumnDef<T> {
  key: string;
  label: string;
  render: (row: T) => React.ReactNode;
  sortValue?: (row: T) => string | number;
  csvValue?: (row: T) => string;
}

interface DataTableProps<T extends { id: string }> {
  rows: T[];
  columns: ColumnDef<T>[];
  emptyMessage: string;
  onRowClick?: (row: T) => void;
  pageSize?: number;
}

export function DataTable<T extends { id: string }>({
  rows,
  columns,
  emptyMessage,
  onRowClick,
  pageSize = 25,
}: DataTableProps<T>) {
  const [search, setSearch] = useState("");
  const [sortKey, setSortKey] = useState<string | null>(null);
  const [sortDir, setSortDir] = useState<"asc" | "desc">("desc");
  const [page, setPage] = useState(0);
  const [hiddenCols, setHiddenCols] = useState<string[]>([]);
  const [selectedIds, setSelectedIds] = useState<string[]>([]);

  const visibleColumns = useMemo(
    () => columns.filter((c) => !hiddenCols.includes(c.key)),
    [columns, hiddenCols]
  );

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    let list = rows;
    if (q) {
      list = rows.filter((row) =>
        columns.some((col) => {
          const val = col.csvValue ? col.csvValue(row) : String(col.sortValue?.(row) ?? "");
          return val.toLowerCase().includes(q);
        })
      );
    }
    if (sortKey) {
      const col = columns.find((c) => c.key === sortKey);
      if (col?.sortValue) {
        const getter = col.sortValue;
        list = [...list].sort((a, b) => {
          const va = getter(a);
          const vb = getter(b);
          const cmp =
            typeof va === "number" && typeof vb === "number"
              ? va - vb
              : String(va).localeCompare(String(vb));
          return sortDir === "asc" ? cmp : -cmp;
        });
      }
    }
    return list;
  }, [rows, search, sortKey, sortDir, columns]);

  const totalPages = Math.max(1, Math.ceil(filtered.length / pageSize));
  const safePage = Math.min(page, totalPages - 1);
  const paged = filtered.slice(safePage * pageSize, (safePage + 1) * pageSize);

  const toggleSort = (key: string) => {
    if (sortKey === key) {
      setSortDir((d) => (d === "asc" ? "desc" : "asc"));
    } else {
      setSortKey(key);
      setSortDir("desc");
    }
  };

  const toggleSelect = (id: string) => {
    setSelectedIds((prev) =>
      prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]
    );
  };

  const copySelectedCsv = () => {
    const targetRows =
      selectedIds.length > 0 ? filtered.filter((r) => selectedIds.includes(r.id)) : filtered;
    const header = visibleColumns.map((c) => c.label).join(",");
    const body = targetRows
      .map((r) =>
        visibleColumns
          .map((c) => {
            const raw = c.csvValue ? c.csvValue(r) : String(c.sortValue?.(r) ?? "");
            const guarded = /^[=+\-@\t\r]/.test(raw) ? `'${raw}` : raw;
            return `"${guarded.replace(/"/g, '""')}"`;
          })
          .join(",")
      )
      .join("\n");
    void navigator.clipboard?.writeText(`${header}\n${body}`);
  };

  const resetView = () => {
    setSearch("");
    setSortKey(null);
    setSortDir("desc");
    setHiddenCols([]);
    setSelectedIds([]);
    setPage(0);
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
      <div className="space-between">
        <div className="row">
          <input
            type="text"
            aria-label="Filter table rows"
            placeholder="Filter / search rows..."
            value={search}
            onChange={(e) => {
              setSearch(e.target.value);
              setPage(0);
            }}
          />
          <button type="button" className="btn" onClick={copySelectedCsv}>
            Copy {selectedIds.length > 0 ? `Selected (${selectedIds.length})` : "Filtered"} CSV
          </button>
          <button type="button" className="btn" onClick={resetView}>
            Reset Table
          </button>
        </div>

        <div className="row">
          {columns.map((c) => (
            <label key={c.key} className="row muted" style={{ fontSize: 11.5, cursor: "pointer" }}>
              <input
                type="checkbox"
                checked={!hiddenCols.includes(c.key)}
                onChange={() =>
                  setHiddenCols((prev) =>
                    prev.includes(c.key)
                      ? prev.filter((k) => k !== c.key)
                      : prev.length + 1 < columns.length
                        ? [...prev, c.key]
                        : prev
                  )
                }
              />
              {c.label}
            </label>
          ))}
        </div>
      </div>

      <div className="table-wrap">
        <table className="data-table">
          <thead>
            <tr>
              <th style={{ width: 32 }}>Sel</th>
              {visibleColumns.map((col) => (
                <th key={col.key}>
                  <button
                    type="button"
                    className="btn"
                    style={{ padding: "2px 6px", fontSize: 11.5, border: "none", background: "transparent" }}
                    onClick={() => toggleSort(col.key)}
                  >
                    {col.label}
                    {sortKey === col.key ? (sortDir === "asc" ? " ▲" : " ▼") : ""}
                  </button>
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {paged.length === 0 ? (
              <tr>
                <td colSpan={visibleColumns.length + 1} className="muted" style={{ padding: 20 }}>
                  {emptyMessage}
                </td>
              </tr>
            ) : (
              paged.map((row) => (
                <tr
                  key={row.id}
                  onClick={() => onRowClick?.(row)}
                  style={{ cursor: onRowClick ? "pointer" : "default" }}
                >
                  <td onClick={(e) => e.stopPropagation()}>
                    <input
                      type="checkbox"
                      aria-label={`Select row ${row.id}`}
                      checked={selectedIds.includes(row.id)}
                      onChange={() => toggleSelect(row.id)}
                    />
                  </td>
                  {visibleColumns.map((col) => (
                    <td key={col.key}>{col.render(row)}</td>
                  ))}
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      <div className="space-between muted" style={{ fontSize: 12 }}>
        <span>
          Showing {paged.length} of {filtered.length} rows (Page {safePage + 1}/{totalPages})
        </span>
        <div className="row">
          <button
            type="button"
            className="btn"
            disabled={safePage === 0}
            onClick={() => setPage((p) => Math.max(0, p - 1))}
          >
            Previous
          </button>
          <button
            type="button"
            className="btn"
            disabled={safePage + 1 >= totalPages}
            onClick={() => setPage((p) => Math.min(totalPages - 1, p + 1))}
          >
            Next
          </button>
        </div>
      </div>
    </div>
  );
}

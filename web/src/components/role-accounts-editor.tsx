"use client";

import * as React from "react";

import { PlusIcon, Trash2Icon } from "lucide-react";
import { useTranslations } from "next-intl";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import type { RoleAccountInput } from "@/lib/types";

// headersToText / textToHeaders convert between the stored map and the "Key: value"
// one-per-line textarea. Blank lines and lines without a colon are ignored.
function headersToText(h: Record<string, string>): string {
  return Object.entries(h)
    .map(([k, v]) => `${k}: ${v}`)
    .join("\n");
}
function textToHeaders(text: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of text.split("\n")) {
    const i = line.indexOf(":");
    if (i <= 0) continue;
    const k = line.slice(0, i).trim();
    const v = line.slice(i + 1).trim();
    if (k) out[k] = v;
  }
  return out;
}

function emptyAccount(): RoleAccountInput {
  return { role: "", origin: "", username: "", email: "", password: "", notes: "", headers: {} };
}

// RoleAccountsEditor is a controlled multi-row editor for per-task role accounts
// (P2 authorization-matrix testing). It does not persist — the parent decides when
// to submit. Headers are held as local raw text per row so mid-typing isn't lost.
export function RoleAccountsEditor({
  value,
  onChange,
}: {
  value: RoleAccountInput[];
  onChange: (v: RoleAccountInput[]) => void;
}) {
  const t = useTranslations("roleAccounts");
  const [headerText, setHeaderText] = React.useState<string[]>(() => value.map((a) => headersToText(a.headers)));

  // Keep the local header-text array length in sync when rows are added/removed or
  // the whole list is reset externally (e.g. template load / form reset).
  React.useEffect(() => {
    setHeaderText((prev) => {
      if (prev.length === value.length) return prev;
      return value.map((a, i) => prev[i] ?? headersToText(a.headers));
    });
  }, [value]);

  function update(i: number, patch: Partial<RoleAccountInput>) {
    onChange(value.map((r, idx) => (idx === i ? { ...r, ...patch } : r)));
  }
  function updateHeaders(i: number, text: string) {
    setHeaderText((prev) => prev.map((s, idx) => (idx === i ? text : s)));
    update(i, { headers: textToHeaders(text) });
  }
  function remove(i: number) {
    onChange(value.filter((_, idx) => idx !== i));
    setHeaderText((prev) => prev.filter((_, idx) => idx !== i));
  }
  function add() {
    onChange([...value, emptyAccount()]);
    setHeaderText((prev) => [...prev, ""]);
  }

  return (
    <div className="grid gap-3">
      {value.map((r, i) => (
        // biome-ignore lint/suspicious/noArrayIndexKey: rows have no stable id; controlled by index
        <div key={i} className="grid gap-2 rounded-md border border-border p-3">
          <div className="flex items-center gap-2">
            <Input
              className="w-[140px] shrink-0"
              placeholder={t("rolePlaceholder")}
              value={r.role}
              onChange={(e) => update(i, { role: e.target.value })}
            />
            <Input
              className="flex-1"
              placeholder={t("originPlaceholder")}
              value={r.origin}
              onChange={(e) => update(i, { origin: e.target.value })}
            />
            <Button type="button" variant="ghost" size="icon" onClick={() => remove(i)} aria-label={t("remove")}>
              <Trash2Icon className="size-4" />
            </Button>
          </div>
          <div className="flex items-center gap-2">
            <Input
              className="flex-1"
              placeholder={t("usernamePlaceholder")}
              value={r.username}
              onChange={(e) => update(i, { username: e.target.value })}
            />
            <Input
              className="flex-1"
              type="email"
              placeholder={t("emailPlaceholder")}
              value={r.email}
              onChange={(e) => update(i, { email: e.target.value })}
            />
            <Input
              className="flex-1"
              type="password"
              autoComplete="off"
              placeholder={t("passwordPlaceholder")}
              value={r.password}
              onChange={(e) => update(i, { password: e.target.value })}
            />
          </div>
          <Textarea
            rows={2}
            className="font-mono text-xs"
            placeholder={t("headersPlaceholder")}
            value={headerText[i] ?? ""}
            onChange={(e) => updateHeaders(i, e.target.value)}
          />
          <Input
            placeholder={t("notesPlaceholder")}
            value={r.notes}
            onChange={(e) => update(i, { notes: e.target.value })}
          />
        </div>
      ))}
      <Button type="button" variant="outline" size="sm" className="w-fit" onClick={add}>
        <PlusIcon className="size-4" /> {t("add")}
      </Button>
    </div>
  );
}

"use client";

import * as React from "react";

import { ArrowDownIcon, ArrowUpIcon, PlusIcon, Trash2Icon } from "lucide-react";
import { useTranslations } from "next-intl";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { ChainMemberInput, Finding, Severity } from "@/lib/types";

const SEVERITIES: Severity[] = ["critical", "high", "medium", "low"];
function severityRank(s: string): number {
  return { critical: 4, high: 3, medium: 2, low: 1 }[s] ?? 0;
}
// rollupSeverity mirrors the server: the most severe among the selected members.
function rollupSeverity(findings: Finding[]): Severity {
  let best: Severity = "low";
  let rank = 0;
  for (const f of findings) {
    if (severityRank(f.severity) > rank) {
      rank = severityRank(f.severity);
      best = f.severity;
    }
  }
  return rank > 0 ? best : "high";
}
function memberKey(f: Finding): string {
  return f.finding_id ?? f.id;
}

// ChainBuilder is the interactive operator builder for a vulnerability chain. It is
// scoped to one task: it loads that task's findings as candidates, lets the operator
// pick + order >= 2 of them, set the combined severity/summary/end-to-end PoC, and
// create a new chain or replace an existing chain's members.
export function ChainBuilder({
  taskId,
  open,
  onOpenChange,
  editChain,
  preselectFindingId,
  onSaved,
}: {
  taskId: string;
  open: boolean;
  onOpenChange: (v: boolean) => void;
  editChain?: Finding; // when set, edit this chain's members instead of creating
  preselectFindingId?: string; // create mode: start with this finding as member #1
  onSaved: (chain: Finding) => void;
}) {
  const t = useTranslations("chains");
  const [candidates, setCandidates] = React.useState<Finding[]>([]);
  const [ordered, setOrdered] = React.useState<{ id: string; note: string }[]>([]);
  const [name, setName] = React.useState("");
  const [severity, setSeverity] = React.useState<Severity>("high");
  const [severityTouched, setSeverityTouched] = React.useState(false);
  const [summary, setSummary] = React.useState("");
  const [poc, setPoc] = React.useState("");
  const [saving, setSaving] = React.useState(false);
  const byId = React.useMemo(() => new Map(candidates.map((f) => [memberKey(f), f])), [candidates]);

  // Load this task's findings (excluding chains and the chain being edited) when open.
  React.useEffect(() => {
    if (!open || !taskId) return;
    let cancelled = false;
    api
      .findings(taskId)
      .then((list) => {
        if (cancelled) return;
        const cands = list.filter((f) => f.kind !== "chain" && f.id !== editChain?.id);
        setCandidates(cands);
        if (editChain) {
          setName(editChain.name ?? "");
          setSeverity(editChain.severity);
          setSummary(editChain.summary ?? "");
          setPoc(editChain.poc ?? "");
          setOrdered((editChain.chain_members ?? []).map((m) => ({ id: m.finding_id, note: m.note ?? "" })));
        } else {
          setName("");
          setSummary("");
          setPoc("");
          setSeverity("high");
          setSeverityTouched(false);
          setOrdered(preselectFindingId ? [{ id: preselectFindingId, note: "" }] : []);
        }
      })
      .catch((e) => toast.error(String(e)));
    return () => {
      cancelled = true;
    };
  }, [open, taskId, editChain, preselectFindingId]);

  // Auto-suggest the combined severity from the selection until the user edits it.
  React.useEffect(() => {
    if (severityTouched) return;
    const picked = ordered.map((o) => byId.get(o.id)).filter((f): f is Finding => !!f);
    if (picked.length > 0) setSeverity(rollupSeverity(picked));
  }, [ordered, byId, severityTouched]);

  const selectedIds = new Set(ordered.map((o) => o.id));
  const available = candidates.filter((f) => !selectedIds.has(memberKey(f)));

  function add(f: Finding) {
    setOrdered((o) => [...o, { id: memberKey(f), note: "" }]);
  }
  function remove(i: number) {
    setOrdered((o) => o.filter((_, idx) => idx !== i));
  }
  function move(i: number, d: -1 | 1) {
    setOrdered((o) => {
      const j = i + d;
      if (j < 0 || j >= o.length) return o;
      const next = [...o];
      [next[i], next[j]] = [next[j], next[i]];
      return next;
    });
  }
  function setNote(i: number, note: string) {
    setOrdered((o) => o.map((m, idx) => (idx === i ? { ...m, note } : m)));
  }

  async function save() {
    if (ordered.length < 2) {
      toast.error(t("builder.needTwo"));
      return;
    }
    const members: ChainMemberInput[] = ordered.map((o) => ({ finding_id: o.id, note: o.note }));
    setSaving(true);
    try {
      const chain = editChain
        ? await api.setChainMembers(editChain.id, members)
        : await api.createChain({ name, severity, summary, poc, members });
      toast.success(editChain ? t("builder.updated") : t("builder.created"));
      onOpenChange(false);
      onSaved(chain);
    } catch (e) {
      toast.error(String(e));
    } finally {
      setSaving(false);
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle>{editChain ? t("builder.editTitle") : t("builder.createTitle")}</DialogTitle>
          <DialogDescription>{t("builder.hint")}</DialogDescription>
        </DialogHeader>

        <div className="grid gap-4">
          {!editChain && (
            <div className="grid gap-2 sm:grid-cols-[1fr_140px]">
              <div className="grid gap-1">
                <label className="text-xs text-muted-foreground" htmlFor="chain-name">
                  {t("builder.name")}
                </label>
                <Input
                  id="chain-name"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder={t("builder.namePlaceholder")}
                />
              </div>
              <div className="grid gap-1">
                <label className="text-xs text-muted-foreground" htmlFor="chain-sev">
                  {t("builder.severity")}
                </label>
                <NativeSelect
                  id="chain-sev"
                  value={severity}
                  onChange={(e) => {
                    setSeverity(e.target.value as Severity);
                    setSeverityTouched(true);
                  }}
                >
                  {SEVERITIES.map((s) => (
                    <NativeSelectOption key={s} value={s}>
                      {s}
                    </NativeSelectOption>
                  ))}
                </NativeSelect>
              </div>
            </div>
          )}

          {/* Ordered members */}
          <div className="grid gap-2">
            <span className="text-xs font-medium">{t("builder.membersOrdered")}</span>
            {ordered.length === 0 && <p className="text-sm text-muted-foreground">{t("builder.empty")}</p>}
            {ordered.map((m, i) => {
              const f = byId.get(m.id);
              return (
                <div key={m.id} className="grid gap-1 rounded-md border border-border p-2">
                  <div className="flex items-center gap-2">
                    <span className="font-mono text-xs text-muted-foreground">{i + 1}.</span>
                    <span className="flex-1 truncate text-sm">
                      {f ? f.name || f.vulnclass : `#${m.id}`}
                      {f && <span className="ml-2 text-xs text-muted-foreground">{f.severity}</span>}
                    </span>
                    <Button
                      type="button"
                      variant="ghost"
                      size="icon"
                      className="size-7"
                      disabled={i === 0}
                      onClick={() => move(i, -1)}
                    >
                      <ArrowUpIcon className="size-4" />
                    </Button>
                    <Button
                      type="button"
                      variant="ghost"
                      size="icon"
                      className="size-7"
                      disabled={i === ordered.length - 1}
                      onClick={() => move(i, 1)}
                    >
                      <ArrowDownIcon className="size-4" />
                    </Button>
                    <Button type="button" variant="ghost" size="icon" className="size-7" onClick={() => remove(i)}>
                      <Trash2Icon className="size-4" />
                    </Button>
                  </div>
                  <Input
                    value={m.note}
                    onChange={(e) => setNote(i, e.target.value)}
                    placeholder={t("builder.notePlaceholder")}
                    className="h-7 text-xs"
                  />
                </div>
              );
            })}
          </div>

          {/* Add candidates */}
          {available.length > 0 && (
            <div className="grid gap-1">
              <span className="text-xs font-medium">{t("builder.addFindings")}</span>
              <div className="max-h-40 overflow-y-auto rounded-md border border-border">
                {available.map((f) => (
                  <button
                    type="button"
                    key={memberKey(f)}
                    onClick={() => add(f)}
                    className="flex w-full items-center gap-2 border-b border-border/50 px-2 py-1.5 text-left text-sm last:border-0 hover:bg-muted"
                  >
                    <PlusIcon className="size-3.5 shrink-0 text-muted-foreground" />
                    <span className="flex-1 truncate">{f.name || f.vulnclass}</span>
                    <span className="text-xs text-muted-foreground">{f.severity}</span>
                  </button>
                ))}
              </div>
            </div>
          )}

          {/* summary/poc are set only at creation; on an existing chain they are
              edited with the normal finding controls, so hide them in edit mode. */}
          {!editChain && (
            <>
              <div className="grid gap-1">
                <label className="text-xs text-muted-foreground" htmlFor="chain-summary">
                  {t("builder.summary")}
                </label>
                <Textarea
                  id="chain-summary"
                  rows={2}
                  value={summary}
                  onChange={(e) => setSummary(e.target.value)}
                  placeholder={t("builder.summaryPlaceholder")}
                />
              </div>
              <div className="grid gap-1">
                <label className="text-xs text-muted-foreground" htmlFor="chain-poc">
                  {t("builder.poc")}
                </label>
                <Textarea
                  id="chain-poc"
                  rows={3}
                  className="font-mono text-xs"
                  value={poc}
                  onChange={(e) => setPoc(e.target.value)}
                  placeholder={t("builder.pocPlaceholder")}
                />
              </div>
            </>
          )}
          {editChain && <p className="text-xs text-muted-foreground">{t("builder.editNote")}</p>}
        </div>

        <DialogFooter>
          <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>
            {t("builder.cancel")}
          </Button>
          <Button type="button" disabled={saving || ordered.length < 2} onClick={save}>
            {editChain ? t("builder.save") : t("builder.create")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

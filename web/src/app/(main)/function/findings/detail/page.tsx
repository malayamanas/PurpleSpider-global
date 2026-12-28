"use client";

import * as React from "react";

import Link from "next/link";
import { useSearchParams } from "next/navigation";

import { ArrowLeftIcon, ArrowUpRightIcon, BotIcon, LinkIcon, ShieldAlertIcon } from "lucide-react";
import { useTranslations } from "next-intl";
import { toast } from "sonner";

import { ChainBuilder } from "@/components/chain-builder";
import { CopyButton } from "@/components/copy-button";
import { FindingRetestPanel } from "@/components/finding-retest-panel";
import { FindingTrafficPanel } from "@/components/finding-traffic-panel";
import { Markdown } from "@/components/markdown";
import { StatusBadge } from "@/components/status-badge";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger } from "@/components/ui/select";
import { Separator } from "@/components/ui/separator";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { getDateLocale } from "@/i18n/datetime";
import { api } from "@/lib/api";
import { useBuiltinLabels } from "@/lib/builtin-i18n";
import type { Finding, FindingStatus, Severity } from "@/lib/types";
import { copyText } from "@/lib/utils";

import { FindingLineageView } from "./lineage";

const SEVERITIES: Severity[] = ["critical", "high", "medium", "low"];
const FINDING_STATUSES: FindingStatus[] = [
  "pending",
  "in_progress",
  "confirmed",
  "resolved",
  "fixed",
  "false_positive",
  "ignored",
  "duplicate",
  "risk_accepted",
];

function fmtTime(ts: string) {
  return new Date(ts).toLocaleString(getDateLocale());
}

// FieldRow is one label/value line in the right-hand status panel.
function FieldRow({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex items-start justify-between gap-3 py-2.5">
      <span className="shrink-0 pt-0.5 text-xs text-muted-foreground">{label}</span>
      <div className="flex min-w-0 flex-col items-end gap-1 text-right text-sm">{children}</div>
    </div>
  );
}

function FindingDetailInner() {
  const builtinLabels = useBuiltinLabels();
  const searchParams = useSearchParams();
  const id = searchParams.get("id") ?? "";
  const contextTaskId = searchParams.get("context_task") ?? "";
  const [finding, setFinding] = React.useState<Finding | null>(null);
  const [loaded, setLoaded] = React.useState(false);
  const [tab, setTab] = React.useState("overview");
  const t = useTranslations("findings");
  const tc = useTranslations("chains");
  const tStatus = useTranslations("status");
  const [copyingPrompt, setCopyingPrompt] = React.useState(false);
  // P5 chain builder: open + mode ("edit" this chain's members, or "create" a chain
  // starting from this finding). Only for findings attached to a task.
  const [chainOpen, setChainOpen] = React.useState(false);
  const [chainMode, setChainMode] = React.useState<"create" | "edit">("create");

  // copyForAgent fetches the server-rendered remediation prompt for this finding
  // and copies it to the clipboard — the "Copy for Agent" hand-off (P4). Fetched
  // on demand rather than carried in the finding DTO so the list stays light.
  const copyForAgent = React.useCallback(async () => {
    if (!id || copyingPrompt) return;
    setCopyingPrompt(true);
    try {
      const { prompt } = await api.remediationPrompt(id, contextTaskId || undefined);
      const ok = await copyText(prompt);
      if (ok) toast.success(t("detail.copyForAgentCopied"));
      else toast.error(t("detail.copyForAgentFailed"));
    } catch (e) {
      toast.error(t("detail.copyForAgentFailed", { error: (e as Error).message }));
    } finally {
      setCopyingPrompt(false);
    }
  }, [id, contextTaskId, copyingPrompt, t]);

  const load = React.useCallback(() => {
    if (!id) {
      setLoaded(true);
      return;
    }
    api
      .getFinding(id, contextTaskId || undefined)
      .then((f) => setFinding(f))
      .catch(() => setFinding(null))
      .finally(() => setLoaded(true));
  }, [contextTaskId, id]);
  React.useEffect(() => {
    load();
  }, [load]);

  const changeSeverity = React.useCallback(
    async (next: Severity) => {
      if (!finding || finding.inherited || next === finding.severity) return;
      const prev = finding.severity;
      setFinding({ ...finding, severity: next });
      try {
        const updated = await api.setFindingSeverity(id, next);
        setFinding(updated);
        toast.success(t("detail.severityChanged", { label: tStatus(`severity.${next}`) }));
      } catch (e) {
        setFinding((cur) => (cur ? { ...cur, severity: prev } : cur));
        toast.error(t("toast.updateFailed", { error: (e as Error).message }));
      }
    },
    [finding, id, t, tStatus],
  );

  const changeStatus = React.useCallback(
    async (next: FindingStatus) => {
      if (!finding || finding.inherited || next === finding.status) return;
      const prev = finding.status;
      setFinding({ ...finding, status: next });
      try {
        const updated = await api.setFindingStatus(id, next);
        setFinding(updated);
        toast.success(t("detail.statusChanged", { label: tStatus(`finding.${next}`) }));
      } catch (e) {
        setFinding((cur) => (cur ? { ...cur, status: prev } : cur));
        toast.error(t("toast.updateFailed", { error: (e as Error).message }));
      }
    },
    [finding, id, t, tStatus],
  );

  if (!finding) {
    return (
      <div className="flex flex-1 flex-col items-center justify-center gap-3 p-10 text-center">
        <p className="text-muted-foreground">{loaded ? t("detail.notFound", { id }) : t("common.loading")}</p>
        {loaded && (
          <Button asChild variant="outline">
            <Link href="/function/findings">
              <ArrowLeftIcon /> {t("detail.back")}
            </Link>
          </Button>
        )}
      </div>
    );
  }

  const title = finding.name || finding.vulnclass || t("table.unclassified");

  return (
    <Tabs value={tab} onValueChange={setTab} className="flex flex-1 flex-col gap-0">
      {/* Sticky header */}
      <header className="sticky top-0 z-10 flex flex-col gap-2 border-b bg-background/95 px-4 py-2.5 backdrop-blur lg:px-6">
        <div className="flex flex-wrap items-center gap-2">
          <SidebarTrigger className="-ml-1" />
          <Button asChild variant="ghost" size="icon" className="size-7">
            <Link href="/function/findings">
              <ArrowLeftIcon />
            </Link>
          </Button>
          <ShieldAlertIcon className="size-4 text-muted-foreground" />
          <h1 className="max-w-md truncate text-sm font-semibold" title={title}>
            {title}
          </h1>
          <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs text-muted-foreground">#{finding.id}</code>
          <Separator orientation="vertical" className="mx-1 h-4" />
          <StatusBadge domain="severity" value={finding.severity} dot />
          <StatusBadge domain="finding" value={finding.status} dot />
          <StatusBadge domain="validation" value={finding.validation ?? "unverified"} dot />
          {finding.kind === "chain" && (
            <Badge variant="secondary" className="gap-1">
              <LinkIcon className="size-3" /> {tc("badge")}
            </Badge>
          )}
          {finding.inherited && finding.source_task_id && (
            <Badge variant="outline">{t("detail.sourceTask", { id: finding.source_task_id })}</Badge>
          )}
          <div className="ml-auto flex items-center gap-2">
            {finding.task_id && !finding.inherited && (
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => {
                  setChainMode(finding.kind === "chain" ? "edit" : "create");
                  setChainOpen(true);
                }}
                title={finding.kind === "chain" ? tc("editMembers") : tc("chainWith")}
              >
                <LinkIcon /> {finding.kind === "chain" ? tc("editMembers") : tc("chainWith")}
              </Button>
            )}
            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={copyingPrompt}
              onClick={copyForAgent}
              title={t("detail.copyForAgentHint")}
            >
              <BotIcon /> {t("detail.copyForAgent")}
            </Button>
          </div>
        </div>
        <TabsList>
          <TabsTrigger value="overview">{t("detail.tab.overview")}</TabsTrigger>
          <TabsTrigger value="lineage">{t("detail.tab.lineage")}</TabsTrigger>
        </TabsList>
      </header>

      {/* Tab content */}
      <div className="flex-1 p-4 lg:p-6">
        {/* 概览：左（摘要 + 证据）/ 右（状态区） */}
        <TabsContent value="overview" className="mt-0">
          <div className="grid gap-4 lg:grid-cols-3">
            {/* 左栏 */}
            <div className="flex flex-col gap-4 lg:col-span-2">
              <Card>
                <CardHeader>
                  <CardTitle className="text-sm">{t("detail.summary")}</CardTitle>
                </CardHeader>
                <CardContent>
                  <p className="text-sm leading-relaxed whitespace-pre-wrap">
                    {finding.summary || t("detail.summaryEmpty")}
                  </p>
                </CardContent>
              </Card>
              {finding.kind === "chain" && (
                <Card>
                  <CardHeader className="flex flex-row items-center justify-between gap-2">
                    <CardTitle className="text-sm">{tc("membersTitle")}</CardTitle>
                    {finding.task_id && !finding.inherited && (
                      <Button
                        type="button"
                        variant="ghost"
                        size="sm"
                        onClick={() => {
                          setChainMode("edit");
                          setChainOpen(true);
                        }}
                      >
                        {tc("editMembers")}
                      </Button>
                    )}
                  </CardHeader>
                  <CardContent>
                    {finding.chain_members && finding.chain_members.length > 0 ? (
                      <ol className="grid gap-2">
                        {finding.chain_members.map((m, i) => (
                          <li key={m.finding_id} className="flex items-start gap-2 text-sm">
                            <span className="mt-0.5 font-mono text-xs text-muted-foreground">{i + 1}.</span>
                            <div className="min-w-0 flex-1">
                              <Link
                                href={`/function/findings/detail?id=${m.finding_id}`}
                                className="font-medium hover:underline"
                              >
                                {m.name || m.vulnclass}
                              </Link>
                              <div className="flex items-center gap-2 text-xs text-muted-foreground">
                                <StatusBadge domain="severity" value={m.severity} dot />
                                <StatusBadge domain="validation" value={m.validation} dot />
                                {m.note && <span className="truncate">— {m.note}</span>}
                              </div>
                            </div>
                          </li>
                        ))}
                      </ol>
                    ) : (
                      <p className="text-sm text-muted-foreground">{tc("noMembers")}</p>
                    )}
                  </CardContent>
                </Card>
              )}
              {finding.chain_of && finding.chain_of.length > 0 && (
                <Alert>
                  <LinkIcon className="size-4" />
                  <AlertDescription>
                    {tc("partOf")}{" "}
                    {finding.chain_of.map((c, i) => (
                      <React.Fragment key={c.finding_id}>
                        {i > 0 && ", "}
                        <Link
                          href={`/function/findings/detail?id=${c.finding_id}`}
                          className="font-medium hover:underline"
                        >
                          {c.name || `#${c.finding_id}`}
                        </Link>
                      </React.Fragment>
                    ))}
                  </AlertDescription>
                </Alert>
              )}
              <FindingRetestPanel key={id} findingId={id} readOnly={finding.inherited} onCompleted={load} />
              <Card>
                <CardHeader>
                  <CardTitle className="text-sm">{t("detail.evidence")}</CardTitle>
                </CardHeader>
                <CardContent>
                  {finding.evidence ? (
                    <pre className="max-h-[46vh] overflow-auto rounded-md bg-muted px-3 py-2 font-mono text-xs whitespace-pre-wrap">
                      {finding.evidence}
                    </pre>
                  ) : (
                    <p className="text-sm text-muted-foreground">{t("detail.evidenceEmpty")}</p>
                  )}
                </CardContent>
              </Card>
              {finding.poc && (
                <Card>
                  <CardHeader className="flex flex-row items-center justify-between gap-2">
                    <CardTitle className="text-sm">{t("detail.poc")}</CardTitle>
                    <CopyButton text={finding.poc} successMessage={t("detail.pocCopied")} />
                  </CardHeader>
                  <CardContent>
                    <pre className="max-h-[46vh] overflow-auto rounded-md bg-muted px-3 py-2 font-mono text-xs whitespace-pre-wrap">
                      {finding.poc}
                    </pre>
                  </CardContent>
                </Card>
              )}
              {finding.replay_evidence && (
                <Card>
                  <CardHeader>
                    <CardTitle className="text-sm">{t("detail.replayEvidence")}</CardTitle>
                  </CardHeader>
                  <CardContent>
                    <pre className="max-h-[46vh] overflow-auto rounded-md bg-muted px-3 py-2 font-mono text-xs whitespace-pre-wrap">
                      {finding.replay_evidence}
                    </pre>
                  </CardContent>
                </Card>
              )}
              <FindingTrafficPanel
                key={id}
                findingId={id}
                contextTask={contextTaskId || undefined}
                readOnly={finding.inherited}
                onChanged={load}
              />
              {/* 证据下方：详细报告(Markdown 渲染) */}
              <Card>
                <CardHeader className="flex-row items-center justify-between">
                  <CardTitle className="text-sm">{t("table.detailReport")}</CardTitle>
                  {finding.report && <CopyButton text={finding.report} successMessage={t("table.reportCopied")} />}
                </CardHeader>
                <CardContent>
                  {finding.report_stale ? (
                    <Alert>
                      <AlertDescription>{t("detail.reportStale")}</AlertDescription>
                    </Alert>
                  ) : null}
                  {finding.report ? (
                    <Markdown text={builtinLabels.reportHeadings(finding.report)} />
                  ) : (
                    <p className="text-sm text-muted-foreground">{t("table.reportEmpty")}</p>
                  )}
                </CardContent>
              </Card>
            </div>

            {/* 右栏：状态区 */}
            <Card className="h-fit lg:sticky lg:top-24">
              <CardHeader>
                <CardTitle className="text-sm">{t("detail.statusTitle")}</CardTitle>
              </CardHeader>
              <CardContent className="divide-y">
                {/* 漏洞 ID */}
                <FieldRow label={t("detail.fieldId")}>
                  <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs text-muted-foreground">
                    #{finding.id}
                  </code>
                </FieldRow>

                {/* 严重等级 */}
                <FieldRow label={t("detail.fieldSeverity")}>
                  {finding.inherited ? (
                    <StatusBadge domain="severity" value={finding.severity} dot />
                  ) : (
                    <Select value={finding.severity} onValueChange={(v) => changeSeverity(v as Severity)}>
                      <SelectTrigger size="sm" className="h-7 w-auto border-none px-1 shadow-none focus-visible:ring-0">
                        <StatusBadge domain="severity" value={finding.severity} dot />
                      </SelectTrigger>
                      <SelectContent position="popper" align="end">
                        <SelectGroup>
                          {SEVERITIES.map((sv) => (
                            <SelectItem key={sv} value={sv}>
                              {tStatus(`severity.${sv}`)}
                            </SelectItem>
                          ))}
                        </SelectGroup>
                      </SelectContent>
                    </Select>
                  )}
                </FieldRow>

                {/* 处理状态 */}
                <FieldRow label={t("detail.fieldStatus")}>
                  {finding.inherited ? (
                    <StatusBadge domain="finding" value={finding.status} dot />
                  ) : (
                    <Select value={finding.status} onValueChange={(v) => changeStatus(v as FindingStatus)}>
                      <SelectTrigger size="sm" className="h-7 w-auto border-none px-1 shadow-none focus-visible:ring-0">
                        <StatusBadge domain="finding" value={finding.status} dot />
                      </SelectTrigger>
                      <SelectContent position="popper" align="end">
                        <SelectGroup>
                          {FINDING_STATUSES.map((st) => (
                            <SelectItem key={st} value={st}>
                              {tStatus(`finding.${st}`)}
                            </SelectItem>
                          ))}
                        </SelectGroup>
                      </SelectContent>
                    </Select>
                  )}
                </FieldRow>

                {/* 漏洞类型 */}
                <FieldRow label={t("detail.fieldType")}>
                  {finding.vulnclass ? (
                    <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs">{finding.vulnclass}</code>
                  ) : (
                    <span className="text-muted-foreground">—</span>
                  )}
                </FieldRow>

                {/* 涉及资产 */}
                <FieldRow label={t("detail.fieldAssets")}>
                  {finding.assets && finding.assets.length > 0 ? (
                    <div className="flex flex-wrap justify-end gap-1">
                      {finding.assets.map((a) => (
                        <code
                          key={a.id}
                          className="max-w-[16rem] truncate rounded bg-muted px-1.5 py-0.5 font-mono text-xs"
                          title={`${a.type} · ${a.label}`}
                        >
                          {a.label}
                        </code>
                      ))}
                    </div>
                  ) : (
                    <span className="text-muted-foreground">—</span>
                  )}
                </FieldRow>

                {/* 所属任务 */}
                <FieldRow label={t("detail.fieldTask")}>
                  {finding.task_id ? (
                    <Link
                      href={`/function/tasks/detail?id=${finding.task_id}`}
                      className="inline-flex max-w-[16rem] items-center gap-1 text-primary hover:underline"
                      title={finding.task_description}
                    >
                      <span className="truncate">{finding.task_description || `#${finding.task_id}`}</span>
                      <ArrowUpRightIcon className="size-3 shrink-0" />
                    </Link>
                  ) : (
                    <span className="text-muted-foreground">{t("detail.taskDeleted")}</span>
                  )}
                </FieldRow>

                {/* 发现时间 */}
                <FieldRow label={t("detail.fieldTime")}>
                  <span className="tabular-nums">{fmtTime(finding.ts)}</span>
                </FieldRow>
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* 链路图：从任务初始节点回溯到本漏洞节点的攻击链路 */}
        <TabsContent value="lineage" className="mt-0">
          <FindingLineageView findingId={finding.id} />
        </TabsContent>
      </div>
      {finding.task_id && (
        <ChainBuilder
          taskId={finding.task_id}
          open={chainOpen}
          onOpenChange={setChainOpen}
          editChain={chainMode === "edit" ? finding : undefined}
          preselectFindingId={chainMode === "create" ? (finding.finding_id ?? finding.id) : undefined}
          onSaved={(chain) => {
            if (chainMode === "edit") load();
            else
              toast.success(tc("builder.createdGoto"), {
                action: {
                  label: tc("view"),
                  onClick: () => {
                    window.location.href = `/function/findings/detail?id=${chain.id}`;
                  },
                },
              });
          }}
        />
      )}
    </Tabs>
  );
}

// useSearchParams must sit under a Suspense boundary for static export.
export default function FindingDetailPage() {
  return (
    <React.Suspense fallback={null}>
      <FindingDetailInner />
    </React.Suspense>
  );
}

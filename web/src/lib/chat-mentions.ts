// label is the type label written into new tokens (@[finding#12 ...]); legacy is
// the Chinese label older builds wrote, still recognised in history and drafts and
// accepted when searching. server/chat_mentions.go accepts both forms.
export const mentionKinds = [
  { kind: "finding", label: "finding", alias: "finding", legacy: "漏洞" },
  { kind: "asset", label: "asset", alias: "asset", legacy: "资产" },
  { kind: "company", label: "company", alias: "company", legacy: "企业" },
  { kind: "endpoint", label: "endpoint", alias: "api", legacy: "接口" },
  { kind: "ip", label: "IP", alias: "ip", legacy: "IP" },
  { kind: "app", label: "app", alias: "app", legacy: "应用" },
  { kind: "root_domain", label: "domain", alias: "domain", legacy: "域名" },
  { kind: "subdomain", label: "subdomain", alias: "subdomain", legacy: "子域名" },
  { kind: "service", label: "service", alias: "service", legacy: "服务" },
] as const;

export type MentionKind = (typeof mentionKinds)[number]["kind"];
export interface ChatMention {
  kind: MentionKind;
  id: number;
  label: string;
  description: string;
}

export function activeMention(value: string, caret: number) {
  const before = value.slice(0, caret);
  const start = before.lastIndexOf("@");
  if (start < 0 || (start > 0 && /[\w.+/-]/.test(before[start - 1]))) return null;
  const query = before.slice(start + 1);
  if (/[[\]\r\n@]/.test(query) || query.length > 220) return null;
  return { start, end: caret, query };
}

export function mentionSearch(query: string) {
  const text = query.trimStart().toLowerCase();
  for (const item of mentionKinds) {
    // Longest first so "subdomain" wins over "domain" style prefixes.
    const aliases = [...new Set([item.label.toLowerCase(), item.alias, item.legacy.toLowerCase()])].sort(
      (a, b) => b.length - a.length,
    );
    for (const alias of aliases) {
      if (text === alias || text.startsWith(`${alias} `) || (/[^a-z]/.test(alias) && text.startsWith(alias))) {
        return { kind: item.kind, query: query.trimStart().slice(alias.length).trim(), categories: [] };
      }
    }
  }
  const categories = mentionKinds.filter(
    (item) =>
      item.label.toLowerCase().startsWith(text) ||
      item.alias.startsWith(text) ||
      item.legacy.toLowerCase().startsWith(text),
  );
  return { kind: "" as const, query: query.trim(), categories };
}

export function mentionToken(item: ChatMention) {
  const kind = mentionKinds.find((entry) => entry.kind === item.kind)?.label ?? "asset";
  const label = item.label
    .replace(/[[\]]/g, (char) => (char === "[" ? "(" : ")"))
    .replace(/\s+/g, " ")
    .slice(0, 100);
  return `@[${kind}#${item.id} ${label}]`;
}

export interface SelectedMention {
  token: string;
  kind: MentionKind;
  id: string;
  text: string;
  start: number;
}

// Token type labels are the backend wire format (server/chat_mentions.go
// chatMentionPattern): English for new tokens, Chinese in older ones. The visible
// category name is mapped back to the English kind here and localised by the
// consuming component (mentionTextarea.kind).
const MENTION_TOKEN_RE =
  /@\[(finding|asset|company|endpoint|IP|app|domain|subdomain|service|漏洞|资产|企业|接口|应用|域名|子域名|服务)#([0-9]+)(?: ([^\]\r\n]*))?\]/g;

export function selectedMentions(value: string): SelectedMention[] {
  return [...value.matchAll(MENTION_TOKEN_RE)].map((match) => ({
    token: match[0],
    kind: mentionKinds.find((entry) => entry.label === match[1] || entry.legacy === match[1])?.kind ?? "asset",
    id: match[2],
    text: match[3] ?? "",
    start: match.index,
  }));
}

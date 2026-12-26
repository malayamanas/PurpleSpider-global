import { activeMention, mentionSearch, mentionToken, selectedMentions } from "./chat-mentions.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("mention trigger supports Chinese and cursor placement without hijacking email", () => {
  assert.equal(activeMention("user@example.com", 16), null);
  assert.equal(activeMention("已选 @[漏洞#1 X]", 12), null);
  assert.deepEqual(activeMention("查看@漏洞 后面的文字", 5), { start: 2, end: 5, query: "漏洞" });
  assert.equal(activeMention("@漏洞\n下一行", 8), null);
});

test("categories, Chinese aliases, IP and keyword search", () => {
  assert.equal(mentionSearch("").categories.length, 9);
  assert.equal(mentionSearch("漏").categories[0].kind, "finding");
  assert.equal(mentionSearch("漏洞").kind, "finding");
  assert.equal(mentionSearch("漏洞SQL注入").query, "SQL注入");
  assert.equal(mentionSearch("ip 192.0.2.1").kind, "ip");
  assert.equal(mentionSearch("接口 GET /api").query, "GET /api");
  assert.equal(mentionSearch("acme.com").kind, "");
});

test("tokens roundtrip labels and removing one reference preserves its neighbors", () => {
  const first = mentionToken({ kind: "finding", id: 12, label: "标题[1]\n描述" });
  const second = mentionToken({ kind: "ip", id: 13, label: "192.0.2.1" });
  const value = `分析 ${first} 和 ${second}`;
  const selected = selectedMentions(value);
  assert.equal(selected.length, 2);
  assert.equal(selected[0].kind, "finding");
  assert.equal(selected[0].id, "12");
  assert.equal(selected[0].text, "标题(1) 描述");
  assert.equal(selected[1].kind, "ip");
  const next = value.slice(0, selected[0].start) + value.slice(selected[0].start + selected[0].token.length);
  assert.equal(selectedMentions(next)[0].token, second);
});

test("new tokens use English type labels and ASCII brackets", () => {
  assert.equal(mentionToken({ kind: "finding", id: 12, label: "Title[1]" }), "@[finding#12 Title(1)]");
  assert.equal(mentionToken({ kind: "root_domain", id: 3, label: "acme.com" }), "@[domain#3 acme.com]");
  assert.equal(mentionToken({ kind: "ip", id: 4, label: "192.0.2.1" }), "@[IP#4 192.0.2.1]");
});

test("English and legacy Chinese tokens are both recognised", () => {
  const selected = selectedMentions("see @[finding#1 A] and @[漏洞#2 B] and @[subdomain#3 a.b.com] @[domain#4 b.com]");
  assert.deepEqual(
    selected.map((s) => [s.kind, s.id]),
    [
      ["finding", "1"],
      ["finding", "2"],
      ["subdomain", "3"],
      ["root_domain", "4"],
    ],
  );
  assert.equal(activeMention("picked @[finding#1 X]", 21), null);
});

test("search accepts English labels, aliases and the Chinese labels", () => {
  assert.equal(mentionSearch("finding SQL").kind, "finding");
  assert.equal(mentionSearch("finding SQL").query, "SQL");
  assert.equal(mentionSearch("domain acme").kind, "root_domain");
  assert.equal(mentionSearch("endpoint GET /api").kind, "endpoint");
  assert.equal(mentionSearch("漏洞").kind, "finding");
  assert.equal(mentionSearch("fin").categories[0].kind, "finding");
});

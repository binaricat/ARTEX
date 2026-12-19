"use client";

import * as React from "react";

import { PlusIcon, RefreshCwIcon, ShieldCheckIcon, ShieldOffIcon, Trash2Icon } from "lucide-react";

import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Empty, EmptyDescription, EmptyHeader, EmptyTitle } from "@/components/ui/empty";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Separator } from "@/components/ui/separator";
import { Skeleton } from "@/components/ui/skeleton";
import { Switch } from "@/components/ui/switch";
import { api } from "@/lib/api";
import type { TaskScopeGate, TaskScopeRow } from "@/lib/types";

// 授权门：声明本任务的授权范围与依据。开启后，未声明主机的出站请求会被
// 代理层（结构性）与工具层（Bash/自定义 HTTP/MCP）拦下——见 docs/授权与范围.md。
// 范围条目分三类：主机类（root_domain/subdomain/ip/cidr）参与强制判定；
// company 展开为名下资产的域与网段；icp/keyword 只参与覆盖度统计。

const KIND_LABEL: Record<string, string> = {
  company: "企业",
  root_domain: "根域",
  subdomain: "子域",
  ip: "IP",
  cidr: "网段",
  icp: "备案号",
  keyword: "关键词",
};

// 主机类（会真正参与强制判定）——UI 上区分标记，避免误以为 icp/keyword 也在拦。
const HOST_KINDS = new Set(["root_domain", "subdomain", "ip", "cidr", "company"]);

function entryValue(row: TaskScopeRow): string {
  switch (row.kind) {
    case "company":
      return row.company_name || (row.company_id ? `#${row.company_id}` : "");
    case "root_domain":
    case "subdomain":
      return row.domain ?? "";
    case "ip":
    case "cidr":
      return row.net ?? "";
    default:
      return row.value ?? "";
  }
}

function sourceLabel(source: TaskScopeRow["source"]): string {
  if (source === "manual") return "手动";
  if (source === "agent") return "Agent";
  return "自动";
}

export function ScopeTab({ taskId }: { taskId: string }) {
  const [gate, setGate] = React.useState<TaskScopeGate | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [saving, setSaving] = React.useState(false);
  const [error, setError] = React.useState("");
  const [notice, setNotice] = React.useState("");

  const [enforced, setEnforced] = React.useState(false);
  const [basis, setBasis] = React.useState("");
  const [addKind, setAddKind] = React.useState("root_domain");
  const [addValue, setAddValue] = React.useState("");
  const [addReason, setAddReason] = React.useState("");
  const [pendingRemove, setPendingRemove] = React.useState<number[]>([]);

  const load = React.useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const data = await api.taskScopeGate(taskId);
      setGate(data);
      setEnforced(data.enforced);
      setBasis(data.authorization_basis ?? "");
      setPendingRemove([]);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setLoading(false);
    }
  }, [taskId]);

  React.useEffect(() => {
    void load();
  }, [load]);

  async function save(extra?: { add?: { kind: string; value: string }[]; remove?: number[] }) {
    setSaving(true);
    setError("");
    setNotice("");
    try {
      const res = await api.saveTaskScopeGate(taskId, {
        enforced,
        authorization_basis: basis,
        add: extra?.add,
        remove: extra?.remove,
        reason: addReason.trim() || undefined,
      });
      const parts: string[] = [];
      if (res.added?.length) parts.push(`新增 ${res.added.length} 条`);
      if (res.removed?.length) parts.push(`删除 ${res.removed.length} 条`);
      if (res.errors && Object.keys(res.errors).length) {
        setError(Object.entries(res.errors).map(([k, v]) => `${k}: ${v}`).join("；"));
      }
      setNotice(parts.length ? `已保存（${parts.join("，")}）` : "已保存");
      setAddValue("");
      await load();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setSaving(false);
    }
  }

  const declared = gate?.declared ?? [];
  const hostCount = declared.filter((r) => HOST_KINDS.has(r.kind)).length;

  if (loading) {
    return (
      <div className="space-y-3">
        <Skeleton className="h-24 w-full" />
        <Skeleton className="h-40 w-full" />
      </div>
    );
  }

  return (
    <div className="space-y-4">
      {error && (
        <Alert variant="destructive">
          <AlertDescription>{error}</AlertDescription>
        </Alert>
      )}
      {notice && (
        <Alert>
          <AlertDescription>{notice}</AlertDescription>
        </Alert>
      )}

      <Card>
        <CardHeader className="flex flex-row items-start justify-between gap-4">
          <div className="space-y-1">
            <CardTitle className="flex items-center gap-2 text-base">
              {enforced ? (
                <ShieldCheckIcon className="size-4 text-emerald-600" />
              ) : (
                <ShieldOffIcon className="size-4 text-muted-foreground" />
              )}
              授权范围强制
            </CardTitle>
            <CardDescription>
              开启后，本任务对未声明主机的出站请求会被拦下（代理层 + 工具层）。关闭时行为与历史一致。
            </CardDescription>
          </div>
          <div className="flex items-center gap-2">
            <Switch
              checked={enforced}
              onCheckedChange={(v) => {
                setEnforced(v);
                void save();
              }}
              disabled={saving}
            />
            <span className="text-sm text-muted-foreground">{enforced ? "已开启" : "未开启"}</span>
          </div>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="space-y-2">
            <Label htmlFor="auth-basis">授权依据</Label>
            <div className="flex gap-2">
              <Input
                id="auth-basis"
                value={basis}
                placeholder="工单号 / 合同编号 / 书面授权引用"
                onChange={(e) => setBasis(e.target.value)}
                disabled={saving}
              />
              <Button variant="secondary" onClick={() => void save()} disabled={saving}>
                保存
              </Button>
            </div>
            <p className="text-xs text-muted-foreground">
              记录授权出处（可审计）。门本身不校验其真伪——它保护的是「只打声明的目标」。
            </p>
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader className="flex flex-row items-start justify-between gap-4">
          <div className="space-y-1">
            <CardTitle className="text-base">已声明范围</CardTitle>
            <CardDescription>
              共 {declared.length} 条，其中 {hostCount} 条参与强制判定（根域/子域/IP/网段/企业）。
            </CardDescription>
          </div>
          <Button variant="ghost" size="sm" onClick={() => void load()} disabled={loading}>
            <RefreshCwIcon className="size-4" />
            刷新
          </Button>
        </CardHeader>
        <CardContent className="space-y-3">
          {declared.length === 0 ? (
            <Empty>
              <EmptyHeader>
                <EmptyTitle>尚未声明任何范围</EmptyTitle>
                <EmptyDescription>
                  开启强制前请先声明范围——未声明的任务在开启后会拒绝全部出站请求。
                </EmptyDescription>
              </EmptyHeader>
            </Empty>
          ) : (
            <div className="divide-y rounded-md border">
              {declared.map((row) => {
                const removed = pendingRemove.includes(row.id);
                return (
                  <div key={row.id} className="flex items-center gap-2 px-3 py-2 text-sm">
                    <Badge variant={HOST_KINDS.has(row.kind) ? "default" : "secondary"}>
                      {KIND_LABEL[row.kind] ?? row.kind}
                    </Badge>
                    <span className={`min-w-0 flex-1 truncate font-mono ${removed ? "line-through opacity-50" : ""}`}>
                      {entryValue(row) || "(空)"}
                    </span>
                    <span className="shrink-0 text-xs text-muted-foreground">{sourceLabel(row.source)}</span>
                    {row.reason && (
                      <span className="max-w-[30%] shrink-0 truncate text-xs text-muted-foreground" title={row.reason}>
                        {row.reason}
                      </span>
                    )}
                    <Button
                      variant="ghost"
                      size="sm"
                      className={removed ? "text-muted-foreground" : "text-destructive"}
                      onClick={() => {
                        if (removed) {
                          setPendingRemove((prev) => prev.filter((x) => x !== row.id));
                          return;
                        }
                        setPendingRemove((prev) => [...prev, row.id]);
                      }}
                      disabled={saving}
                    >
                      <Trash2Icon className="size-4" />
                    </Button>
                  </div>
                );
              })}
            </div>
          )}

          {pendingRemove.length > 0 && (
            <div className="flex items-center gap-2">
              <Button variant="destructive" size="sm" onClick={() => void save({ remove: pendingRemove })} disabled={saving}>
                确认删除 {pendingRemove.length} 条
              </Button>
              <Button variant="ghost" size="sm" onClick={() => setPendingRemove([])} disabled={saving}>
                取消
              </Button>
            </div>
          )}

          <Separator />

          <div className="space-y-2">
            <Label>手动添加范围</Label>
            <div className="flex flex-wrap items-center gap-2">
              <select
                className="h-9 rounded-md border bg-transparent px-2 text-sm"
                value={addKind}
                onChange={(e) => setAddKind(e.target.value)}
                disabled={saving}
              >
                {Object.entries(KIND_LABEL).map(([k, label]) => (
                  <option key={k} value={k}>
                    {label}
                  </option>
                ))}
              </select>
              <Input
                className="max-w-xs flex-1"
                value={addValue}
                placeholder={addKind === "company" ? "企业名或 ID" : addKind === "cidr" ? "10.0.0.0/8" : "example.com"}
                onChange={(e) => setAddValue(e.target.value)}
                disabled={saving}
              />
              <Input
                className="max-w-xs flex-1"
                value={addReason}
                placeholder="依据（可审计，建议填写）"
                onChange={(e) => setAddReason(e.target.value)}
                disabled={saving}
              />
              <Button
                onClick={() => void save({ add: [{ kind: addKind, value: addValue.trim() }] })}
                disabled={saving || !addValue.trim()}
              >
                <PlusIcon className="size-4" />
                添加
              </Button>
            </div>
            <p className="text-xs text-muted-foreground">
              根域覆盖其全部子域；网段按包含判定。icp/关键词只参与覆盖度统计，不参与强制判定。
            </p>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}

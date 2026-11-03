-- =====================================================================
-- 技能遥测：加载排行 / 未命中缺口 / 技能×任务×漏洞 关联 / 零加载技能
-- 用法：psql -d artex -f tools/telemetry/skill-telemetry.sql
-- 数据源：skill_usage（一次 Skill() 调用一行，found=false 表示模型想调但技能不存在）、
--        findings（task_id + vulnclass）、tasks、agents。账本无外键，任务删除后统计仍在。
-- =====================================================================

\echo '=== Q1 技能加载排行（全量 / 近7天 / 近30天，仅 found=true）==='
SELECT skill,
       count(*)                                                    AS calls_all,
       count(*) FILTER (WHERE ts > now() - interval '7 days')      AS calls_7d,
       count(*) FILTER (WHERE ts > now() - interval '30 days')     AS calls_30d,
       count(DISTINCT task_id)                                     AS tasks,
       max(ts)                                                     AS last_used
FROM skill_usage WHERE found GROUP BY skill ORDER BY calls_all DESC;

\echo '=== Q2 未命中请求（模型想调但不存在 → description 缺口或目录缺失，最高优先改进信号）==='
SELECT skill AS requested_name, agent_key, count(*) AS attempts, max(ts) AS last_try
FROM skill_usage WHERE NOT found GROUP BY skill, agent_key ORDER BY attempts DESC LIMIT 30;

\echo '=== Q3 agent × 技能 加载分布（谁在真正用技能族）==='
SELECT agent_key, skill, count(*) AS calls
FROM skill_usage WHERE found GROUP BY agent_key, skill
ORDER BY agent_key, calls DESC;

\echo '=== Q4 技能 × 任务 × 漏洞 产出关联（同任务中加载过该技能的任务的 findings 数）==='
SELECT su.skill,
       count(DISTINCT su.task_id)                                  AS tasks_loaded,
       count(DISTINCT f.id)                                        AS findings_in_those_tasks,
       count(DISTINCT f.id) FILTER (WHERE f.severity IN ('critical','high')) AS high_or_critical,
       round(coalesce(count(DISTINCT f.id)::numeric / nullif(count(DISTINCT su.task_id),0), 0), 2) AS findings_per_task
FROM skill_usage su
LEFT JOIN findings f ON f.task_id = su.task_id AND f.status NOT IN ('false_positive','duplicate','ignored')
WHERE su.found AND su.task_id IS NOT NULL
GROUP BY su.skill
ORDER BY findings_in_those_tasks DESC;

\echo '=== Q5 意图级关联（worker 在某意图下加载的技能 × 该意图锚定的资产数）==='
SELECT su.skill, su.intent_id, count(*) AS loads,
       (SELECT count(*) FROM jsonb_array_elements_text(n.payload->'asset_ids')) AS asset_anchors
FROM skill_usage su
LEFT JOIN exploration_nodes n ON n.id = su.intent_id
WHERE su.found AND su.intent_id IS NOT NULL
GROUP BY su.skill, su.intent_id, n.payload
ORDER BY su.intent_id DESC LIMIT 50;

\echo '=== Q6 零加载技能（已绑定但从未被调用 → description 触发条件或绑定面需要修）==='
SELECT a.key AS agent, v.skill_name
FROM agent_skill_visibility v
JOIN agents a ON a.id = v.agent_id AND v.enabled
WHERE NOT EXISTS (
    SELECT 1 FROM skill_usage su
    WHERE su.skill = v.skill_name AND su.agent_key = a.key AND su.found)
ORDER BY a.key, v.skill_name;

\echo '=== Q7 任务视角（每任务加载了哪些攻击技能 + findings 概况）==='
SELECT t.id AS task_id,
       string_agg(DISTINCT su.skill, ', ' ORDER BY su.skill)                 AS skills_loaded,
       (SELECT count(*) FROM findings f WHERE f.task_id = t.id)              AS findings,
       (SELECT count(*) FROM findings f WHERE f.task_id = t.id AND f.severity IN ('critical','high')) AS high_plus
FROM tasks t
JOIN skill_usage su ON su.task_id = t.id AND su.found
GROUP BY t.id ORDER BY t.id DESC LIMIT 20;

\echo '=== Q8 规划者点名率（意图 summary 含「（技能: 」标记的比例）==='
SELECT exploration_id,
       count(*) AS intents,
       count(*) FILTER (WHERE payload->>'summary' LIKE '%（技能:%') AS named,
       round(100.0 * count(*) FILTER (WHERE payload->>'summary' LIKE '%（技能:%') / nullif(count(*), 0), 1) AS named_pct
FROM exploration_nodes
WHERE kind = 'intent' AND state NOT IN ('deleted')
GROUP BY exploration_id ORDER BY exploration_id DESC LIMIT 20;

\echo '=== Q9 按技术类发现率（vulnclass × 加载过对应技能的任务 → findings，找「加载了但没产出」的技能）==='
SELECT su.skill,
       count(DISTINCT su.task_id)                                                     AS tasks_loaded,
       count(DISTINCT f.id)                                                           AS findings_in_those_tasks,
       count(DISTINCT f.id) FILTER (WHERE f.severity IN ('critical','high'))          AS high_or_critical,
       round(coalesce(count(DISTINCT f.id)::numeric / nullif(count(DISTINCT su.task_id), 0), 0), 2) AS findings_per_task,
       max(f.created_at)                                                              AS last_finding
FROM skill_usage su
LEFT JOIN findings f ON f.task_id = su.task_id AND (f.vulnclass ILIKE '%' || split_part(su.skill, '-', 1) || '%' OR f.vulnclass ILIKE '%' || su.skill || '%')
WHERE su.found
GROUP BY su.skill ORDER BY tasks_loaded DESC;

\echo '=== Q10 链完整率（chain-attack/多技能任务：加载>=2个技能的任务占比与它们的 finding 产出）==='
WITH multi AS (
  SELECT task_id, count(DISTINCT skill) AS skills_loaded
  FROM skill_usage WHERE found AND task_id IS NOT NULL
  GROUP BY task_id HAVING count(DISTINCT skill) >= 2
)
SELECT (SELECT count(*) FROM multi)                                                             AS multi_skill_tasks,
       (SELECT count(*) FROM tasks)                                                             AS all_tasks,
       (SELECT count(*) FROM findings f WHERE f.task_id IN (SELECT task_id FROM multi))         AS findings_in_multi,
       (SELECT count(*) FROM findings f WHERE f.task_id IN (SELECT task_id FROM multi) AND f.severity IN ('critical','high')) AS high_in_multi;

\echo '=== Q11 新技能族采用追踪（6 新家族的加载与产出）==='
SELECT su.skill,
       count(*)                                    AS loads,
       count(DISTINCT su.task_id)                  AS tasks,
       count(*) FILTER (WHERE NOT su.found)        AS miss_attempts,
       max(su.ts)                                  AS last_used
FROM skill_usage su
WHERE su.skill IN ('request-smuggling','oauth-flow-abuse','nosql-injection','prototype-pollution','password-reset-poisoning','cache-deception')
GROUP BY su.skill ORDER BY loads DESC;


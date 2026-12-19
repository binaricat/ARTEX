package db

import (
	"context"
	"sync"
	"time"

	"github.com/Autumn-27/artex/scopegate"
)

// ScopeGate 是任务授权范围的加载与缓存层。代理与工具强制点都在热路径上，
// 每次判断都查库不可接受，这里按任务缓存展开后的 scopegate.Set，TTL 兜底
// 「运行中往任务里加范围」的可见性（改动最迟 gateCacheTTL 后生效）。
type ScopeGate struct {
	db *DB

	mu    sync.Mutex
	cache map[int64]gateEntry
}

type gateEntry struct {
	set      *scopegate.Set
	enforced bool
	basis    string
	loadedAt time.Time
}

// gateCacheTTL 是范围缓存的有效期。范围只增不减的场景下 30s 足够安全：
// 拒绝是 fail-closed 的（缓存未命中即重查），唯一的延迟是「新加的范围」生效。
const gateCacheTTL = 30 * time.Second

// NewScopeGate builds a gate bound to d.
func NewScopeGate(d *DB) *ScopeGate {
	return &ScopeGate{db: d, cache: map[int64]gateEntry{}}
}

// loadTaskScopeSet 展开一个任务的全部授权范围。
//
// 规则来源（task_scope 表）：
//   - subdomain/root_domain → 域名规则（root_domain 语义与 subdomain 相同：后缀匹配）
//   - ip/cidr               → 网段规则
//   - company               → 该企业名下所有 root_domain/subdomain 资产的域 + 企业
//     scope 自身填的 domain（若有）。企业是通过资产归属
//     间接获得范围的，所以展开发生在加载期而非匹配期。
//   - icp/keyword           → 非主机类，不参与主机判断（覆盖度统计用）。
func (g *ScopeGate) loadTaskScopeSet(ctx context.Context, taskID int64) (set *scopegate.Set, enforced bool, basis string, err error) {
	set = &scopegate.Set{}
	if g == nil || g.db == nil {
		return set, false, "", nil
	}
	if err := g.db.QueryRowContext(ctx,
		`SELECT COALESCE(scope_enforced,false), COALESCE(authorization_basis,'') FROM tasks WHERE id=$1`,
		taskID).Scan(&enforced, &basis); err != nil {
		return set, false, "", err
	}
	rows, err := g.db.QueryContext(ctx, `
SELECT ts.kind, COALESCE(ts.domain,''), COALESCE(ts.net::text,''), COALESCE(ts.company_id,0)
  FROM task_scope ts
 WHERE ts.task_id=$1`, taskID)
	if err != nil {
		return set, enforced, basis, err
	}
	defer rows.Close()
	var companyIDs []int64
	for rows.Next() {
		var kind, domain, net string
		var companyID int64
		if err := rows.Scan(&kind, &domain, &net, &companyID); err != nil {
			return set, enforced, basis, err
		}
		switch kind {
		case "subdomain", "root_domain":
			set.AddDomain(domain)
		case "ip", "cidr":
			if net != "" {
				set.AddCIDR(net)
			} else if domain != "" {
				set.AddCIDR(domain)
			}
		case "company":
			if companyID > 0 {
				companyIDs = append(companyIDs, companyID)
			}
		}
	}
	if err := rows.Err(); err != nil {
		return set, enforced, basis, err
	}
	// 展开企业：其名下资产的域（domain 列）与网段（c_segment/ip 列）。
	for _, cid := range companyIDs {
		crows, err := g.db.QueryContext(ctx, `
SELECT COALESCE(domain,''), COALESCE(c_segment::text,''), COALESCE(ip,'') FROM assets
 WHERE company_id=$1 AND (COALESCE(domain,'')<>'' OR COALESCE(c_segment::text,'')<>'' OR COALESCE(ip,'')<>'')`, cid)
		if err != nil {
			return set, enforced, basis, err
		}
		for crows.Next() {
			var domain, cseg, ip string
			if err := crows.Scan(&domain, &cseg, &ip); err != nil {
				crows.Close()
				return set, enforced, basis, err
			}
			set.AddDomain(domain)
			if cseg != "" {
				set.AddCIDR(cseg)
			}
			if ip != "" {
				set.AddIP(ip)
			}
		}
		crows.Close()
		if err := crows.Err(); err != nil {
			return set, enforced, basis, err
		}
	}
	return set, enforced, basis, nil
}

// Get 返回（缓存的）任务范围集合。缓存未命中或过期时重查；任何错误都
// fail-closed：返回空集 + enforced 保持库里的值，让强制点拒绝。
func (g *ScopeGate) Get(ctx context.Context, taskID int64) (*scopegate.Set, bool, string) {
	if g == nil {
		return &scopegate.Set{}, false, ""
	}
	g.mu.Lock()
	if e, ok := g.cache[taskID]; ok && time.Since(e.loadedAt) < gateCacheTTL {
		g.mu.Unlock()
		return e.set, e.enforced, e.basis
	}
	g.mu.Unlock()

	set, enforced, basis, err := g.loadTaskScopeSet(ctx, taskID)
	if err != nil {
		// fail-closed：查不到范围就当"启用了强制但无范围"处理。
		return &scopegate.Set{}, enforced, basis
	}
	g.mu.Lock()
	g.cache[taskID] = gateEntry{set: set, enforced: enforced, basis: basis, loadedAt: time.Now()}
	g.mu.Unlock()
	return set, enforced, basis
}

// Invalidate drops one task's cached scope so edits are visible immediately
// (called from scope/task edit endpoints; TTL covers the rest).
func (g *ScopeGate) Invalidate(taskID int64) {
	if g == nil {
		return
	}
	g.mu.Lock()
	delete(g.cache, taskID)
	g.mu.Unlock()
}

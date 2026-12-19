package agent

import (
	"fmt"
	"strings"
)

// 动机（2026-10-31 实测）：planner 提示词要求「（技能: 名字）」之后，55 条意图里只有
// 6 条点了名（11%）；但凡点名的意图，worker 都真实加载了对应技能（skill_usage 账本
// 印证：authz-bypass / attack-playbook / logic-abuse）。瓶颈在点名率而不在技能系统，
// 所以把候选直接回在 add_intent 的结果里——工具层反馈比提示词里的要求更硬。
//
// 顺序=具体优先：越靠前的规则越容易被误判，所以把"反序列化/竞态/缓存"这类特征词
// 更独特的放在通用词（接口/参数/api）之前。
var skillSignalRules = []struct {
	skill string
	words []string
}{
	{"deserialization-exploit", []string{"反序列化", "rememberme", "viewstate", "pickle", "unserialize", "ysoserial", "gadget", "urldns", "url dns", "aced0005", "gASV", "phar"}},
	// 路径穿越的信号词比「附件 / 文件」更具体，必须排在 file-upload-exploit 之前：
	// 「下载附件接口能否用 ../ 读到目录外文件」说的是读取而非上传。
	{"injection-exploit", []string{"路径穿越", "目录穿越", "lfi", "../", "..\\", "读到目录外", "文件读取", "文件下载接口"}},
	{"race-condition", []string{"竞态", "并发", "toctou", "超卖", "重复领取"}},
	// 组件的具体产品名比「未授权」这类通用鉴权词更具体，必须排在 authz-bypass 之前：
	// 「actuator/env 未授权能否读到数据库密码」是组件管理端问题，不是通用越权。
	{"component-exploit", []string{"actuator", "nacos", "shiro", "log4j", "druid", "heapdump", "env 泄露", "kong", "apisix", "weblogic", "websphere"}},
	{"cache-poisoning", []string{"缓存", "投毒", "cdn", "非键输入", "unkeyed", "缓存键", "缓存命中"}},
	{"graphql-exploit", []string{"graphql", "内省", "introspection", "别名批量", "字段建议", "did you mean", "graphiql", "schema 泄露"}},
	{"file-upload-exploit", []string{"上传", "multipart", "附件", "头像", "文件解析"}},
	{"ssrf-exploit", []string{"ssrf", "内网", "元数据", "回连", "169.254"}},
	{"cloud-cred-abuse", []string{"云凭据", "临时凭据", "accesskey", "access_key", "get-caller-identity", "sts", "云账号"}},
	{"container-exploit", []string{"docker", "k8s", "kubernetes", "etcd", "kubelet", "容器", "编排", "pod", "serviceaccount", "6443", "2375", "2379", "10250"}},
	{"xss-exploit", []string{"xss", "反射型", "存储型", "dom 型", "dom型", "dom xss", "innerhtml", "location.hash", "富文本"}},
	{"authz-bypass", []string{"越权", "idor", "未授权", "jwt", "会话", "权限绕过", "水平", "垂直", "登出", "改密", "旧 token", "旧token", "管理接口"}},
	{"injection-exploit", []string{"注入", "sql", "ssti", "模板注入", "表达式注入", "xxe", "外部实体", "xml实体", "xml 实体", "dtd", "crlf", "响应拆分", "响应头注入", "头注入", "csv注入", "csv 注入", "公式注入", "csv injection", "formula injection", "导出注入", "盲注", "逐位读", "布尔盲注", "union select", "堆叠注入", "order by 注入", "排序注入", "时间差注入", "时间盲注", "waf 绕过", "黑名单绕过", "双写绕过", "json 注入", "json注入"}},
	{"component-exploit", []string{"组件", "中间件", "n-day", "cve", "指纹", "版本", "管理端"}},
	{"logic-abuse", []string{"逻辑", "兑换", "订单", "支付", "审批", "状态机", "优惠券", "回调", "发货", "卡密", "notify", "webhook", "改价", "隐藏字段", "金额篡改", "负数", "步骤跳过", "成功页"}},
	{"csrf-exploit", []string{"csrf", "跨站请求伪造", "samesite", "借刀杀人"}},
	{"brute-force", []string{"爆破", "弱口令", "字典", "撞库", "凭据填充", "credential stuffing", "验证码", "captcha", "限流", "限速", "rate limit", "账号枚举", "用户枚举", "登录失败次数"}},
	{"misconfig-exploit", []string{"重定向", "cors", "接管", "安全头", "目录列表", "信息泄露", "报错", "堆栈", "备份文件", "password_hash", "点击劫持", "clickjacking", "x-frame-options", "frame-ancestors", "iframe 嵌入"}},
	{"request-smuggling", []string{"走私", "cl.te", "te.cl", "desync", "content-length"}},
	{"oauth-flow-abuse", []string{"oauth", "oidc", "redirect_uri", "授权码", "第三方登录"}},
	{"prototype-pollution", []string{"原型污染", "__proto__", "constructor", "深合并"}},
	{"nosql-injection", []string{"nosql", "mongo", "$ne", "$regex", "操作符"}},
	{"password-reset-poisoning", []string{"重置链接", "密码重置", "x-forwarded-host"}},
	{"cache-deception", []string{"缓存欺骗", ".js 后缀", "后缀欺骗"}},
	{"websocket-abuse", []string{"websocket", "ws://", "wss://", "cswsh", "实时"}},
	{"chain-attack", []string{"利用链", "串联", "组合利用"}},
	{"api-recon", []string{"接口", "端点", "参数", "路由", "api"}},
}

// hasSkillMarker 判断意图 summary 是否已点名技能（兼容全角/半角冒号）。
func hasSkillMarker(summary string) bool {
	return strings.Contains(summary, "技能:") || strings.Contains(summary, "技能：")
}

// suggestSkills 按信号词给出最多 3 个技能候选（大小写不敏感）。
func suggestSkills(summary string) []string {
	s := strings.ToLower(summary)
	var out []string
	for _, r := range skillSignalRules {
		for _, w := range r.words {
			if strings.Contains(s, strings.ToLower(w)) {
				out = append(out, r.skill)
				break
			}
		}
		if len(out) >= 3 {
			break
		}
	}
	return out
}

// skillNamingHint 为未点名的意图生成一段回给规划者的提示；全部已点名时返回空串。
// summaries 按提交顺序排列（下标 0 对应第 1 条）。
func skillNamingHint(summaries []string) string {
	if len(summaries) == 0 {
		return ""
	}
	var parts []string
	for i, s := range summaries {
		if strings.TrimSpace(s) == "" || hasSkillMarker(s) {
			continue
		}
		cands := suggestSkills(s)
		if len(cands) == 0 {
			parts = append(parts, fmt.Sprintf("第%d条", i+1))
			continue
		}
		parts = append(parts, fmt.Sprintf("第%d条→候选 %s", i+1, strings.Join(cands, "/")))
	}
	if len(parts) == 0 {
		return ""
	}
	return "【技能点名提示】以下意图未点名技能（建议在 summary 末尾写「（技能: 名字）」）：" +
		strings.Join(parts, "；") +
		"。点名后 worker 会加载该技能并按它的 Phase 流程执行；不点名时 worker 只能自由发挥，容易重复劳动。" +
		"候选只是关键词参考，对不上就不点名。"
}

# tests/chains/ — 攻击链判定回归集

## 结构
```
tests/chains/
  benign/<case>/events.jsonl + expected.yaml      至少 4 个（当前 4）
  malicious/<case>/events.jsonl + expected.yaml   至少 4 个（当前 4）
  stress/<case>/events.jsonl + expected.yaml      压力用例（不计入 4+4，用于暴露规则代价；当前 1）
```

## expected.yaml 字段（扁平 key: value，由内置迷你解析器读取，不依赖 PyYAML）
| 字段 | 必填 | 含义 |
|---|---|---|
| `sample` | 是 | 用例标识，与路径一致 |
| `expect_chain` | 是 | `true` = 期望成链；`false` = 期望不成链 |
| `expect_stages` | 是 | 成链时：通过链的最大阶段数必须等于该值；不成链时该字段仅作说明 |
| `expect_rule` | 否 | 期望的判定依据：`base` / `exception.impact` / `exception.de` |
| `note` | 否 | 标注理由（支持 `\|` 多行块） |

## 运行
```bash
# 全部
python3 c2h6o/tests/run_regression.py
# 只跑某一类
python3 c2h6o/tests/run_regression.py --only malicious
```

## 判定规则（被测对象）
基础三条件**同时**满足才算链：
1. 阶段数 ≥ 3
2. 至少 1 个高可疑阶段：`persistence` / `privilege_escalation` / `defense_evasion` / `impact` / `exfiltration` / `lateral_movement`
   （`execution` / `collection` / `discovery` **不算**）
3. 链总特征分 ≥ 40

例外（防假阴性，仅在基础规则不满足时启用，顺序为 base → exception.impact → exception.de）：
- 含 `impact` 且阶段数 ≥ 2
- 含 `defense_evasion` + `persistence` 且阶段数 ≥ 3

## 纪律
- **不许为"全绿"改样本**。样本代表现实行为；偏差先归因（规则问题 vs 标注问题）再决定改哪一侧。
- 样本全部为**合成数据**，不含真实恶意样本，不含个人数据。
- `stress/` 用例在修法 1（收窄 `impact.shadow_copy`）之前是**预期内假阳性**；修法后应转 PASS。
  它的存在意义是"量化规则代价"，不是"凑绿"。
- `malicious/vssadmin-shadow-delete` 专门验证**命令行形态**（detail 字段）不被修法 1 误伤；
  它依赖 `detail`，而生产定长记录不含 detail——该缺口见 `docs/feature-precision-audit.md` §3。


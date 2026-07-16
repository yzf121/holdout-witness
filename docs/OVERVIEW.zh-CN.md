# Holdout Witness 中文概览

Holdout Witness 是一个离线的私有评测保留集暴露扫描器。它只比较严格清单中显式声明的本地 JSONL 文件，沿 `exposure -> protected` 有向边检测训练导出、提示语料、检索数据、缓存等暴露面是否与保护集发生精确、规范化、强类型、答案包含或近似重叠。

项目运行时零依赖、零网络、零遥测，仅使用 Node.js 内置能力。v2.0.0 明确只支持 Node.js 24.x，并在运行时要求 Unicode 17.0；`text-v1` 的 policy digest 绑定该规范化运行时身份，其他版本 fail closed。它不是全盘发现工具，也不证明未写入清单的暴露面安全。

## 两类输出必须严格分离

- **私有取证报告（private forensic report）**：包含 finding 坐标、原始或规范化投影证据、相似度、私有摘要、subject 信息、资源计数、基线和豁免状态。它是敏感文件，只能留在私有环境。
- **受控公开证明（controlled attestation）**：只有固定 10 个顶层字段和 Ed25519 witness 签名，不包含 finding、证据、私有 ID、命名空间、artifact/policy/subject/protected/scope 摘要、记录序号、JSON Pointer、基线、豁免或路径。

当前 v2 合同不把历史输出格式作为现行接口；公开发布对象只有 controlled attestation。

## Ed25519 双信任根

1. **approval authority** 使用独立 Ed25519 私钥签署私有 approval，绑定冻结 subject、manifest policy、protected scope、claim namespace、公开引用和有效时间窗。
2. **witness issuer** 使用另一把 Ed25519 私钥执行独立的、无 baseline、无 waiver 的重新扫描，提交一次性私有 claim，并签署受控公开证明。

两个角色禁止复用同一把密钥。`attest` 与 `recover` 必须由调用者提供 approval authority public trust root；`verify` 与 `recover` 必须由调用者提供 witness public trust root。公开对象内的 `issuer.keyId` 只是标识，不会自行建立信任。

一次性 claim 只在受保护的 state namespace 内成立。管理员威胁边界是明确的：工具无法防御能够读取、删除、替换 state 或密钥、重置权限、修改安装代码的本地管理员。删除 claim 可破坏本地防重放，删除 state 会破坏恢复能力；它不是全局透明日志或远程共识。

## 构建

```sh
npm ci --ignore-scripts
npm run build
node dist/cli.js --version
```

## v2 全部 CLI 命令

- `keygen`：生成 `approval-authority` 或 `witness-issuer` Ed25519 密钥对。
- `freeze`：冻结 exposure artifact，生成私有 subject lock。
- `scope`：把 policy、subject、exposure snapshot 和 protected snapshot 绑定为私有 scope lock。
- `approve`：生成有时间窗、由 approval authority 签名的私有 approval。
- `state init`：创建受保护 witness state root 和 claim namespace。
- `scan`：执行私有扫描，可读取 subject lock、baseline、waiver，并用 `--private-report` 写取证报告。
- `baseline create`：重新扫描并创建私有 finding fingerprint 基线。
- `attest`：验证 approval，执行独立完整重扫，提交 claim，并发布 signed controlled attestation。
- `verify`：使用调用者提供的 witness public trust root 验证公开证明。
- `recover`：验证双信任根和私有 claim，不重扫、不需要 witness 私钥，恢复 claim 中的原始公开证明。

## 可复制工作流

以下命令从仓库根目录执行；输出均为 create-only，重复演示必须换新路径。`private/` 不应提交版本库。示例数据含 blocking overlap，因此相关 `scan`、`attest`、`verify` 会返回退出码 1，但仍会生成完整、有效且可验证的对象。

```sh
mkdir -p private public
node dist/cli.js keygen --role approval-authority --private-out private/approval-private.pem --public-out private/approval-public.pem
node dist/cli.js keygen --role witness-issuer --private-out private/witness-private.pem --public-out public/witness-public.pem
node dist/cli.js freeze --manifest examples/basic/holdout-witness.json --subject-id example-subject-2026 --out private/subject.json
node dist/cli.js scope --manifest examples/basic/holdout-witness.json --subject-lock private/subject.json --out private/scope.json
node dist/cli.js approve --manifest examples/basic/holdout-witness.json --subject-lock private/subject.json --scope-lock private/scope.json --approval-id example-approval-2026 --claim-namespace example-namespace --authority-private-key private/approval-private.pem --out private/approval.json
node dist/cli.js state init --root private/state --namespace-id example-namespace --witness-public-key public/witness-public.pem
node dist/cli.js scan --manifest examples/basic/holdout-witness.json --subject-lock private/subject.json --private-report private/scan-report.json
node dist/cli.js baseline create --manifest examples/basic/holdout-witness.json --subject-lock private/subject.json --out private/baseline.json
node dist/cli.js attest --manifest examples/basic/holdout-witness.json --subject-lock private/subject.json --scope-lock private/scope.json --approval private/approval.json --approval-authority-public-key private/approval-public.pem --witness-private-key private/witness-private.pem --state-root private/state --out public/controlled-attestation.json --private-report private/attest-report.json
node dist/cli.js verify --attestation public/controlled-attestation.json --witness-public-key public/witness-public.pem
node dist/cli.js recover --subject-lock private/subject.json --scope-lock private/scope.json --approval private/approval.json --approval-authority-public-key private/approval-public.pem --witness-public-key public/witness-public.pem --state-root private/state --out public/recovered-attestation.json
```

## 退出码

- `0`：完整通过；或成功验证 verdict 为 `pass` 的公开证明；或非 verdict 命令成功。
- `1`：完整扫描存在未豁免 blocking finding；或成功生成/验证 verdict 为 `fail` 的公开证明。
- `2`：CLI、严格合同、密码学、secure I/O、state、protocol、信任根或输出错误。
- `3`：扫描 incomplete；不声明权威 pass/fail finding。

正常命令 stdout 为空。`scan` 默认只向 stderr 输出无值摘要，可用 `--quiet` 禁止；详细证据只写入显式请求的私有报告。

## 检测器真实语义

- `exact-projection`：按顺序解析完整 pointer 投影，保留 JSON 类型，以 canonical JSON 相等为 blocking。
- `normalized-overlap` / `text-v1`：只接受字符串，依次执行 NFKC、JavaScript `toLowerCase()`、非 Unicode 字母/数字串替换为空格、trim、空白折叠，再比较完整投影。
- `typed-id-overlap`：只比较配置类型的精确字符串或安全整数，不做字符串/数字强制转换。
- `answer-leakage` / `text-v1`：接受字符串、数字或布尔标量，转为字符串并规范化，检查 protected target 是否包含于 exposure field。
- `near-match` / `dice-bigram-v1`：对规范化字符串按 Unicode code point 构造多重集 bigram Sørensen-Dice，相似度是整数 permille；`minimumNormalizedLength` 也按 code point 计数。相等规范化字符串不会排除，会得到 `1000`，满足阈值和长度时产生 `advisory`。近似 finding 永远是 `approximate: true`，单独不会导致失败。

缺 pointer、类型错误、protected 可比较文本为空、规范化值过长或预算耗尽都会使扫描 incomplete，而不是跳过。

该规范化依赖 Node/ICU 的 Unicode 数据，因此 v2.0.0 不再宣称 Node 20/22 与 Node 24 跨运行时结果一致。发布支持范围锁定为 Node 24.x / Unicode 17.0，并以 U+1CCD6 等 Unicode 17 字符做回归固定。

## 严格 JSON、canonical 顺序与预算

严格 JSON 拒绝重复 key、尾随数据、非法 escape、孤立 UTF-16 surrogate、非有限数、不安全整数、过深结构和无效 UTF-8。canonical JSON 的 object key 按 UTF-16 code unit 排序，不使用 locale 排序；array 保持顺序。

manifest 必须包含全部 10 个 limits：`maxFiles`、`maxRecordsPerFile`、`maxLineBytes`、`maxTotalBytes`、`maxProjectedBytes`、`maxProjectionWorkBytes`、`maxComparisonWorkBytes`、`maxCandidates`、`maxFindings`、`maxEvidenceBytes`。每个 edge/check 对两侧记录执行完整笛卡尔积，因此 candidate/work budget 属于安全合同。

## POSIX 权限与 Windows ACL

- POSIX 私有文件必须由当前用户拥有、只有一个 hard link、精确模式 `0600`；私有目录精确模式 `0700`。
- Windows 私有路径必须由当前用户拥有并使用 protected exact DACL；只允许当前用户 SID、`SYSTEM`、内置 Administrators 三个显式 FullControl allow 规则，且文件/目录继承标志必须精确匹配。已有路径只验证，不静默修复。

私有合同与私钥在同一个已打开 handle 上完成权限、identity 与读取验证，避免权限检查后再次独立 open。公开 controlled attestation 在 POSIX 使用 `0644`，Windows 使用普通目录继承策略，不套用 private exact DACL。

正常 `attest`/`recover` 只验证 state 目录并直接访问确定的目标 claim，不全量枚举 claim namespace，因此 namespace 很大时旧 claim 仍可恢复。未知 sibling 文件不参与目标操作；显式诊断枚举仍会 fail closed，且能写入这些 sibling 的主体已处于受保护 state 的管理员威胁边界内。

输出采用 atomic create-only：临时文件独占创建、写入并 fsync，再 hard-link 到不存在的目标；不支持该原子语义的文件系统会被拒绝。

## 验证仓库公开样例

```sh
node dist/cli.js verify --attestation reports/example.controlled-attestation.json --witness-public-key examples/basic/witness-public.pem
```

样例 verdict 为 `fail`，所以签名和合同验证成功时退出码是 `1`；错误公钥、篡改对象或非法签名返回 `2`。

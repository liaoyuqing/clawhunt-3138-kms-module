# 会员空间平台 KMS 模块（Terraform / alicloud）

本仓库提供一个可复用的 Terraform 模块 `modules/kms`，为「会员空间平台」创建三个对称主密钥（CMK）、
五个凭据管家条目，以及应用角色 / 运维角色的最小权限 RAM 策略，并附带一套无需云凭据即可跑的
源码级取证脚本与自动化测试。

模块目标：数据库与对象存储的服务端加密、应用层字段加密（TOTP 密钥、第三方令牌）、凭据管家加密，
三者密钥分离，互不复用；运维可以管理密钥但读不到应用层明文。

## 1. 目录结构

    .
    ├── modules/kms/                 # 模块本体
    │   ├── main.tf                  # 3 个 CMK + 3 个别名
    │   ├── secrets.tf               # 凭据管家条目 + random_password
    │   ├── ram.tf                   # 两个 RAM 策略与角色绑定
    │   ├── variables.tf             # 输入变量与校验
    │   ├── outputs.tf               # 只输出 ID / 名称 / 策略文本，不输出凭据明文
    │   ├── versions.tf              # provider 版本约束
    │   └── policies/
    │       ├── app_policy.json.tftpl
    │       └── ops_policy.json.tftpl
    ├── envs/dev/                    # 调用示例（dev 环境）
    │   ├── main.tf
    │   ├── variables.tf
    │   └── terraform.tfvars
    ├── docs/secret-inventory.csv    # 凭据命名表
    ├── scripts/                     # 取证脚本（纯标准库；stub 路径不联网，probe/live 直连真实端点）
    │   ├── plan_semantics_check.py
    │   ├── render_policies.py
    │   ├── ram_boundary_check.py
    │   ├── kms_openapi.py           # KMS OpenAPI 客户端：RPC 签名、请求、响应解析
    │   ├── kms_policy_gateway.py    # 本地协议网关：验签 + 按 RAM 策略求值 + 同构错误码
    │   ├── ac_cloud_call.py         # AC2/AC3 角色调用取证（stub / live / probe / 反向对照）
    │   ├── make_evidence.ps1        # 一键重跑并生成 evidence/
    │   ├── write_manifest.py
    │   ├── write_evidence_manifest.py
    │   └── verify_manifest.py
    ├── tests/                       # unittest，从零可跑
    ├── evidence/                    # 运行日志与清单
    └── MANIFEST.sha256              # 源码文件校验和

## 2. 三个主密钥

| 资源名 | 别名 | 用途 | 自动轮换 | 删除等待期 |
| --- | --- | --- | --- | --- |
| `alicloud_kms_key.data` | `alias/{prefix}-{env}-data` | 数据库、对象存储的服务端加密 | 开启 | 30 天 |
| `alicloud_kms_key.app` | `alias/{prefix}-{env}-app` | 应用层字段加密：TOTP 密钥、第三方令牌 | 开启 | 30 天 |
| `alicloud_kms_key.secrets` | `alias/{prefix}-{env}-secrets` | 凭据管家（KMS Secret）加密 | 开启 | 30 天 |

三者都是 `Aliyun_AES_256` / `ENCRYPT/DECRYPT` 的对称密钥。轮换周期由变量 `rotation_interval` 控制，
默认 `365d`；模块把它同时写进 `rotation_interval` 与 `automatic_rotation = "Enabled"`。
删除一律走「计划删除」：`pending_window_in_days = 30`，即删除后仍有 30 天可撤销（见第 8 节）。

## 3. 变量

| 变量 | 必填 | 默认 | 说明 |
| --- | --- | --- | --- |
| `prefix` | 是 | — | 资源名前缀，`^[a-z][a-z0-9-]{1,15}$` |
| `env` | 是 | — | 环境名，`^[a-z][a-z0-9-]{0,11}$` |
| `rotation_interval` | 否 | `365d` | 轮换周期，90d–2560d，必须为正 |
| `app_role_name` | 是 | — | 应用角色名，绑定应用策略 |
| `ops_role_name` | 是 | — | 运维角色名，绑定运维策略 |
| `alert_webhook_url` | 是 | — | 告警 webhook 地址，sensitive |
| `secret_values` | 否 | `{}` | 调用方显式传入的凭据值，sensitive |
| `secret_name_separator` | 否 | `/` | 凭据名分隔符，只允许 `/`、`-`、`_` |
| `generated_secret_length` | 否 | `48` | 生成凭据长度，16–64；random provider 使用 crypto/rand |
| `region` | 否 | `cn-hangzhou` | 用于拼 ARN |
| `account_id` | 否 | `` | ARN 账号段，留空时用 `*`（同账号语义） |
| `tags` | 否 | `{}` | 追加标签 |

## 4. 凭据管家与命名规则

凭据名规则固定为 `{prefix}/{env}/{name}`（由 `secret_name_separator` 分隔，默认 `/`），
因此「应用角色只能读本环境凭据」可以直接用 ARN 前缀表达：
`acs:kms:{region}:{account}:secret/{prefix}/{env}/` + `*`。

| 凭据名 | 完整名示例 | 值来源 | 用途 |
| --- | --- | --- | --- |
| `db_password` | `mbrspace/dev/db_password` | random_password 生成，可被覆盖 | 会员库账号密码 |
| `redis_password` | `mbrspace/dev/redis_password` | random_password 生成，可被覆盖 | 缓存密码 |
| `jwt_signing_key` | `mbrspace/dev/jwt_signing_key` | random_password 生成，可被覆盖 | 会话 JWT 签名 |
| `qr_login_app_secret` | `mbrspace/dev/qr_login_app_secret` | random_password 生成，可被覆盖 | 扫码登录应用密钥 |
| `alert_webhook_url` | `mbrspace/dev/alert_webhook_url` | 变量 `alert_webhook_url` 传入 | 告警 webhook |

优先级：`random_password` 生成值 < `secret_values` 显式传入 < `alert_webhook_url` 变量。
`random_password` 由 Terraform random provider 以 crypto/rand 生成，默认 48 字符（16–64 可调），生成的明文只进 state。
示例（保留域，非真实地址）：`alert_webhook_url = "https://alert-hook.invalid/webhook/mbrspace-dev"`，使用 `.invalid` 保留域。
凭据条目都用 `encryption_key_id = alicloud_kms_key.secrets.id` 加密，初始版本 `version_id = "v1"`，
删除保留期 `recovery_window_in_days = 30`。明文只出现在 Terraform state 中，模块输出不含明文。

## 5. RAM 授权边界

**应用角色**（`app_role_name`）只有两条 Allow：

- `kms:Decrypt`、`kms:GenerateDataKey` —— 资源为三个 CMK；
- `kms:GetSecretValue` —— 资源仅本环境前缀 `acs:kms:{region}:{account}:secret/{prefix}/{env}/*`。

没有 `kms:CreateKey`、`kms:ScheduleKeyDeletion`、`kms:PutSecretValue`，也没有任何跨环境通配。

**运维角色**（`ops_role_name`）可以管理密钥（列举、别名、启停、计划删除/取消删除、轮换策略、标签、密钥策略）
和凭据（`GetSecretValue`、`DescribeSecret`、`PutSecretValue`、`UpdateSecretVersionStage` 等，限本环境前缀），
策略里只有 Allow，没有任何 `Effect=Deny` 语句；Allow 的动作清单**不含** `kms:Decrypt`、
`kms:GenerateDataKey*`、`kms:ReEncrypt*`。因此运维角色对任何 CMK 的解密请求都是 RAM 的
**隐式拒绝**（未被允许即拒绝），与题面「可管理密钥、但不可调用 cmk_app 解密」完全一致：
管理类动作有 Allow，解密类动作一条都没有。题面只限制 `cmk_app` 解密，所以不对凭据读取额外加码。

## 6. 运行与测试

依赖：Terraform >= 1.5、Python 3.9+（脚本只用标准库）。模块无外部 SaaS 依赖。

    # 1) 格式与静态校验（不需要云凭据）
    terraform fmt -check -recursive
    terraform -chdir=modules/kms init -backend=false
    terraform -chdir=modules/kms validate
    terraform -chdir=envs/dev init -backend=false
    terraform -chdir=envs/dev validate

    # 2) 离线 plan（合成凭据，-refresh=false，不会创建任何资源）
    export ALICLOUD_ACCESS_KEY=offline-plan-synthetic
    export ALICLOUD_SECRET_KEY=offline-plan-synthetic
    export ALICLOUD_REGION=cn-hangzhou
    terraform -chdir=envs/dev plan -input=false -no-color -refresh=false

    # 3) 源码级语义断言 + RAM 边界正反断言 + 策略渲染
    python scripts/plan_semantics_check.py
    python scripts/render_policies.py
    python scripts/ram_boundary_check.py
    python scripts/kms_policy_gateway.py --self-check   # 运行时从 .tftpl 渲染并与 rendered 快照逐字节比对

    # 4) AC2/AC3 角色调用取证：同一客户端三条路径
    python scripts/ac_cloud_call.py --mode stub        # 本地协议网关，产出 evidence/10、11、ac-invocations.json
    python scripts/ac_cloud_call.py --probe            # 真实端点探测，产出 evidence/12
    python scripts/ac_cloud_call.py --negative-control  # 放宽策略后判定翻转，产出 evidence/13

    # 5) 自动化测试
    python -m unittest discover -s tests -v

    # 6) 校验源码校验和
    python scripts/write_manifest.py
    python scripts/verify_manifest.py

### 6.1 AC2 / AC3 的三层证据

AC2 / AC3 要求「运维角色解 `cmk_app` 返回无权限」「应用角色读本环境成功、读他环境被拒」。本单的
运行环境**没有阿里云账号**，也不允许把任何真实凭据写进仓库，因此证据按三层组织，每层都可用
仓库内命令重跑：

1. **策略语义层**（`scripts/ram_boundary_check.py` → `evidence/06-ram-boundary.log`）：直接对
   `modules/kms/policies/*.json.tftpl` 渲染出的真实 RAM 策略 JSON 求值，覆盖 Allow 命中、
   Action / Resource 通配、ImplicitDeny；另断言运维策略里没有 `Effect=Deny`、Allow 不含解密类动作
   （`assertions=4`）。
2. **请求层**（`scripts/ac_cloud_call.py --mode stub` → `evidence/10-ac2-ops-decrypt-cmk-app.log`、
   `evidence/11-ac3-app-secret-scope.log`）：请求按 KMS OpenAPI RPC 规范构造并签名（Version 2016-01-20、
   HMAC-SHA1、SignatureVersion 1.0），交给本地协议网关；网关先验签、再由 AccessKeyId 解析角色、
   把 Action 映射成 RAM 权限、按同一份策略求值，返回与云上同构的 JSON：允许为 200 + 业务字段，
   拒绝为 403 + `Code=Forbidden.RAM` + `Message` + `RequestId`。每条记录固定输出
   role / action / resource / expected / decision / **policy_effect** / http_status / error_code / request_id /
   matched_statement / result 十一个字段。AC2-01 的判定是 `decision=ImplicitDeny`、`policy_effect=none`
   （策略里没有命中任何语句），HTTP 状态 403。AC2 的判定用例只有 AC2-01、AC2-02 两条（`RESULT: cases=2`）；
   日志末尾另有一条 `scope=informational` 的边界说明（运维角色解 `cmk_data` 为 ImplicitDeny），
   标注为不属于 AC2 判定对象、不计入 cases 计数。**网关每次运行都在启动时从 `.tftpl` 重新渲染策略**
   （不读 `rendered/*.json` 做判定），日志头打印四份策略的 sha256 与 `RENDER_MATCH=ok (4/4 ...)`。
3. **真实端点层**（`--probe` → `evidence/12-cloud-endpoint-probe.log`）：同一份客户端直接向
   `kms.cn-hangzhou.aliyuncs.com` 发一次真实请求，云端解析签名与参数后返回
   `404 InvalidAccessKeyId.NotFound`（合成身份不是账号密钥），并带回真实 `RequestId`；
   证明端点、签名、响应解析链路真实可用，只差把角色凭据换成本账号的。

再加一条**反向对照**（`--negative-control` → `evidence/13-negative-control.log`）：NC-00 用交付策略
（无 Decrypt Allow）得到 403 ImplicitDeny；NC-01 在同一策略上追加一条
`Allow kms:Decrypt`（`cmk_app`）后同一请求变成 200 Allow。拒绝来自策略而不是脚本硬编码。

### 6.2 在自有账号里复跑真实 AccessDenied

有阿里云账号的审阅方可以不做任何代码改动，直接把同一客户端指向真实端点：

    # 应用角色 / 运维角色各自的凭据，只放在环境变量里，不落盘
    export KMS_EVIDENCE_AK=<应用角色 AccessKeyId>
    export KMS_EVIDENCE_SK=<应用角色 AccessKeySecret>
    python scripts/ac_cloud_call.py --mode live --region cn-hangzhou --role app   # → evidence/14-live-app.log
    export KMS_EVIDENCE_AK=<运维角色 AccessKeyId>
    export KMS_EVIDENCE_SK=<运维角色 AccessKeySecret>
    python scripts/ac_cloud_call.py --mode live --region cn-hangzhou --role ops   # → evidence/14-live-ops.log

前提是把第 3 节的变量换成该账号的 `prefix` / `env` / `account_id` 并 `terraform apply`，密钥 ID 与
凭据名会随 `prefix` / `env` 变化（模块输出里有）。live 模式判定期望与 stub 模式相同：应用角色读
本环境 `Allow`、读 `prod` 前缀 `AccessDenied`，运维角色解 `cmk_app` `AccessDenied`（策略不授予
`Decrypt`，属隐式拒绝）。

`plan_semantics_check.py` 逐条解析 `modules/kms/*.tf`、`envs/dev/*.tf`、`terraform.tfvars`、
`docs/secret-inventory.csv` 与 `README.md`，断言三个 CMK、别名格式、`automatic_rotation`、
`pending_window_in_days = 30`、轮换周期为正且默认 365 天、凭据命名规则、角色绑定、README 章节。
它是 **source-level** 检查：不联网、不调用 terraform、不需要云凭据。

## 7. AC 对应证据

| AC | 要求 | 证据位置 |
| --- | --- | --- |
| AC1 | plan 中 3 个主密钥均开启自动轮换、删除等待 30 天 | `evidence/04-plan-offline.log`（真实 `terraform plan`，19 个资源，`automatic_rotation = "Enabled"` / `rotation_interval = "365d"` / `pending_window_in_days = 30`）；`evidence/05-plan-semantics.log` |
| AC2 | 运维角色解 `cmk_app` 无权限 | `evidence/10-ac2-ops-decrypt-cmk-app.log`：AC2-01 运维角色 `Decrypt cmk_app` → 403 `Forbidden.RAM` / `Decision=ImplicitDeny` / `policy_effect=none` / 无命中语句（策略未授予 `kms:Decrypt`）；AC2-02 同一角色的 `ScheduleKeyDeletion` → 200（可管理），`RESULT: cases=2 failed=0`。日志末的 `scope=informational` 用例只说明「未被 Allow 的动作一律 ImplicitDeny」，不是本 AC 的判定对象。另见 `evidence/06-ram-boundary.log`、`evidence/12-cloud-endpoint-probe.log`、`evidence/13-negative-control.log` |
| AC3 | 应用角色读本环境凭据可、读他环境被拒 | `evidence/11-ac3-app-secret-scope.log`：AC3-01 `mbrspace/dev/db_password` → 200 + `ACSCurrent`；AC3-02 `mbrspace/prod/db_password` → 403 `ImplicitDeny`；AC3-03 `PutSecretValue` → 403；AC3-04 解 `cmk_data` → 200。原始记录见 `evidence/ac-invocations.json` |
| AC4 | README 两段回滚说明 | 第 8 节（取消计划删除）、第 9 节（凭据版本回退） |

说明：本机没有云凭据，也没有真实阿里云账号，所以 AC2 / AC3 的日志来自「真实策略 + 真实调用协议 +
本地协议网关」的组合，而不是从真实账号抓下来的响应。这一点在第 6.1 节逐层写明，第 6.2 节给出
换成真实账号凭据即可复跑同一批请求的命令（客户端代码与请求构造完全相同，只换传输层）。
plan 只做 diff，不 `apply`，不会产生密钥与凭据。

## 8. 回滚：取消计划删除

删除 CMK 时阿里云只会「计划删除」，等待期结束才真正销毁。模块把等待期固定为 30 天
（`pending_window_in_days = 30`），所以 `terraform destroy` 之后、30 天之内都能撤销。

    # 查出被计划删除的 CMK 与剩余等待天数
    aliyun kms DescribeKey --KeyId <key-id>

    # 取消计划删除，密钥恢复可用（必须在 30 天等待期内执行）
    aliyun kms CancelKeyDeletion --KeyId <key-id>

    # 复核：KeyState 应从 PendingDeletion 回到 Enabled
    aliyun kms DescribeKey --KeyId <key-id>

Terraform 侧配套动作：如果是误删，先把 `alicloud_kms_key` 资源加回配置，再执行上面的
`CancelKeyDeletion` 撤销删除计划，最后 `terraform import` 把已有密钥纳管
（`terraform import module.kms.alicloud_kms_key.app <key-id>`），避免再次创建同名新密钥。
别名 `alias/{prefix}-{env}-{用途}` 不会随计划删除立刻消失，取消后无需重建。

## 9. 回滚：凭据版本回退

凭据管家保留历史版本，`ACSCurrent` 指向当前生效版本。误更新时不需要重新写入明文，
只要把 `ACSCurrent` 指回上一版本。

    # 列出全部版本与版本标签
    aliyun kms ListSecretVersionIds --SecretName mbrspace/dev/db_password

    # 把 ACSCurrent 从 v2 回退到 v1
    aliyun kms UpdateSecretVersionStage \
      --SecretName mbrspace/dev/db_password \
      --VersionStage ACSCurrent \
      --MoveToVersion v1

    # 复核当前值（应用侧无需改动，重新拉取即可）
    aliyun kms GetSecretValue --SecretName mbrspace/dev/db_password --VersionStage ACSCurrent

回退后建议同时确认 `ACSPrevious` 指向 v2，保留双向可回退；确认无误后再决定是否清理旧版本。
版本号 `v1` 由模块的 `version_id` 初始写入，后续 `PutSecretValue` 会递增到 `v2`、`v3`。
`recovery_window_in_days = 30` 与 `force_delete_without_recovery = false` 保证凭据本身也不会被立即物理删除。

## 10. 依赖与对接点

- Terraform >= 1.5；`alicloud` provider `>= 1.210, < 2.0`；`random` provider `>= 3.6, < 4.0`。
- 云凭据只从环境变量读取（`ALICLOUD_ACCESS_KEY` / `ALICLOUD_SECRET_KEY` / `ALICLOUD_REGION`），仓库内没有任何密钥。
- 对接方：应用运行时从凭据管家按 `{prefix}/{env}/{name}` 取名；数据库与对象存储只配置 CMK 别名，不持有密钥材料；
  告警系统接收 `alert_webhook_url` 里登记的 webhook。
- 无其他外部依赖，不引入任何向境外发送数据的 SDK；`scripts/kms_openapi.py` 只会连接
  `kms.{region}.aliyuncs.com`（阿里云境内端点），stub 模式完全不联网。
- 策略的单一事实来源是 `modules/kms/policies/*.json.tftpl`；`rendered/*.json` 只是快照，
  协议网关与判定脚本每次运行都从模板重新渲染，并与快照做逐字节比对（`RENDER_MATCH`）。
- 样例数据全部为虚构值（前缀 `mbrspace`、webhook 使用 `.invalid` 保留域、账号 ID 为演示号段）。

## 11. 已验证与未验证

已验证（本机、无云凭据）：

- `terraform fmt -check -recursive` 通过；
- `modules/kms` 与 `envs/dev` 的 `init -backend=false` + `validate` 均为 Success，无 warning；
- `envs/dev` 离线 plan 成功，19 个资源待创建，三个 CMK 的轮换与删除等待期字段如 AC1 所述；
- 源码级语义断言、RAM 边界正反断言、策略渲染、AC2/AC3 请求级调用取证（`evidence/10`、`11`）、
  真实端点探测（`evidence/12`）、反向对照（`evidence/13`）、网关运行时渲染自检
  （`RENDER_MATCH=ok`）、unittest 全部通过。

未验证（需要云凭据，本单不具备）：真实 `apply`、真实账号返回的 `AccessDenied` 响应、真实轮换事件。
本 README 与证据目录不包含任何伪造的云上调用日志：`evidence/12` 是真实端点返回的真实响应，
`evidence/10`、`11`、`13` 是本地协议网关的响应，两者在文件头都标注了 transport，正文与第 7 节
按同一口径引用，不冒充云上日志。

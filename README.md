# quansitech/qscmf-login-guard

qscmf 后台登录防暴力破解扩展（composer 包，无需 Addon）。

- 按「账号」和「IP」两个维度记录后台登录失败次数（存 MySQL，不依赖 session，清 cookie 无效）
- 失败达到阈值后强制验证码；达到上限后锁定账号 / 封禁 IP
- 登录成功清空该账号的失败记录
- 不改项目登录页面与控制器：通过 think-core 的 `Provider` + `action_begin` 钩子拦截 `Admin/Public/login`
- 依赖 qscmf 的 `Think\Verify` 验证码、`isShowVerify()` / `loginFail()` 约定（qscmf 标准后台）

## 安装

```bash
composer require quansitech/qscmf-login-guard
php artisan migrate
```

- 若包来源是本地 `path` repository，请先按 Composer 文档在项目 `composer.json` 配置 `repositories`。
- `composer require` 时项目的 `post-autoload-dump` 会执行 `artisan qscmf:discover`，包通过 `extra.qscmf.providers` 自动注册，无需改业务代码。若项目没有该脚本，手动执行一次 `php artisan qscmf:discover`。
- 建议同时把 `Admin\Controller\PublicController::adminLogin()` 的可见性收窄为 `protected`（正常只有类内的 `login()` 调用它），避免被直接当作 action 访问；本扩展已对 `adminLogin` action 做兜底拦截。

## 默认规则

| 规则 | 默认值 |
| --- | --- |
| 同一账号失败 **5** 次 -> 锁定 **15** 分钟 | 统计窗口 15 分钟，从最后一次失败起算 |
| 同一 IP 失败 **20** 次 -> 封禁 **15** 分钟 | 统计窗口 15 分钟，从最后一次失败起算 |
| 失败达到 **3** 次 -> 必须输入验证码 | 验证码校验错误也计 1 次失败并作废当前验证码 |
| 登录成功 | 清除该账号的失败记录与 session 失败计数 |

说明：
- 「账号」优先解析为真实用户 ID（`uid:<id>`），同一用户用邮箱 / 昵称登录会归到同一个计数桶；查不到用户时按小写登录名计数。
- 锁定统计的回溯范围取 `max(WINDOW, LOCK)`，锁定从最后一次失败时间起算。
- 验证码与项目原有的 `isShowVerify()`（session `login_fail_times`）联动：需要验证码时扩展会同步 session，使登录页显示验证码输入框，并让控制器的验证码校验与扩展判定一致。
- 被锁定拦截的请求不计入失败次数；验证码错误的请求计入失败次数。

## 配置（`.env`，都可选）

| 变量 | 默认 | 说明 |
| --- | --- | --- |
| `LOGIN_GUARD_WINDOW` | `900` | 失败次数统计窗口（秒），也是验证码阈值的统计窗口 |
| `LOGIN_GUARD_ACCOUNT_MAX_FAIL` | `5` | 同一账号的最大失败次数（>=1） |
| `LOGIN_GUARD_ACCOUNT_LOCK` | `900` | 达到后锁定时长（秒） |
| `LOGIN_GUARD_IP_MAX_FAIL` | `20` | 同一 IP 的最大失败次数（>=1） |
| `LOGIN_GUARD_IP_LOCK` | `900` | 达到后封禁时长（秒） |
| `LOGIN_GUARD_CAPTCHA_AFTER` | `3` | 窗口内失败达到该次数后必须输入验证码 |
| `LOGIN_GUARD_TRUSTED_PROXIES` | 空 | 逗号分隔的可信反向代理 IP / CIDR（如 `10.0.0.0/8,172.16.0.0/12`）。只有 `REMOTE_ADDR` 属于可信代理时才从 `X-Forwarded-For` 右侧向左取真实客户端 IP；不配则一律使用 `REMOTE_ADDR` |

## 数据表

迁移会在库里建 `qs_login_guard_attempt`（前缀按 qscmf 惯例为 `qs_`）：

| 字段 | 说明 |
| --- | --- |
| `id` | 自增主键 |
| `account` | 账号标识：`uid:<用户ID>` 或小写登录名，最长 191 |
| `ip` | 来源 IP |
| `success` | 1=成功，0=失败（含进行中的尝试占位） |
| `created_at` | Unix 时间戳 |

- 每次登录尝试会先插入一条占位记录，请求结束登录成功则清掉该账号的失败记录并写入成功记录；失败则保留为失败记录。
- 同账号 / 同 IP 的检查与占位使用 MySQL `GET_LOCK` 串行化（不可用时降级），降低并发绕过风险。
- 过期记录（默认保留最近 24 小时）按小概率随请求清理。

## 卸载

```bash
composer remove quansitech/qscmf-login-guard
```

如使用了 path repository，同时移除项目 `composer.json` 中对应 `repositories` 配置；然后：

```bash
php artisan qscmf:discover
php artisan migrate:rollback   # 仅回滚本包迁移，或手工 DROP TABLE qs_login_guard_attempt
```

## 注意

- 仅覆盖 qscmf 标准后台登录入口 `/Admin/Public/login`（以及兜底的 `/Admin/Public/adminLogin`）。若项目改过登录路由或控制器需自行确认。
- 依赖 `tiderjian/think-core` v12 的 `Bootstrap\Context::providerRegister()` / `Think\Hook` 机制与 `Think\Verify`。
- 防暴力破解逻辑异常时放行（fail-open），不会因为本扩展阻断正常登录。
- 上线前请确认 `REMOTE_ADDR` 是真实客户端 IP（Nginx 等反代需正确传递 `fastcgi_param REMOTE_ADDR $remote_addr;`，否则按上面的 `LOGIN_GUARD_TRUSTED_PROXIES` 配置可信代理）。
- 原项目「登录成功后不清 session 的 `login_fail_times`」的问题本扩展会一并清掉。

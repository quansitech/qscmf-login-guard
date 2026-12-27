<?php

namespace Quansitech\LoginGuard;

/**
 * 后台登录防暴力破解核心逻辑。
 *
 * 计数记录在 qs_login_guard_attempt 表（按账号、IP 维度，不依赖 session）。
 * 默认规则：
 *   - 同一账号 15 分钟内失败 5 次 -> 锁定 15 分钟
 *   - 同一 IP   15 分钟内失败 20 次 -> 封禁 15 分钟
 *   - 失败达到 3 次 -> 必须输入验证码
 *   - 登录成功 -> 清除该账号的失败记录
 *
 * 阈值可用 .env 覆盖：LOGIN_GUARD_WINDOW / LOGIN_GUARD_ACCOUNT_MAX_FAIL /
 * LOGIN_GUARD_ACCOUNT_LOCK / LOGIN_GUARD_IP_MAX_FAIL / LOGIN_GUARD_IP_LOCK /
 * LOGIN_GUARD_CAPTCHA_AFTER / LOGIN_GUARD_TRUST_PROXY
 */
class LoginGuard
{
    /** 默认配置（秒 / 次） */
    private const DEFAULTS = [
        'WINDOW'           => 900,
        'ACCOUNT_MAX_FAIL' => 5,
        'ACCOUNT_LOCK'     => 900,
        'IP_MAX_FAIL'      => 20,
        'IP_LOCK'          => 900,
        'CAPTCHA_AFTER'    => 3,
        'TRUST_PROXY'      => 0,
    ];

    /** @var bool 同一个请求只处理一次 */
    private static $started = false;

    /**
     * 后台登录 POST 入口（由 LoginGuardBeginBehavior 调用）。
     */
    public static function guardRequest(): void
    {
        if (self::$started) {
            return;
        }
        self::$started = true;

        try {
            $account   = strtolower(trim((string) I('post.uid')));
            $ip        = self::clientIp();
            $wasLogged = session('ADMIN_LOGIN') === true;

            $state = self::check($account, $ip);

            if ($state['locked']) {
                $minutes = max(1, (int) ceil($state['locked_seconds'] / 60));
                $message = $state['reason'] === 'ip'
                    ? "当前网络登录尝试过于频繁，请 {$minutes} 分钟后再试"
                    : "登录失败次数过多，请 {$minutes} 分钟后再试";
                self::deny($message, true);
                return;
            }

            if ($state['need_captcha']) {
                $code = trim((string) I('post.verify'));
                if (!self::verifyCaptcha($code)) {
                    self::deny('请输入正确的验证码', true);
                    return;
                }
            }

            // 放行后，在请求结束时按 session('ADMIN_LOGIN') 判定成功 / 失败并记账。
            // 登录成功时 UserModel::adminLogin() 会设置 session('ADMIN_LOGIN', true)。
            register_shutdown_function(function () use ($account, $ip, $wasLogged) {
                self::finishRequest($account, $ip, $wasLogged);
            });
        } catch (\Throwable $e) {
            if (class_exists('\\Qscmf\\Exception\\TestingException')
                && $e instanceof \Qscmf\Exception\TestingException) {
                throw $e;
            }
            // 防暴力破解逻辑出错时不影响正常登录（fail-open）
            self::logError($e);
        }
    }

    /**
     * 请求结束时记账。
     */
    public static function finishRequest(string $account, string $ip, bool $wasLogged): void
    {
        try {
            if ($wasLogged) {
                // 请求前就已是登录态时无法从 session 区分本次登录结果，不记账
                return;
            }

            if (session('ADMIN_LOGIN') === true) {
                self::recordSuccess($account, $ip);
            } else {
                self::recordFailure($account, $ip);
            }
        } catch (\Throwable $e) {
            self::logError($e);
        }
    }

    /**
     * 检查当前账号 / IP 是否需要锁定或验证码。
     *
     * @return array{locked:bool,reason:string,locked_seconds:int,need_captcha:bool}
     */
    public static function check(string $account, string $ip): array
    {
        $now    = time();
        $window = self::config('WINDOW');

        $accountFails = self::countFails('account', $account, $now - $window);
        $ipFails      = self::countFails('ip', $ip, $now - $window);

        $result = [
            'locked'         => false,
            'reason'         => '',
            'locked_seconds' => 0,
            'need_captcha'   => false,
        ];

        if ($accountFails >= self::config('ACCOUNT_MAX_FAIL')) {
            $remain = self::lockRemain('account', $account, $now, self::config('ACCOUNT_LOCK'));
            if ($remain > 0) {
                $result['locked']         = true;
                $result['reason']         = 'account';
                $result['locked_seconds'] = $remain;
                return $result;
            }
        }

        if ($ipFails >= self::config('IP_MAX_FAIL')) {
            $remain = self::lockRemain('ip', $ip, $now, self::config('IP_LOCK'));
            if ($remain > 0) {
                $result['locked']         = true;
                $result['reason']         = 'ip';
                $result['locked_seconds'] = $remain;
                return $result;
            }
        }

        $result['need_captcha'] = $accountFails >= self::config('CAPTCHA_AFTER')
            || $ipFails >= self::config('CAPTCHA_AFTER');

        return $result;
    }

    /**
     * 记录一次登录失败。
     */
    public static function recordFailure(string $account, string $ip): void
    {
        $now = time();

        self::attemptModel()->add([
            'account'    => $account,
            'ip'         => $ip,
            'success'    => 0,
            'created_at' => $now,
        ]);

        self::cleanup($now);
    }

    /**
     * 记录一次登录成功，并清除该账号此前的失败记录。
     */
    public static function recordSuccess(string $account, string $ip): void
    {
        $now = time();

        self::attemptModel()->where([
            'account' => $account,
            'success' => 0,
        ])->delete();

        self::attemptModel()->add([
            'account'    => $account,
            'ip'         => $ip,
            'success'    => 1,
            'created_at' => $now,
        ]);

        self::cleanup($now);
    }

    /**
     * 校验验证码（与后台登录页 PublicController::verify 使用同一套 Think\Verify）。
     */
    public static function verifyCaptcha(string $code): bool
    {
        if ($code === '') {
            return false;
        }

        $verify = new \Think\Verify();
        return (bool) $verify->check($code);
    }

    /**
     * 取客户端 IP。
     *
     * 默认只认 REMOTE_ADDR（不信任可伪造的 X-Forwarded-For 等请求头），
     * 站点在可信反向代理后面时可设 LOGIN_GUARD_TRUST_PROXY=1 改用框架的 get_client_ip()。
     */
    public static function clientIp(): string
    {
        if (self::config('TRUST_PROXY') === 1 && function_exists('get_client_ip')) {
            $ip = (string) get_client_ip();
            if (filter_var($ip, FILTER_VALIDATE_IP)) {
                return $ip;
            }
        }

        $ip = isset($_SERVER['REMOTE_ADDR']) ? (string) $_SERVER['REMOTE_ADDR'] : '';
        return filter_var($ip, FILTER_VALIDATE_IP) ? $ip : '0.0.0.0';
    }

    /**
     * 读取整数配置（默认值 -> .env 覆盖）。
     */
    public static function config(string $key): int
    {
        $default = self::DEFAULTS[$key] ?? 0;
        $value   = self::getEnv('LOGIN_GUARD_' . $key);

        if ($value === null || $value === '' || !is_numeric($value)) {
            return $default;
        }

        return max(0, (int) $value);
    }

    /**
     * 按字段统计窗口期内的失败次数。
     */
    private static function countFails(string $field, string $value, int $since): int
    {
        $map = [
            $field       => $value,
            'success'    => 0,
            'created_at' => ['egt', $since],
        ];

        return (int) self::attemptModel()->where($map)->count();
    }

    /**
     * 从最后一次失败时间起算，还剩多少秒解锁（<=0 表示已解锁）。
     */
    private static function lockRemain(string $field, string $value, int $now, int $lockSeconds): int
    {
        $map = [
            $field       => $value,
            'success'    => 0,
            'created_at' => ['egt', $now - self::config('WINDOW')],
        ];

        $last = self::attemptModel()->where($map)->max('created_at');
        if (!$last) {
            return 0;
        }

        return ($lockSeconds - ($now - (int) $last));
    }

    /**
     * 清理过期记录（保留最近 max(24h, 2 个窗口) 的数据）。
     */
    private static function cleanup(int $now): void
    {
        $keep  = max(86400, self::config('WINDOW') * 2);
        $model = self::attemptModel();

        $model->where(['created_at' => ['elt', $now - $keep]])->delete();
    }

    /**
     * @return \Think\Model
     */
    private static function attemptModel()
    {
        return M('LoginGuardAttempt');
    }

    /**
     * 拒绝本次登录请求，输出与 qscmf 后台登录页 AJAX 约定一致的 JSON。
     */
    private static function deny(string $message, bool $verifyShow): void
    {
        $json = json_encode([
            'info'        => $message,
            'status'      => 0,
            'url'         => '',
            'verify_show' => $verifyShow,
        ], JSON_UNESCAPED_UNICODE);

        if (!headers_sent()) {
            header('Content-Type: application/json; charset=utf-8');
        }

        if (function_exists('qs_exit')) {
            qs_exit($json);
        } else {
            exit($json);
        }
    }

    /**
     * 读取 .env / 环境变量（不依赖 Laravel env() 是否加载）。
     *
     * @return string|null
     */
    private static function getEnv(string $name)
    {
        $value = getenv($name);
        if ($value !== false && $value !== '') {
            return $value;
        }

        if (isset($_ENV[$name]) && $_ENV[$name] !== '') {
            return $_ENV[$name];
        }

        if (isset($_SERVER[$name]) && $_SERVER[$name] !== '') {
            return $_SERVER[$name];
        }

        if (function_exists('env')) {
            $value = env($name);
            if ($value !== null && $value !== '') {
                return $value;
            }
        }

        return null;
    }

    private static function logError(\Throwable $e): void
    {
        if (class_exists('\\Think\\Log')) {
            try {
                \Think\Log::record('[LoginGuard] ' . $e->getMessage(), 'ERR');
            } catch (\Throwable $ignore) {
                // 忽略日志记录失败
            }
        }
    }
}

<?php

namespace Quansitech\LoginGuard;

/**
 * action_begin 行为：仅处理后台登录的 POST 请求（Admin/Public/login）。
 *
 * 在每个 Think\Controller 实例化时被触发（Think\Controller::__construct()）。
 * 本行为在登录控制器执行之前完成锁定校验与验证码校验，全部通过后放行，
 * 并在请求结束时按 session('ADMIN_LOGIN') 记账成功/失败。
 */
class LoginGuardBeginBehavior
{
    public function run(&$params)
    {
        if (IS_CLI) {
            return;
        }

        if (strtolower((string) MODULE_NAME) !== 'admin'
            || strtolower((string) CONTROLLER_NAME) !== 'public'
            || strtolower((string) ACTION_NAME) !== 'login'
            || !IS_POST) {
            return;
        }

        LoginGuard::guardRequest();
    }
}

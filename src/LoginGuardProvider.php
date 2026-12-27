<?php

namespace Quansitech\LoginGuard;

use Bootstrap\LaravelProvider;
use Bootstrap\Provider;
use Bootstrap\RegisterContainer;
use Think\Hook;

/**
 * qscmf 扩展入口：由 composer 包自动发现（extra.qscmf.providers）。
 *
 * - register()      每个 HTTP 请求开始时执行：把防暴力破解行为挂到 action_begin 钩子
 * - registerLara()   artisan 启动时执行：把包内 Database 目录登记为 Laravel 迁移路径
 */
class LoginGuardProvider implements Provider, LaravelProvider
{
    public function register()
    {
        Hook::add('action_begin', LoginGuardBeginBehavior::class);
    }

    public function registerLara()
    {
        RegisterContainer::registerMigration(__DIR__ . '/Database');
    }
}

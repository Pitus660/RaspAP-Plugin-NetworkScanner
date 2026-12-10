<?php

declare(strict_types=1);

namespace RaspAP\Plugins {
    interface PluginInterface {
        public function initialize(\RaspAP\UI\Sidebar $sidebar): void;
        public function handlePageAction(string $page): bool;
        public function renderTemplate(string $templateName, array $data = []): string;
    }
}

namespace RaspAP\UI {
    class Sidebar {
        public array $item = [];
        public function addItem(...$arguments): void { $this->item = $arguments; }
    }
}

namespace RaspAP\Tokens {
    class CSRF {
        public static function hiddenField(): string { return '<input name="csrf_token" type="hidden">'; }
        public static function verify(): bool { return false; }
    }
}

namespace RaspAP\Auth {
    class HTTPAuth {
        public function isLogged(): bool { return false; }
    }
}

namespace {
    use RaspAP\Plugins\NetworkScanner\NetworkScanner;
    use RaspAP\UI\Sidebar;

    define('RASPI_AUTH_ENABLED', true);
    define('RASPI_MONITOR_ENABLED', false);
    require dirname(__DIR__) . '/NetworkScanner.php';

    function check(bool $valid, string $message): void
    {
        if (!$valid) {
            throw new \RuntimeException($message);
        }
    }

    $plugin = new NetworkScanner();
    $sidebar = new Sidebar();
    $plugin->initialize($sidebar);
    $route = 'plugin__NetworkScanner';
    check($sidebar->item[2] === $route, 'Wrong route.');
    check(!$plugin->handlePageAction('/other'), 'Handled another plugin route.');

    ob_start();
    $_SERVER['REQUEST_METHOD'] = 'GET';
    check($plugin->handlePageAction('/' . $route), 'Route not handled.');
    $anonymous = ob_get_clean();
    check(str_contains($anonymous, 'sign in'), 'Missing authentication notice.');
    check(!str_contains($anonymous, 'Scan now'), 'Anonymous UI exposed controls.');

    $repository = 'https://github.com/Pitus660/RaspAP-Plugin-NetworkScanner';
    $payload = ['route' => $route, 'repository' => $repository, 'canView' => true,
        'canChange' => true, 'notice' => null, 'error' => null];
    $about = $plugin->renderTemplate('main', $payload + [
        'tab' => 'about', 'installed' => '1.0.0', 'remote' => '1.1.0', 'updaterReady' => true,
    ]);
    check(str_contains($about, '1.0.0') && str_contains($about, '1.1.0'), 'Missing version information.');
    check(str_contains($about, 'csrf_token'), 'Missing CSRF field.');

    $scope = ['id' => str_repeat('a', 64), 'interface' => 'wlan1', 'address' => '192.168.1.1',
        'network' => '192.168.1.0/24', 'label' => 'Wi-Fi hotspot'];
    $scan = $plugin->renderTemplate('main', $payload + [
        'tab' => 'scan',
        'data' => ['scopes' => [$scope], 'device_types' => ['Unknown'], 'manual' => [
            'at' => 100, 'scope' => $scope,
            'devices' => [['name' => '<script>alert(1)</script>', 'ips' => ['192.168.1.2'],
                'mac' => '00:11:22:33:44:55', 'vendor' => '', 'type' => 'Unknown']],
        ]],
    ]);
    check(str_contains($scan, '&lt;script&gt;'), 'Device hostname was not HTML-escaped.');
    check(str_contains($scan, 'wlan1') && str_contains($scan, 'Check 192.168.1.2'), 'Missing interface or port action.');
    $settings = $plugin->renderTemplate('main', $payload + [
        'tab' => 'settings',
        'data' => ['preferences' => ['report_limit' => 30, 'ports' => [22, 8080], 'background' => true],
            'max_reports' => 300, 'max_ports' => 64],
    ]);
    check(str_contains($settings, 'value="30"') && str_contains($settings, 'value="22, 8080"'), 'Missing saved preferences.');
    check(str_contains($settings, 'Check selected TCP ports in the background'), 'Missing background option.');
    check(str_contains($settings, 'Wi-Fi connection scans'), 'Missing connection scan controls.');
    $progress = $plugin->renderTemplate('main', $payload + [
        'tab' => 'scan', 'fragment' => true,
        'data' => ['manual' => ['at' => 100, 'scope' => $scope, 'devices' => [],
            'job' => ['id' => 'test-job', 'state' => 'running', 'done' => 1, 'total' => 3, 'skipped' => 0]]],
    ]);
    check(str_contains($progress, 'data-done="1"') && str_contains($progress, '<progress max="3" value="1"'), 'Missing live progress.');
    check(!str_contains($progress, 'nav-tabs'), 'Status fragment contains the whole Scan page.');
    $reports = $plugin->renderTemplate('main', $payload + [
        'tab' => 'reports',
        'data' => ['reports' => [['at' => 100, 'interface' => 'wlan1', 'network' => '192.168.1.0/24',
            'count' => 1, 'baseline' => true]]],
    ]);
    check(str_contains($reports, 'confirm_clear') && str_contains($reports, 'csrf_token'), 'Missing clear confirmation.');
    echo "PHP smoke checks passed.\n";
}

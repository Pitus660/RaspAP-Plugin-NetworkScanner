<?php

declare(strict_types=1);

namespace RaspAP\Plugins\NetworkScanner;

use RaspAP\Auth\HTTPAuth;
use RaspAP\Plugins\PluginInterface;
use RaspAP\Tokens\CSRF;
use RaspAP\UI\Sidebar;
use RuntimeException;

if (!interface_exists(PluginInterface::class)) {
    http_response_code(404);
    return;
}

final class NetworkScanner implements PluginInterface
{
    private const ROUTE = 'plugin__NetworkScanner';
    private const UPDATE = '/usr/local/libexec/raspap-network-scanner-update';
    private const REPOSITORY = 'https://github.com/Pitus660/RaspAP-Plugin-NetworkScanner';
    private const MANIFEST = 'https://raw.githubusercontent.com/Pitus660/RaspAP-Plugin-NetworkScanner/main/manifest.json';

    public function initialize(Sidebar $sidebar): void
    {
        $sidebar->addItem('Network Scanner', 'fas fa-network-wired', self::ROUTE, 66);
    }

    public function handlePageAction(string $page): bool
    {
        if ($page !== '/' . self::ROUTE) {
            return false;
        }
        $route = self::ROUTE;
        $repository = self::REPOSITORY;
        $auth = RASPI_AUTH_ENABLED ? new HTTPAuth() : null;
        $canView = $auth !== null && $auth->isLogged();
        $canChange = $canView && !RASPI_MONITOR_ENABLED
            && (!method_exists($auth, 'isNonPrivileged') || !$auth->isNonPrivileged());
        $tab = $_GET['tab'] ?? 'scan';
        if (!in_array($tab, ['scan', 'monitoring', 'reports', 'settings', 'about'], true)) {
            $tab = 'scan';
        }
        if ($tab === 'scan' && ($_SERVER['REQUEST_METHOD'] ?? '') === 'GET' && isset($_GET['port_status'])) {
            if ($canView) {
                try {
                    $data = self::worker(['scan-view']);
                    $fragment = true;
                    echo '<template id="network-scanner-job-status">',
                        $this->renderTemplate('main', compact('route', 'canView', 'canChange', 'tab', 'data', 'fragment')),
                        '</template>';
                } catch (RuntimeException) {
                    http_response_code(503);
                }
            }
            return true;
        }
        $data = null;
        $notice = null;
        $error = null;
        $installed = $tab === 'about' ? self::version((string) file_get_contents(__DIR__ . '/manifest.json')) : null;
        $remote = null;
        $updaterReady = is_executable(self::UPDATE);

        try {
            if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
                if (!$canChange || !is_string($_POST['csrf_token'] ?? null) || !CSRF::verify()) {
                    throw new RuntimeException('This action was not authorized.');
                }
                $operation = $_POST['operation'] ?? null;
                if ($tab === 'about' && $operation === 'update') {
                    if (!$updaterReady) {
                        throw new RuntimeException('Run the host installer to enable web updates.');
                    }
                    [$code, $output] = self::execute(['/usr/bin/sudo', '-n', self::UPDATE]);
                    if ($code !== 0) {
                        throw new RuntimeException(trim($output) ?: 'The update could not be completed.');
                    }
                    $notice = trim($output) . ' Reload to use the installed version.';
                } else {
                    $notice = self::worker(self::formArguments($tab, $operation));
                }
            }
        } catch (RuntimeException $exception) {
            $error = $exception->getMessage();
        }

        if ($canView && $tab === 'about') {
            [$code, $manifest] = self::execute([
                '/usr/bin/curl', '--disable', '--proto', '=https', '--fail', '--silent',
                '--max-time', '4', '--max-filesize', '32768', self::MANIFEST,
            ]);
            $remote = $code === 0 ? self::version($manifest) : null;
        } elseif ($canView) {
            try {
                $data = self::worker(['status']);
            } catch (RuntimeException $exception) {
                $error ??= $exception->getMessage();
            }
        }

        echo $this->renderTemplate('main', compact(
            'route', 'repository', 'canView', 'canChange', 'tab', 'data', 'notice', 'error',
            'installed', 'remote', 'updaterReady'
        ));
        return true;
    }

    public function renderTemplate(string $templateName, array $__data = []): string
    {
        if ($templateName !== 'main') {
            return '';
        }
        extract($__data, EXTR_SKIP);
        ob_start();
        require __DIR__ . '/templates/main.php';
        return ob_get_clean();
    }

    private static function formArguments(string $tab, mixed $operation): array
    {
        if ($tab === 'reports' && $operation === 'clear') {
            if (($_POST['confirm_clear'] ?? null) !== '1') {
                throw new RuntimeException('Confirm that you want to delete the saved reports.');
            }
            return ['clear-reports'];
        }
        if ($tab === 'settings' && in_array($operation, ['wifi-enable', 'wifi-disable'], true)) {
            return ['wifi-join', $operation === 'wifi-enable' ? 'enable' : 'disable'];
        }
        if ($tab === 'settings' && in_array($operation, ['wifi-approve', 'wifi-remove'], true)) {
            if ($operation === 'wifi-approve') {
                self::requireAuthorization();
            }
            return ['wifi-join', $operation === 'wifi-approve' ? 'approve' : 'remove',
                self::field('scope', '/\A[a-f0-9]{64}\z/')];
        }
        if ($tab === 'settings' && $operation === 'save') {
            $arguments = ['preferences',
                '--report-limit=' . self::field('report_limit', '/\A[0-9]{1,3}\z/'),
                '--ports=' . self::field('tcp_ports', '/\A[0-9,\s]{1,512}\z/')];
            if (($_POST['background'] ?? null) === '1') {
                $arguments[] = '--background';
            }
            return $arguments;
        }
        if ($tab === 'monitoring' && $operation === 'disable') {
            return ['settings'];
        }
        if ($tab === 'scan' && $operation === 'ports') {
            $scope = self::field('scope', '/\A[a-f0-9]{64}\z/');
            $mac = self::field('mac', '/\A(?:[a-f0-9]{2}:){5}[a-f0-9]{2}\z/');
            $address = self::field('address', '/\A[0-9.]{7,15}\z/');
            if (!filter_var($address, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
                throw new RuntimeException('Invalid IPv4 address.');
            }
            return ['ports', $scope, $mac, $address];
        }
        if ($tab === 'scan' && $operation === 'type') {
            $scope = self::field('scope', '/\A[a-f0-9]{64}\z/');
            $mac = self::field('mac', '/\A(?:[a-f0-9]{2}:){5}[a-f0-9]{2}\z/');
            $type = self::field('type', '/\A[A-Za-z \/]{0,32}\z/');
            return ['type', $scope, $mac, $type];
        }
        if ($tab === 'scan' && $operation === 'scan') {
            self::requireAuthorization();
            return ['scan', self::field('scope', '/\A[a-f0-9]{64}\z/')];
        }
        if ($tab === 'monitoring' && $operation === 'enable') {
            self::requireAuthorization();
            return ['settings', '--enabled', '--scope', self::field('scope', '/\A[a-f0-9]{64}\z/'),
                '--interval', self::field('interval', '/\A[0-9]{1,4}\z/'),
                '--missing', self::field('missing', '/\A[0-9]{1,2}\z/')];
        }
        throw new RuntimeException('Unknown action.');
    }

    private static function requireAuthorization(): void
    {
        if (($_POST['authorized_network'] ?? null) !== '1') {
            throw new RuntimeException('Confirm that you have permission to scan the selected network.');
        }
    }

    private static function field(string $name, string $pattern): string
    {
        $value = $_POST[$name] ?? null;
        if (!is_string($value) || !preg_match($pattern, $value)) {
            throw new RuntimeException('A required field has an invalid value.');
        }
        return $value;
    }

    private static function worker(array $arguments): mixed
    {
        [$code, $output] = self::execute([
            '/usr/bin/python3', '-I', __DIR__ . '/libexec/scanner.py', ...$arguments,
        ]);
        $result = json_decode($output, true);
        if ($code !== 0 || !is_array($result) && !is_string($result)) {
            $detail = is_array($result) ? ($result['error'] ?? null) : null;
            throw new RuntimeException($detail ?? 'The scanner is unavailable. Check the host installation.');
        }
        return $result;
    }

    private static function execute(array $command): array
    {
        if (!function_exists('proc_open')) {
            return [1, 'PHP proc_open is unavailable.'];
        }
        $out = null;
        $process = @proc_open($command, [
            0 => ['file', '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['redirect', 1],
        ], $out);
        if (!is_resource($process)) {
            return [1, 'Could not start the host command.'];
        }
        $output = stream_get_contents($out[1]);
        fclose($out[1]);
        return [proc_close($process), (string) $output];
    }

    private static function version(string $manifest): ?string
    {
        $version = json_decode($manifest, true)['version'] ?? null;
        return is_string($version) && preg_match('/\Av?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\z/', $version)
            ? ltrim($version, 'v') : null;
    }
}

<?php

use RaspAP\Tokens\CSRF;

if (!isset($route, $canView, $canChange, $tab)) {
    http_response_code(404);
    return;
}

$escape = static fn (mixed $value): string => htmlspecialchars((string) $value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
$url = static fn (string $name): string => $route . '?tab=' . $name;
$stamp = static fn (int $at): string => gmdate('Y-m-d H:i', $at) . ' UTC';
$networkLabel = static fn (array $scope): string =>
    $scope['interface'] . ' · ' . (($scope['ssid'] ?? '') ?: $scope['label'])
    . ' · ' . $scope['network'] . ' (local ' . $scope['address'] . ')';
$tabNames = ['scan' => 'Scan', 'monitoring' => 'Monitoring', 'reports' => 'Reports', 'settings' => 'Settings', 'about' => 'About'];
$renderManual = static function (array $data) use ($canChange, $escape, $url, $stamp, $networkLabel): void {
    $scan = $data['manual'];
    $job = $scan['job'] ?? null;
    $pending = $job !== null && in_array($job['state'], ['queued', 'running'], true);
    ?>
        <?php if ($scan !== null): ?>
          <h2 class="h6">Last manual scan</h2>
          <p><?= $escape($networkLabel($scan['scope'])) ?> · <?= $escape($stamp($scan['at'])) ?></p>
          <?php if ($job !== null): ?>
            <div class="alert <?= $job['state'] === 'failed' ? 'alert-warning' : ($pending ? 'alert-info' : 'alert-success') ?>"
                 role="status" id="network-scanner-progress" data-state="<?= $escape($job['state']) ?>"
                 data-done="<?= $escape($job['done']) ?>" data-job="<?= $escape($job['id']) ?>"
                 data-url="<?= $escape($url('scan')) ?>">
              <p class="mb-1">
                <?php if ($pending): ?>Background TCP check in progress.
                <?php elseif ($job['state'] === 'failed'): ?>Background TCP check stopped. <?= $escape($job['message']) ?>
                <?php else: ?>Background TCP check finished.
                <?php endif; ?>
                <?= $escape($job['done']) ?> of <?= $escape($job['total']) ?> addresses processed.
                <?php if ($job['skipped']): ?><?= $escape($job['skipped']) ?> skipped.<?php endif; ?>
              </p>
              <progress max="<?= $escape($job['total']) ?>" value="<?= $escape($job['done']) ?>"
                        class="w-100" aria-label="Addresses processed"></progress>
            </div>
          <?php endif; ?>
          <?php if (!$scan['devices']): ?>
            <p>No devices responded on this network.</p>
          <?php else: ?>
            <div class="table-responsive">
              <table class="table table-sm align-middle">
                <thead><tr><th>Hostname / IP</th><th>MAC address</th><th>Vendor</th><th>Device type</th><th>Open TCP ports</th></tr></thead>
                <tbody>
                  <?php foreach ($scan['devices'] as $device): ?>
                    <?php $override = $data['types'][$scan['scope']['id'] . '/' . $device['mac']] ?? ''; ?>
                    <tr>
                      <td>
                        <?php if ($device['name'] !== ''): ?><strong><?= $escape($device['name']) ?></strong><br><?php endif; ?>
                        <?= $escape($device['ips'] ? implode(', ', $device['ips']) : 'Associated · IPv4 unavailable') ?>
                      </td>
                      <td><code><?= $escape($device['mac']) ?></code></td>
                      <td><?= $escape($device['vendor'] ?: 'Unknown') ?></td>
                      <td>
                        <span data-live-type="<?= $escape($device['mac']) ?>"><?= $escape($device['type']) ?></span>
                        <?php if ($canChange): ?>
                          <details>
                            <summary>Edit type</summary>
                            <form action="<?= $escape($url('scan')) ?>" method="post" class="mt-1">
                              <?= CSRF::hiddenField() ?>
                              <input type="hidden" name="scope" value="<?= $escape($scan['scope']['id']) ?>">
                              <input type="hidden" name="mac" value="<?= $escape($device['mac']) ?>">
                              <select name="type" class="form-select form-select-sm mb-1" aria-label="Device type for <?= $escape($device['mac']) ?>">
                                <option value="">Automatic</option>
                                <?php foreach ($data['device_types'] as $type): ?>
                                  <option<?= $override === $type ? ' selected' : '' ?>><?= $escape($type) ?></option>
                                <?php endforeach; ?>
                              </select>
                              <button type="submit" name="operation" value="type" class="btn btn-sm btn-outline-secondary">Save type</button>
                            </form>
                          </details>
                        <?php endif; ?>
                      </td>
                      <td>
                        <?php foreach ($device['ips'] as $address): ?>
                          <?php
                          $ports = $device['checks'][$address] ?? null;
                          $portError = $device['check_errors'][$address] ?? null;
                          ?>
                          <div class="mb-1" data-live-port="<?= $escape($device['mac'] . '/' . $address) ?>">
                            <?php if ($ports !== null): ?>
                              <?php if ($ports): ?>
                                <?php foreach ($ports as $port): ?>
                                  <span class="badge bg-secondary"><?= $escape($port['port'] . ($port['service'] !== '' ? ' · ' . $port['service'] : '')) ?></span>
                                <?php endforeach; ?>
                              <?php else: ?>
                                <span class="text-muted">No selected TCP ports were open.</span>
                              <?php endif; ?>
                            <?php endif; ?>
                            <?php if ($portError !== null): ?>
                              <p class="small text-warning mb-1"><?= $escape($portError) ?></p>
                            <?php endif; ?>
                            <?php if ($canChange && !$pending): ?>
                              <form action="<?= $escape($url('scan')) ?>" method="post">
                                <?= CSRF::hiddenField() ?>
                                <input type="hidden" name="scope" value="<?= $escape($scan['scope']['id']) ?>">
                                <input type="hidden" name="mac" value="<?= $escape($device['mac']) ?>">
                                <input type="hidden" name="address" value="<?= $escape($address) ?>">
                                <button type="submit" name="operation" value="ports" class="btn btn-sm btn-outline-secondary"><?= $ports === null ? 'Check' : 'Recheck' ?> <?= $escape($address) ?></button>
                              </form>
                            <?php elseif ($ports === null): ?>
                              <span class="text-muted">Unchecked</span>
                            <?php endif; ?>
                          </div>
                        <?php endforeach; ?>
                        <?php if (!$device['ips']): ?>—<?php endif; ?>
                      </td>
                    </tr>
                  <?php endforeach; ?>
                </tbody>
              </table>
            </div>
            <p class="text-muted small mb-0">Ports are checked from this router. Service labels are hints based on port number.</p>
          <?php endif; ?>
        <?php endif; ?>
    <?php
};
if (!empty($fragment)) {
    $renderManual($data);
    return;
}
?>
<section class="card shadow" aria-labelledby="network-scanner-title">
  <div class="card-header page-card-header d-flex flex-wrap justify-content-between align-items-center gap-2">
    <h1 class="h5 mb-0" id="network-scanner-title"><i class="fas fa-network-wired me-2" aria-hidden="true"></i>Network Scanner</h1>
    <?php if ($canView): ?>
      <a class="btn btn-outline-secondary btn-sm" href="<?= $escape($url($tab)) ?>">Refresh</a>
    <?php endif; ?>
  </div>
  <div class="card-body">
    <?php if (!$canView): ?>
      <p class="mb-0">Enable RaspAP authentication and sign in to use Network Scanner.</p>
    <?php else: ?>
      <nav class="nav nav-tabs mb-3" aria-label="Network Scanner">
        <?php foreach ($tabNames as $name => $label): ?>
          <a class="nav-link<?= $tab === $name ? ' active' : '' ?>"<?= $tab === $name ? ' aria-current="page"' : '' ?> href="<?= $escape($url($name)) ?>"><?= $escape($label) ?></a>
        <?php endforeach; ?>
      </nav>
      <?php if ($notice !== null): ?>
        <div class="alert alert-success" role="status"><?= $escape($notice) ?></div>
      <?php endif; ?>
      <?php if ($error !== null): ?>
        <div class="alert alert-danger" role="alert"><?= $escape($error) ?></div>
      <?php endif; ?>

      <?php if ($tab === 'about'): ?>
        <?php $available = $installed !== null && $remote !== null && version_compare($remote, $installed, '>'); ?>
        <dl class="row">
          <dt class="col-sm-4">Installed version</dt>
          <dd class="col-sm-8"><?= $escape($installed ?? 'Unknown') ?></dd>
          <dt class="col-sm-4">Repository version</dt>
          <dd class="col-sm-8"><?= $escape($remote ?? 'Unavailable') ?></dd>
          <dt class="col-sm-4">Source code</dt>
          <dd class="col-sm-8"><a href="<?= $escape($repository) ?>">Pitus660/RaspAP-Plugin-NetworkScanner</a></dd>
        </dl>
        <?php if ($remote === null): ?>
          <p>Could not reach GitHub. Refresh to check again.</p>
        <?php elseif ($available): ?>
          <p>A newer version is available.</p>
        <?php elseif ($installed === $remote): ?>
          <p>You are up to date.</p>
        <?php endif; ?>
        <?php if (!$updaterReady): ?>
          <p>Run the host installer to enable web updates.</p>
        <?php endif; ?>
        <form action="<?= $escape($url('about')) ?>" method="post">
          <?= CSRF::hiddenField() ?>
          <button class="btn btn-primary" type="submit" name="operation" value="update"<?= $available && $canChange && $updaterReady ? '' : ' disabled' ?>>Update plugin</button>
        </form>

      <?php elseif ($data !== null && $tab === 'scan'): ?>
        <?php
        $scan = $data['manual'];
        $job = $scan['job'] ?? null;
        $pending = $job !== null && in_array($job['state'], ['queued', 'running'], true);
        ?>
        <?php if (!$data['scopes']): ?>
          <p>No active network interface with a private IPv4 address was found.</p>
        <?php else: ?>
          <form action="<?= $escape($url('scan')) ?>" method="post" class="mb-4">
            <?= CSRF::hiddenField() ?>
            <fieldset<?= $canChange ? '' : ' disabled' ?>>
              <label class="form-label" for="ns-scan-interface">Network interface</label>
              <select class="form-select mb-2" id="ns-scan-interface" name="scope" required>
                <option value="">Select an interface</option>
                <?php foreach ($data['scopes'] as $scope): ?>
                  <option value="<?= $escape($scope['id']) ?>"<?= ($scan['scope']['id'] ?? null) === $scope['id'] ? ' selected' : '' ?>><?= $escape($networkLabel($scope)) ?></option>
                <?php endforeach; ?>
              </select>
              <div class="form-check mb-3">
                <input class="form-check-input" type="checkbox" id="ns-scan-authorized" name="authorized_network" value="1" required>
                <label class="form-check-label" for="ns-scan-authorized">I manage this network or have permission to scan it.</label>
              </div>
              <button class="btn btn-primary" type="submit" name="operation" value="scan">Scan now</button>
            </fieldset>
          </form>
        <?php endif; ?>
        <?php
        $join = $data['wifi_join'] ?? null;
        $canApprove = false;
        foreach ($data['scopes'] as $scope) {
            if (!empty($scope['wifi_uplink']) && !isset($join['approved'][$scope['id']])) {
                $canApprove = true;
                break;
            }
        }
        ?>
        <?php if (!empty($join['enabled']) && $canApprove): ?>
          <p>Connected to a Wi-Fi uplink awaiting approval for connection scans.
            <a href="<?= $escape($url('settings')) ?>">Review in Settings</a>.
          </p>
        <?php endif; ?>
        <?php foreach ($data['reports'] ?? [] as $report): ?>
          <?php if (($report['kind'] ?? '') !== 'wifi_join') continue; ?>
          <p>Last Wi-Fi connection scan on <strong><?= $escape($report['ssid'] ?: $report['bssid']) ?></strong>
            found <?= $escape($report['count']) ?> devices at <?= $escape($stamp($report['at'])) ?>.
            <a href="<?= $escape($url('reports')) ?>">View report</a>.
          </p>
          <?php break; ?>
        <?php endforeach; ?>
        <?php $renderManual($data); ?>
        <?php if ($pending): ?>
          <script>
            (() => {
              const progressId = 'network-scanner-progress';
              const selector = '[data-live-type], [data-live-port]';
              const initial = document.getElementById(progressId);
              const url = initial.dataset.url;
              const jobId = initial.dataset.job;
              let failures = 0;

              async function poll() {
                const shown = document.getElementById(progressId);
                try {
                  const response = await fetch(url + '&port_status=1', {cache: 'no-store'});
                  if (!response.ok) throw new Error('Status unavailable');
                  const page = new DOMParser().parseFromString(await response.text(), 'text/html');
                  const result = page.getElementById('network-scanner-job-status');
                  if (!result) throw new Error('Status unavailable');
                  const current = result.content.getElementById(progressId);
                  if (!current || current.dataset.job !== jobId) {
                    shown.querySelector('p').textContent = 'Another scan replaced these results. Refresh to view it.';
                    return;
                  }
                  if (failures || current.dataset.done !== shown.dataset.done || current.dataset.state !== shown.dataset.state) {
                    const updates = new Map([...result.content.querySelectorAll(selector)].map(
                      row => [row.dataset.liveType ?? row.dataset.livePort, row]
                    ));
                    document.querySelectorAll(selector).forEach(row => {
                      const update = updates.get(row.dataset.liveType ?? row.dataset.livePort);
                      if (update) row.replaceWith(update);
                    });
                    shown.replaceWith(current);
                  }
                  failures = 0;
                  if (!['queued', 'running'].includes(current.dataset.state)) return;
                } catch {
                  if (++failures === 3) {
                    const warning = document.createElement('p');
                    warning.className = 'mb-0';
                    warning.textContent = 'Live updates are temporarily unavailable. Retrying…';
                    shown.append(warning);
                  }
                }
                window.setTimeout(poll, 1000);
              }
              window.setTimeout(poll, 1000);
            })();
          </script>
        <?php endif; ?>

      <?php elseif ($data !== null && $tab === 'monitoring'): ?>
        <?php
        $settings = $data['settings'];
        $status = $data['status'];
        $watchable = array_filter($data['scopes'], static fn (array $scope): bool => $scope['monitorable']);
        $availableIds = array_column($watchable, 'id');
        $absent = $settings['enabled'] && !in_array($settings['scope'], $availableIds, true);
        ?>
        <p><strong><?= $absent ? 'Paused' : ($settings['enabled'] ? 'Enabled' : 'Disabled') ?></strong>
          <?php if ($status !== null): ?>
            · <?= $escape($status['message']) ?> <?= $escape($stamp($status['at'])) ?>
          <?php endif; ?>
        </p>
        <?php if ($settings['enabled'] && isset($settings['interface'], $settings['network'])): ?>
          <p>Selected network: <strong><?= $escape($settings['interface'] . ' · ' . $settings['network']) ?></strong></p>
        <?php endif; ?>
        <p>Monitoring uses cron and pauses if the selected network changes. A device is marked missing after the configured number of successful checks without a response.</p>
        <?php if ($canChange && $settings['enabled']): ?>
          <form action="<?= $escape($url('monitoring')) ?>" method="post" class="mb-3">
            <?= CSRF::hiddenField() ?>
            <button type="submit" name="operation" value="disable" class="btn btn-outline-secondary">Disable monitoring</button>
          </form>
        <?php endif; ?>
        <?php if (!$watchable): ?>
          <p>No eligible interface is available. Monitoring needs a hotspot, an associated Wi‑Fi uplink, or an Ethernet network with a known gateway MAC.</p>
        <?php else: ?>
          <form action="<?= $escape($url('monitoring')) ?>" method="post">
            <?= CSRF::hiddenField() ?>
            <fieldset<?= $canChange ? '' : ' disabled' ?>>
              <label class="form-label" for="ns-monitor-interface">Network interface</label>
              <select class="form-select mb-3" id="ns-monitor-interface" name="scope" required>
                <option value="">Select an interface</option>
                <?php foreach ($watchable as $scope): ?>
                  <option value="<?= $escape($scope['id']) ?>"<?= $settings['scope'] === $scope['id'] ? ' selected' : '' ?>><?= $escape($networkLabel($scope)) ?></option>
                <?php endforeach; ?>
              </select>
              <div class="row g-3 mb-3">
                <div class="col-sm-6">
                  <label class="form-label" for="ns-monitor-interval">Scan interval (minutes)</label>
                  <input class="form-control" id="ns-monitor-interval" name="interval" type="number" min="1" max="1440" value="<?= $escape($settings['interval']) ?>" required>
                </div>
                <div class="col-sm-6">
                  <label class="form-label" for="ns-monitor-missing">Missed scans before reporting a device</label>
                  <input class="form-control" id="ns-monitor-missing" name="missing" type="number" min="1" max="10" value="<?= $escape($settings['missing_after']) ?>" required>
                </div>
              </div>
              <div class="form-check mb-3">
                <input class="form-check-input" type="checkbox" id="ns-monitor-authorized" name="authorized_network" value="1" required>
                <label class="form-check-label" for="ns-monitor-authorized">I have permission to monitor this network.</label>
              </div>
              <button type="submit" name="operation" value="enable" class="btn btn-primary"><?= $settings['enabled'] ? 'Save monitoring settings' : 'Enable monitoring' ?></button>
            </fieldset>
          </form>
        <?php endif; ?>

        <?php $known = $data['monitor']['known'] ?? []; ?>
        <?php if ($known): ?>
          <details class="mt-4">
            <summary>Observed devices (<?= count($known) ?>)</summary>
            <div class="table-responsive mt-2">
              <table class="table table-sm">
                <thead><tr><th>Device</th><th>Last seen</th><th>Presence</th></tr></thead>
                <tbody>
                  <?php foreach ($known as $entry): ?>
                    <?php
                    $device = $entry['device'];
                    $presence = $entry['misses'] === 0 ? 'Seen'
                        : ($entry['misses'] >= $settings['missing_after'] ? 'Missing' : 'Awaiting recheck');
                    ?>
                    <tr>
                      <td><?= $escape($device['name'] ?: $device['type']) ?> · <code><?= $escape($device['mac']) ?></code>
                        <?php if ($device['ips']): ?> · <?= $escape(implode(', ', $device['ips'])) ?><?php endif; ?>
                      </td>
                      <td><?= $escape($stamp($entry['last_seen'])) ?></td>
                      <td><?= $escape($presence) ?></td>
                    </tr>
                  <?php endforeach; ?>
                </tbody>
              </table>
            </div>
          </details>
        <?php endif; ?>

      <?php elseif ($data !== null && $tab === 'settings'): ?>
        <?php $preferences = $data['preferences']; ?>
        <form action="<?= $escape($url('settings')) ?>" method="post">
          <?= CSRF::hiddenField() ?>
          <fieldset<?= $canChange ? '' : ' disabled' ?>>
            <div class="mb-3">
              <label class="form-label" for="ns-report-limit">Reports to keep</label>
              <input class="form-control" id="ns-report-limit" name="report_limit" type="number" min="1"
                     max="<?= $escape($data['max_reports']) ?>" value="<?= $escape($preferences['report_limit']) ?>" required>
              <div class="form-text">The oldest reports are deleted when the limit is reached or lowered.</div>
            </div>
            <div class="mb-3">
              <label class="form-label" for="ns-tcp-ports">TCP ports to check</label>
              <input class="form-control" id="ns-tcp-ports" name="tcp_ports" maxlength="512"
                     value="<?= $escape(implode(', ', $preferences['ports'])) ?>" required>
              <div class="form-text">Enter up to <?= $escape($data['max_ports']) ?> port numbers separated by commas or spaces.</div>
            </div>
            <div class="form-check mb-3">
              <input class="form-check-input" id="ns-background" name="background" type="checkbox" value="1"
                     <?= $preferences['background'] ? 'checked' : '' ?>>
              <label class="form-check-label" for="ns-background">Check selected TCP ports in the background</label>
              <div class="form-text">After a manual scan, check the selected ports on each detected IPv4 address.</div>
            </div>
            <button type="submit" name="operation" value="save" class="btn btn-primary">Save settings</button>
          </fieldset>
        </form>

        <?php
        $join = $data['wifi_join'] ?? ['enabled' => false, 'approved' => [], 'error' => null];
        $newUplinks = array_filter($data['scopes'] ?? [], static fn (array $scope): bool =>
            !empty($scope['wifi_uplink']) && !isset($join['approved'][$scope['id']]));
        ?>
        <section class="mt-4" aria-labelledby="ns-wifi-join">
          <h2 class="h6" id="ns-wifi-join">Wi-Fi connection scans</h2>
          <p>Discover devices when the router connects to an approved Wi-Fi uplink. Results appear in Reports.</p>
          <?php if ($join['error'] !== null && $join['enabled']): ?>
            <p class="alert alert-warning">Wi-Fi connection scan failed. <?= $escape($join['error']) ?></p>
          <?php endif; ?>
          <?php if ($canChange): ?>
            <form action="<?= $escape($url('settings')) ?>" method="post" class="mb-3">
              <?= CSRF::hiddenField() ?>
              <button type="submit" class="btn btn-outline-secondary" name="operation"
                      value="<?= $join['enabled'] ? 'wifi-disable' : 'wifi-enable' ?>">
                <?= $join['enabled'] ? 'Disable Wi-Fi connection scans' : 'Enable Wi-Fi connection scans' ?>
              </button>
            </form>
            <?php if ($newUplinks): ?>
              <form action="<?= $escape($url('settings')) ?>" method="post" class="mb-3">
                <?= CSRF::hiddenField() ?>
                <label class="form-label" for="ns-wifi-approve">Connected Wi-Fi uplink to approve</label>
                <select class="form-select mb-2" id="ns-wifi-approve" name="scope" required>
                  <option value="">Select a Wi-Fi uplink</option>
                  <?php foreach ($newUplinks as $scope): ?>
                    <option value="<?= $escape($scope['id']) ?>"><?= $escape($networkLabel($scope) . ' · ' . $scope['bssid']) ?></option>
                  <?php endforeach; ?>
                </select>
                <div class="form-check mb-2">
                  <input class="form-check-input" id="ns-wifi-permission" type="checkbox" name="authorized_network" value="1" required>
                  <label class="form-check-label" for="ns-wifi-permission">I have permission to scan this Wi-Fi network when connected.</label>
                </div>
                <button type="submit" class="btn btn-primary" name="operation" value="wifi-approve">Approve Wi-Fi</button>
              </form>
            <?php endif; ?>
          <?php endif; ?>
          <?php if ($join['approved']): ?>
            <h3 class="h6">Approved Wi-Fi networks</h3>
            <ul class="list-unstyled mb-0">
              <?php foreach ($join['approved'] as $id => $approved): ?>
                <li class="d-flex flex-wrap gap-2 align-items-center mb-2">
                  <span><?= $escape(($approved['ssid'] ?: 'Hidden SSID') . ' · ' . $approved['bssid']
                      . ' · ' . $approved['interface'] . ' · ' . $approved['network']) ?></span>
                  <?php if ($canChange): ?>
                    <form action="<?= $escape($url('settings')) ?>" method="post">
                      <?= CSRF::hiddenField() ?>
                      <input type="hidden" name="scope" value="<?= $escape($id) ?>">
                      <button type="submit" class="btn btn-sm btn-outline-secondary" name="operation" value="wifi-remove">Remove</button>
                    </form>
                  <?php endif; ?>
                </li>
              <?php endforeach; ?>
            </ul>
          <?php elseif (!$newUplinks): ?>
            <p class="mb-0">Connect to a Wi-Fi uplink to approve it here.</p>
          <?php endif; ?>
        </section>

      <?php elseif ($data !== null && $tab === 'reports'): ?>
        <?php if ($data['reports'] && $canChange): ?>
          <details class="mb-3">
            <summary>Clear reports</summary>
            <form action="<?= $escape($url('reports')) ?>" method="post" class="mt-2">
              <?= CSRF::hiddenField() ?>
              <div class="form-check mb-2">
                <input class="form-check-input" id="ns-confirm-clear" name="confirm_clear" type="checkbox" value="1" required>
                <label class="form-check-label" for="ns-confirm-clear">Permanently delete all saved reports.</label>
              </div>
              <button type="submit" name="operation" value="clear" class="btn btn-outline-danger">Clear reports</button>
            </form>
          </details>
        <?php endif; ?>
        <?php if (!$data['reports']): ?>
          <p>Reports will appear after the first successful monitoring or Wi-Fi connection scan.</p>
        <?php else: ?>
          <div class="table-responsive">
            <table class="table table-sm align-top">
              <thead><tr><th>Scan time</th><th>Interface / network</th><th>Seen</th><th>Scan results</th></tr></thead>
              <tbody>
                <?php foreach ($data['reports'] as $report): ?>
                  <tr>
                    <td><?= $escape($stamp($report['at'])) ?></td>
                    <td><?= $escape($report['interface'] . ' · ' . $report['network']) ?></td>
                    <td><?= $escape($report['count']) ?></td>
                    <td>
                      <?php if (($report['kind'] ?? '') === 'wifi_join'): ?>
                        <details>
                          <summary>Wi-Fi connection scan · <?= $escape($report['ssid'] ?: $report['bssid']) ?></summary>
                          <?php if (!$report['devices']): ?>
                            <p class="mb-0">No devices detected.</p>
                          <?php else: ?>
                            <ul class="mb-0">
                              <?php foreach ($report['devices'] as $device): ?>
                                <li>
                                  <?= $escape($device['name'] ?: $device['type']) ?> · <code><?= $escape($device['mac']) ?></code>
                                  <?php if ($device['ips']): ?> · <?= $escape(implode(', ', $device['ips'])) ?><?php endif; ?>
                                </li>
                              <?php endforeach; ?>
                            </ul>
                          <?php endif; ?>
                        </details>
                      <?php elseif ($report['baseline']): ?>
                        Baseline recorded
                      <?php elseif (!$report['new'] && !$report['returned'] && !$report['missing']): ?>
                        No changes
                      <?php else: ?>
                        <details>
                          <summary><?= count($report['new']) ?> new · <?= count($report['returned']) ?> returned · <?= count($report['missing']) ?> missing</summary>
                          <?php foreach (['new' => 'New', 'returned' => 'Returned', 'missing' => 'Missing'] as $key => $label): ?>
                            <?php if (!$report[$key]): continue; endif; ?>
                            <strong><?= $escape($label) ?></strong>
                            <ul class="mb-2">
                              <?php foreach ($report[$key] as $device): ?>
                                <li>
                                  <?= $escape($device['name'] ?: $device['type']) ?> · <code><?= $escape($device['mac']) ?></code>
                                  <?php if ($device['ips']): ?> · <?= $escape(implode(', ', $device['ips'])) ?><?php endif; ?>
                                </li>
                              <?php endforeach; ?>
                            </ul>
                          <?php endforeach; ?>
                        </details>
                      <?php endif; ?>
                    </td>
                  </tr>
                <?php endforeach; ?>
              </tbody>
            </table>
          </div>
        <?php endif; ?>
      <?php endif; ?>
    <?php endif; ?>
  </div>
</section>

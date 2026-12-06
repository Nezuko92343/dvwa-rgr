<?php

if (isset($_POST['Submit'])) {
    $target = trim((string)($_REQUEST['ip'] ?? ''));

    $ip = filter_var($target, FILTER_VALIDATE_IP);

    if ($ip === false) {
        $html .= '<pre>Відхилено: «' . htmlspecialchars($target, ENT_QUOTES, 'UTF-8')
               . '» не є коректною IP-адресою.</pre>';
    } else {
        $count = match (PHP_OS_FAMILY) {
            'Windows' => '-n 4',
            default   => '-c 4',
        };

        $command = sprintf('ping %s %s', $count, escapeshellarg($ip));
        $result  = shell_exec($command);

        $html .= '<pre>' . htmlspecialchars((string)$result, ENT_QUOTES, 'UTF-8') . '</pre>';
    }
}
?>
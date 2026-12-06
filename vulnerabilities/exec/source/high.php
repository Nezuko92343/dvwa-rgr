<?php
if (!isset($_POST['Submit'])) {
    return; 
}

$address = trim((string)($_REQUEST['ip'] ?? ''));

if (!filter_var($address, FILTER_VALIDATE_IP)) {
    $html .= '<pre>Невірна IP-адреса — запит не виконано.</pre>';
    return;
}

$packets = (PHP_OS_FAMILY === 'Windows') ? '-n 4' : '-c 4';

$pingCmd = 'ping ' . $packets . ' ' . escapeshellarg($address);
$pingOut = shell_exec($pingCmd);

$html .= '<pre>' . htmlspecialchars((string)$pingOut, ENT_QUOTES, 'UTF-8') . '</pre>';
?>
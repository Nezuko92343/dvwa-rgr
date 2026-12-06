<?php

$escapeHtml = static fn (string $s): string =>
    htmlspecialchars($s, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');

$name = isset($_GET['name']) ? trim((string) $_GET['name']) : '';

if ($name !== '') {
    $html .= sprintf('<pre>Hello %s</pre>', $escapeHtml($name));
}
?>
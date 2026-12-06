<?php

$name = $_GET['name'] ?? null;

if ($name === null || $name === '') {
    return; 
}

$display = htmlspecialchars((string) $name, ENT_QUOTES, 'UTF-8');

$html .= "<pre>Hello {$display}</pre>";
?>
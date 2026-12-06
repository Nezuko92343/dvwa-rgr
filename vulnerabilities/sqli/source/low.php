<?php

if (isset($_REQUEST['Submit'])) {
    $raw = (string)($_REQUEST['id'] ?? '');

    if ($raw === '' || !ctype_digit($raw)) {
        $html .= '<pre>User ID must be a positive integer.</pre>';
    } else {
        $id  = (int)$raw;
        $row = null;

        if ($_DVWA['SQLI_DB'] === MYSQL) {
            $stmt = mysqli_prepare($GLOBALS['___mysqli_ston'],
                'SELECT first_name, last_name FROM users WHERE user_id = ? LIMIT 1');
            mysqli_stmt_bind_param($stmt, 'i', $id);
            mysqli_stmt_execute($stmt);
            $row = mysqli_fetch_assoc(mysqli_stmt_get_result($stmt));
            mysqli_stmt_close($stmt);
        } else { 
            global $sqlite_db_connection;
            $stmt = $sqlite_db_connection->prepare(
                'SELECT first_name, last_name FROM users WHERE user_id = :id LIMIT 1');
            $stmt->bindValue(':id', $id, SQLITE3_INTEGER);
            $row = $stmt->execute()->fetchArray(SQLITE3_ASSOC);
        }

       
        if ($row) {
            $e = fn($v) => htmlspecialchars((string)$v, ENT_QUOTES, 'UTF-8');
            $html .= '<pre>ID: ' . $e($id)
                   . '<br />First name: ' . $e($row['first_name'])
                   . '<br />Surname: '    . $e($row['last_name']) . '</pre>';
        }
    }
}
?>
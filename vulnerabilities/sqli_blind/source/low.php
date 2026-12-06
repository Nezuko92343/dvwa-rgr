<?php

if (isset($_GET['Submit'])) {
    $id = $_GET['id'] ?? '';
    $userExists = false;

    if (ctype_digit((string)$id)) {
        $stmt = mysqli_prepare(
            $GLOBALS['___mysqli_ston'],
            'SELECT first_name FROM users WHERE user_id = ? LIMIT 1'
        );
        mysqli_stmt_bind_param($stmt, 'i', $id);
        mysqli_stmt_execute($stmt);
        mysqli_stmt_store_result($stmt);
        $userExists = (mysqli_stmt_num_rows($stmt) === 1);
        mysqli_stmt_close($stmt);
    }

    if ($userExists) {
        $html .= '<pre>User ID exists in the database.</pre>';
    } else {
        $html .= '<pre>User ID is MISSING from the database.</pre>';
    }
}
?>
<?php
if (isset($_POST['Submit'])) {
    $userId = $_POST['id'] ?? '';
    $found  = false;
    if (ctype_digit((string)$userId)) {
        $db   = $GLOBALS['___mysqli_ston'];
        $stmt = mysqli_prepare($db, 'SELECT user_id FROM users WHERE user_id = ? LIMIT 1');
        mysqli_stmt_bind_param($stmt, 'i', $userId);
        mysqli_stmt_execute($stmt);
        mysqli_stmt_store_result($stmt);
        $found = (mysqli_stmt_num_rows($stmt) > 0);
        mysqli_stmt_close($stmt);
    }
    if ($found) {
        $html .= '<pre>User ID exists in the database.</pre>';
    } else {
        $html .= '<pre>User ID is MISSING from the database.</pre>';
    }
}
?>
<?php
if (isset($_POST['Submit'])) {
    $userId = $_POST['id'] ?? '';
    if (!ctype_digit((string)$userId)) {
        $html .= '<pre>User ID must be a positive integer.</pre>';
    } else {
        $db   = $GLOBALS['___mysqli_ston'];
        $stmt = mysqli_prepare($db, 'SELECT first_name, last_name FROM users WHERE user_id = ? LIMIT 1');
        mysqli_stmt_bind_param($stmt, 'i', $userId);
        mysqli_stmt_execute($stmt);
        $result = mysqli_stmt_get_result($stmt);
        if ($row = mysqli_fetch_assoc($result)) {
            $first = htmlspecialchars($row['first_name'], ENT_QUOTES, 'UTF-8');
            $last  = htmlspecialchars($row['last_name'], ENT_QUOTES, 'UTF-8');
            $html .= "<pre>ID: " . htmlspecialchars((string)$userId, ENT_QUOTES, 'UTF-8')
                   . "<br />First name: {$first}<br />Surname: {$last}</pre>";
        }
        mysqli_stmt_close($stmt);
    }
}
$countResult    = mysqli_query($GLOBALS['___mysqli_ston'], 'SELECT COUNT(*) FROM users');
$number_of_rows = $countResult ? mysqli_fetch_row($countResult)[0] : 0;
?>
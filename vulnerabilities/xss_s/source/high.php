<?php

if (isset($_POST['btnSign'])) {
    $fields = [
        'name'    => $_POST['txtName']    ?? '',
        'comment' => $_POST['mtxMessage'] ?? '',
    ];
    foreach ($fields as $key => $value) {
        $fields[$key] = htmlspecialchars(trim((string) $value), ENT_QUOTES, 'UTF-8');
    }


    $connection = $GLOBALS['___mysqli_ston'];
    $query      = 'INSERT INTO guestbook (comment, name) VALUES (?, ?)';
    $statement  = mysqli_prepare($connection, $query);
    mysqli_stmt_bind_param($statement, 'ss', $fields['comment'], $fields['name']);
    mysqli_stmt_execute($statement);
    mysqli_stmt_close($statement);
}
?>
<?php


if (isset($_POST['btnSign'])) {
    $author  = htmlspecialchars(trim((string)($_POST['txtName']    ?? '')), ENT_QUOTES, 'UTF-8');
    $comment = htmlspecialchars(trim((string)($_POST['mtxMessage'] ?? '')), ENT_QUOTES, 'UTF-8');

    if ($_DVWA['SQLI_DB'] === MYSQL) {
        $insert = mysqli_prepare($GLOBALS['___mysqli_ston'],
            'INSERT INTO guestbook (comment, name) VALUES (?, ?)');
        mysqli_stmt_bind_param($insert, 'ss', $comment, $author);
        $saved = mysqli_stmt_execute($insert);
        mysqli_stmt_close($insert);
    } else {
        global $sqlite_db_connection;
        $insert = $sqlite_db_connection->prepare(
            'INSERT INTO guestbook (comment, name) VALUES (:comment, :author)');
        $insert->bindValue(':comment', $comment, SQLITE3_TEXT);
        $insert->bindValue(':author', $author, SQLITE3_TEXT);
        $saved = (bool) $insert->execute();
    }

    if (empty($saved)) {
        $html .= '<pre>Не вдалося зберегти запис</pre>';
    }
}
?>
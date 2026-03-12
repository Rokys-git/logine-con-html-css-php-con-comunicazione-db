<?php
// login.php - Handle login requests
require_once 'config.php';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    // Sanitizzazione input
    $email = trim(filter_input(INPUT_POST, 'email', FILTER_SANITIZE_EMAIL));
    $password_plain = trim($_POST['password'] ?? '');

    // Validazioni base
    if (!$email || !$password_plain) {
        echo json_encode(['success' => false, 'message' => 'Email e password sono obbligatori']);
        exit;
    }

    if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
        echo json_encode(['success' => false, 'message' => 'Email non valida']);
        exit;
    }

    // Connect to database
    $conn = new mysqli(DB_HOST, DB_USER, DB_PASS, DB_NAME);
    if ($conn->connect_error) {
        die(json_encode(['success' => false, 'message' => 'Impossibile connettersi al database']));
    }

    // Prepared statement per evitare SQL injection
    $stmt = $conn->prepare("SELECT id, name, password FROM users WHERE email = ?");
    $stmt->bind_param("s", $email);
    $stmt->execute();
    $result = $stmt->get_result();

    if ($result->num_rows === 1) {
        $user = $result->fetch_assoc();

        if (password_verify($password_plain, $user['password'])) {
            session_start();
            session_regenerate_id(true);
            $_SESSION['user_id'] = $user['id'];
            $_SESSION['user_name'] = $user['name'];
            echo json_encode(['success' => true, 'message' => 'Login effettuato']);
        } else {
            echo json_encode(['success' => false, 'message' => 'Email o password errati']);
        }
    } else {
        echo json_encode(['success' => false, 'message' => 'Email o password errati']);
    }

    $stmt->close();
    $conn->close();
}
?>
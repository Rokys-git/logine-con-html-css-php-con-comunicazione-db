<?php
// register.php - Handle registration requests
require_once 'config.php';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    // Sanitizzazione input
    $name = trim(filter_input(INPUT_POST, 'name', FILTER_SANITIZE_STRING));
    $email = trim(filter_input(INPUT_POST, 'email', FILTER_SANITIZE_EMAIL));
    $password_plain = trim($_POST['password'] ?? '');

    // Validazioni base
    if (!$name || !$email || !$password_plain) {
        echo json_encode(['success' => false, 'message' => 'Tutti i campi sono obbligatori']);
        exit;
    }

    if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
        echo json_encode(['success' => false, 'message' => 'Email non valida']);
        exit;
    }

    if (strlen($password_plain) < 8) {
        echo json_encode(['success' => false, 'message' => 'La password deve avere almeno 8 caratteri']);
        exit;
    }

    // Evita XSS sulle risposte text in output
    $name = htmlspecialchars($name, ENT_QUOTES, 'UTF-8');

    $password = password_hash($password_plain, PASSWORD_DEFAULT);

    // Connect to database
    $conn = new mysqli(DB_HOST, DB_USER, DB_PASS, DB_NAME);
    if ($conn->connect_error) {
        die(json_encode(['success' => false, 'message' => 'Impossibile connettersi al database']));
    }

    // Check if user already exists
    $stmt = $conn->prepare("SELECT id FROM users WHERE email = ?");
    $stmt->bind_param("s", $email);
    $stmt->execute();
    $result = $stmt->get_result();

    if ($result->num_rows > 0) {
        echo json_encode(['success' => false, 'message' => 'User already exists']);
    } else {
        // Insert new user
        $stmt = $conn->prepare("INSERT INTO users (name, email, password) VALUES (?, ?, ?)");
        $stmt->bind_param("sss", $name, $email, $password);
        if ($stmt->execute()) {
            echo json_encode(['success' => true, 'message' => 'Registration successful']);
        } else {
            echo json_encode(['success' => false, 'message' => 'Registration failed']);
        }
    }

    $stmt->close();
    $conn->close();
}
?>
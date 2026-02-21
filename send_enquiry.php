<?php
/**
 * Security Owner — Secure Enquiry Mailer
 * Sends contact form submissions to info@securityowner.com
 *
 * Security features:
 * - CSRF token validation
 * - Honeypot spam trap
 * - Input sanitization & validation
 * - Rate limiting via session
 * - SPF/DKIM-compatible headers
 * - No HTML injection possible
 */

session_start();

// ──────────────────────────────
// CSRF Token Generation (first load)
// ──────────────────────────────
if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

// ──────────────────────────────
// Only accept POST
// ──────────────────────────────
if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    header('Location: contact.html');
    exit;
}

// ──────────────────────────────
// CSRF Validation
// ──────────────────────────────
if (
    empty($_POST['csrf_token']) ||
    !hash_equals($_SESSION['csrf_token'], $_POST['csrf_token'])
) {
    http_response_code(403);
    header('Location: contact.html?status=error');
    exit;
}

// Regenerate CSRF token after use
$_SESSION['csrf_token'] = bin2hex(random_bytes(32));

// ──────────────────────────────
// Honeypot check (bot trap)
// ──────────────────────────────
if (!empty($_POST['website'])) {
    // Silently redirect — looks like success to bots
    header('Location: contact.html?status=success');
    exit;
}

// ──────────────────────────────
// Rate Limiting (max 3 submissions per hour per session)
// ──────────────────────────────
$now = time();
if (!isset($_SESSION['submit_times'])) {
    $_SESSION['submit_times'] = [];
}
// Remove entries older than 1 hour
$_SESSION['submit_times'] = array_filter(
    $_SESSION['submit_times'],
    fn($t) => ($now - $t) < 3600
);
if (count($_SESSION['submit_times']) >= 3) {
    header('Location: contact.html?status=error');
    exit;
}
$_SESSION['submit_times'][] = $now;

// ──────────────────────────────
// Sanitize & Validate Input
// ──────────────────────────────
function sanitize(string $input, int $maxLen = 200): string {
    $clean = strip_tags(trim($input));
    $clean = htmlspecialchars($clean, ENT_QUOTES | ENT_HTML5, 'UTF-8');
    return mb_substr($clean, 0, $maxLen);
}

$firstName = sanitize($_POST['first_name'] ?? '', 50);
$lastName  = sanitize($_POST['last_name']  ?? '', 50);
$email     = filter_var(trim($_POST['email'] ?? ''), FILTER_SANITIZE_EMAIL);
$phone     = sanitize($_POST['phone']   ?? '', 20);
$company   = sanitize($_POST['company'] ?? '', 100);
$industry  = sanitize($_POST['industry'] ?? '', 50);
$service   = sanitize($_POST['service']  ?? '', 50);
$message   = sanitize($_POST['message']  ?? '', 2000);
$consent   = !empty($_POST['consent']);

// Validate required fields
if (
    empty($firstName) ||
    empty($lastName)  ||
    empty($email)     ||
    empty($company)   ||
    empty($message)   ||
    !filter_var($email, FILTER_VALIDATE_EMAIL) ||
    !$consent
) {
    header('Location: contact.html?status=error');
    exit;
}

// Block header injection in email field
if (preg_match('/[\r\n]/', $email)) {
    header('Location: contact.html?status=error');
    exit;
}

// ──────────────────────────────
// Build Email
// ──────────────────────────────
$to      = 'info@securityowner.com';
$subject = "New Security Enquiry from {$firstName} {$lastName} — Security Owner";

$industryLabel = match($industry) {
    'banking'       => 'Banking & Financial Services',
    'government'    => 'Government / Public Sector',
    'aerospace'     => 'Aerospace',
    'healthcare'    => 'Healthcare',
    'travel'        => 'Travel & Hospitality',
    'ecommerce'     => 'E-Commerce & Retail',
    'manufacturing' => 'Manufacturing',
    'telecom'       => 'Telecommunications',
    'other'         => 'Other',
    default         => 'Not specified',
};

$serviceLabel = match($service) {
    'web-app'      => 'Web Application Security',
    'ptaas'        => 'PTaaS',
    'network'      => 'Network Penetration Testing',
    'red-team'     => 'Red Teaming',
    'api'          => 'API Security Testing',
    'cloud'        => 'Cloud Security',
    'vuln'         => 'Vulnerability Assessment',
    'pki'          => 'PKI / Public Key Infrastructure',
    'multiple'     => 'Multiple Services',
    'consultation' => 'General Consultation',
    default        => 'Not specified',
};

// Plain text body
$body = <<<TEXT
═══════════════════════════════════════════
 NEW SECURITY ENQUIRY — SECURITY OWNER
 Received: {$now}
═══════════════════════════════════════════

CONTACT INFORMATION
────────────────────────────────
Name:     {$firstName} {$lastName}
Email:    {$email}
Phone:    {$phone}
Company:  {$company}

ENQUIRY DETAILS
────────────────────────────────
Industry: {$industryLabel}
Service:  {$serviceLabel}

MESSAGE
────────────────────────────────
{$message}

═══════════════════════════════════════════
 Security Owner | info@securityowner.com
 260-22 75th Ave, 1FL, Glen Oaks, NY 11004
═══════════════════════════════════════════
TEXT;

// ──────────────────────────────
// Headers — helps avoid spam filters
// ──────────────────────────────
$fromName    = 'Security Owner Website';
$fromAddress = 'noreply@securityowner.com'; // Set up SPF/DKIM for this domain
$replyTo     = $email;

$headers  = "From: {$fromName} <{$fromAddress}>\r\n";
$headers .= "Reply-To: {$firstName} {$lastName} <{$replyTo}>\r\n";
$headers .= "X-Mailer: PHP/" . phpversion() . "\r\n";
$headers .= "MIME-Version: 1.0\r\n";
$headers .= "Content-Type: text/plain; charset=UTF-8\r\n";
$headers .= "Content-Transfer-Encoding: 8bit\r\n";
$headers .= "X-Priority: 3\r\n";
$headers .= "X-Spam-Status: No\r\n";

// Additional parameters: set envelope sender (helps with SPF)
$additionalParams = "-f noreply@securityowner.com";

// ──────────────────────────────
// Send Email
// ──────────────────────────────
$sent = mail($to, $subject, $body, $headers, $additionalParams);

// ──────────────────────────────
// Send Confirmation to Enquirer
// ──────────────────────────────
if ($sent) {
    $confirmSubject = "We've received your enquiry — Security Owner";
    $confirmBody = <<<TEXT
Dear {$firstName},

Thank you for reaching out to Security Owner.

We have received your enquiry and a member of our team will respond within 24 business hours.

YOUR ENQUIRY SUMMARY
────────────────────────────────
Service:  {$serviceLabel}
Industry: {$industryLabel}
Company:  {$company}

If you have an urgent security concern, please reply to this email with "URGENT" in the subject line.

—
Security Owner
Own Your Defense
info@securityowner.com
260-22 75th Avenue, 1st Floor
Glen Oaks, New York 11004
United States
TEXT;

    $confirmHeaders  = "From: Security Owner <info@securityowner.com>\r\n";
    $confirmHeaders .= "X-Mailer: PHP/" . phpversion() . "\r\n";
    $confirmHeaders .= "MIME-Version: 1.0\r\n";
    $confirmHeaders .= "Content-Type: text/plain; charset=UTF-8\r\n";

    @mail($email, $confirmSubject, $confirmBody, $confirmHeaders);
}

// ──────────────────────────────
// Redirect
// ──────────────────────────────
header('Location: contact.html?status=' . ($sent ? 'success' : 'error'));
exit;

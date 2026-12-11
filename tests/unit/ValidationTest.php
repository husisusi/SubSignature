<?php
/**
 * Input checks: signature fields, phone numbers, usernames, passwords, CSV export
 * cells, template file names and paths.
 */

function test_signature_fields_valid_input(): void
{
    [$clean, $errors] = validateSignatureFields([
        'name' => ' John Doe ', 'role' => 'Dev', 'email' => 'john@example.com', 'phone' => '+49 (89) 123-45',
    ]);
    assertSame([], $errors);
    assertSame('John Doe', $clean['name'], 'trimmed');
}

function test_signature_fields_errors(): void
{
    [, $errors] = validateSignatureFields(['name' => 'A', 'email' => 'bad', 'phone' => 'abc', 'role' => '']);
    assertSame(['Role is required.', 'A valid email address is required.', 'Invalid phone number format.'], $errors);
    [, $errors] = validateSignatureFields(['name' => '', 'email' => 'a@example.com', 'phone' => '12345', 'role' => 'x']);
    assertSame(['Name is required.'], $errors);
    [, $errors] = validateSignatureFields(['name' => 'A', 'email' => 'a@example.com', 'phone' => '12345', 'role' => 'x', 'mobile' => 'x!']);
    assertSame(['Invalid mobile number format.'], $errors);
}

function test_signature_fields_without_required_check(): void
{
    // LDAP import: empty job title / phone are accepted.
    [, $errors] = validateSignatureFields(['name' => 'A', 'email' => 'a@example.com', 'phone' => '', 'role' => ''], false);
    assertSame([], $errors);
}

function test_required_fields_default(): void
{
    assertTrue(signatureFieldRequired('name'));
    assertTrue(signatureFieldRequired('email'));
    assertTrue(signatureFieldRequired('role'), 'job title required by default');
    assertTrue(signatureFieldRequired('phone'), 'phone required by default');
    assertFalse(signatureFieldRequired('mobile'));
    assertFalse(signatureFieldRequired('custom'));
}

function test_clean_text_strips_control_characters_and_limits_length(): void
{
    assertSame('a b', cleanText("a\x00\x07b"), 'control characters become one space');
    assertSame('a b', cleanText("  a \t\n b  "), 'whitespace collapsed and trimmed');
    assertSame('abc', cleanText('abcdef', 3));
    assertSame('äöü', cleanText('äöüß', 3), 'counts characters, not bytes');
}

function test_phone_numbers(): void
{
    $cases = [
        '+49 89 12345678' => true, '(089) 123-456' => true, '089/123.456' => true,
        '12' => false, 'abc' => false, '+49 89 1234<script>' => false, '++--()' => false,
        str_repeat('1', 31) => false,
    ];
    foreach ($cases as $value => $expected) {
        assertSame($expected, isValidPhoneNumber((string)$value), (string)$value);
    }
}

function test_usernames(): void
{
    $cases = ['admin' => true, 'john.doe@example.com' => true, 'a_b-c' => true,
              'ab' => false, 'a b' => false, '../x' => false, '<b>' => false, str_repeat('a', 65) => false];
    foreach ($cases as $value => $expected) {
        assertSame($expected, isValidUsername((string)$value), (string)$value);
    }
}

function test_password_policy(): void
{
    assertSame([], validatePasswordPolicy('Admin-Passw0rd!x'));
    assertTrue(count(validatePasswordPolicy('short')) > 0);
    assertTrue(count(validatePasswordPolicy('alllowercase123')) > 0, 'needs an upper-case letter');
    assertTrue(count(validatePasswordPolicy('NoNumbersHere!')) > 0, 'needs a number');
}

function test_csv_formula_injection(): void
{
    $cases = [
        '=1+1' => "'=1+1", '@SUM(A1)' => "'@SUM(A1)", "\t=x" => "'\t=x", '+cmd|calc' => "'+cmd|calc",
        '-2+3' => "'-2+3", 'normal' => 'normal', '+49 89 123' => '+49 89 123', '' => '',
    ];
    foreach ($cases as $value => $expected) {
        assertSame($expected, csvSafeCell((string)$value), (string)$value);
    }
}

function test_template_names(): void
{
    $cases = [
        'signature_pro.html' => true, 'signature_my-tpl_2.html' => true,
        '../signature_pro.html' => false, 'signature_pro.php' => false, 'signature_.html' => false,
        'signature_a/b.html' => false, 'email_notification.html' => false, 'signature_pro.html.php' => false,
    ];
    foreach ($cases as $value => $expected) {
        assertSame($expected, isValidTemplateName($value), $value);
    }
    assertTrue(isEditableTemplateName('email_notification.html'));
    assertFalse(isEditableTemplateName('../email_notification.html'));
}

function test_path_inside(): void
{
    $base = BASE_DIR . '/pathtest';
    @mkdir($base . '/tpl', 0700, true);
    @mkdir($base . '/tpl_evil', 0700, true);
    file_put_contents($base . '/tpl/a.html', 'x');
    file_put_contents($base . '/tpl_evil/b.html', 'x');
    assertTrue(isPathInside($base . '/tpl/a.html', $base . '/tpl'));
    assertFalse(isPathInside($base . '/tpl_evil/b.html', $base . '/tpl'), 'sibling with same prefix');
    assertFalse(isPathInside($base . '/tpl/../tpl_evil/b.html', $base . '/tpl'), 'dot-dot');
    assertFalse(isPathInside($base . '/tpl/missing.html', $base . '/tpl'), 'missing file');
}

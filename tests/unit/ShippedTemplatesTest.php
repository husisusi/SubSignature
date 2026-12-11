<?php
/**
 * Shipped signature templates: render cleanly, hide empty lines, and keep their
 * output stable. Clients reinstall a signature whenever its HTML changes, so an
 * accidental change to a shipped template would make every client rewrite every
 * signature - the golden hashes below catch that.
 *
 * Changed a shipped template on purpose? Run the tests, copy the new hash from
 * the failure message into SHIPPED_TEMPLATE_HASHES and mention it in CHANGELOG.md.
 */

const SHIPPED_TEMPLATE_HASHES = [
    'signature_compact.html' => '676b491256656f044e11d302aa48e60a2fc121e760f20855842e5e030b432e70',
    'signature_default.html' => 'c8d8c0cba8a88de825eab66dab8d2fa385ec09e237384c26c03de76765692fc6',
    'signature_minimal.html' => '3bd1e32e05bdab9ff8d179d24839b37694c204fc6921530ad49a7ac89653d9a6',
    'signature_modern.html'  => '92e7e89f2ee4d2927a443c5f6d7bb912ab7cad04045f97f50facdc987c200fe1',
    'signature_pro.html'     => 'b7a6b4484a1e1dad50fd9cafe1f4367a048e2c6c28bd7de27fe1e46b01b3d796',
];

function shippedFullFields(): array
{
    return [
        'name' => 'John Doe', 'role' => 'Senior Developer', 'email' => 'john.doe@example.com',
        'phone' => '+49 89 12345678', 'mobile' => '+49 170 1234567', 'custom' => 'Sales',
    ];
}

function test_shipped_templates_are_all_known(): void
{
    $names = array_map('basename', listShippedTemplates());
    assertSame(array_keys(SHIPPED_TEMPLATE_HASHES), $names, 'shipped templates and golden hashes must match');
}

function test_shipped_templates_output_unchanged(): void
{
    foreach (listShippedTemplates() as $file) {
        $name = basename($file);
        $hash = hash('sha256', renderSignatureHtml((string)file_get_contents($file), shippedFullFields()));
        assertSame(SHIPPED_TEMPLATE_HASHES[$name] ?? '', $hash, "$name output changed");
    }
}

function test_shipped_templates_render_cleanly(): void
{
    foreach (listShippedTemplates() as $file) {
        $name = basename($file);
        $out = renderSignatureHtml((string)file_get_contents($file), shippedFullFields());
        assertNotContains('{{', $out, "$name: placeholder left over");
        assertNotContains('data-if-', $out, "$name: rule attribute left over");
        assertContains('John Doe', $out, $name);
        assertContains('john.doe@example.com', $out, $name);
    }
}

function test_shipped_templates_hide_empty_lines(): void
{
    $fields = ['name' => 'John Doe', 'role' => '', 'email' => 'john.doe@example.com', 'phone' => '', 'mobile' => '', 'custom' => ''];
    foreach (listShippedTemplates() as $file) {
        $name = basename($file);
        $out = renderSignatureHtml((string)file_get_contents($file), $fields);
        foreach (['Tel:', 'Phone:', 'Mobile:', "\u{1F4DE}", "\u{1F4F1}"] as $label) {
            assertNotContains($label, $out, "$name: label of an empty line");
        }
        assertNotContains('{{', $out, $name);
        assertNotContains('data-if-', $out, $name);
    }
}
